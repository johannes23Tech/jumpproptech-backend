<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$inspectionsCol = getCollection('inspections');
$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$photosCol = getCollection('inspection_photos');

if ($method === 'GET') {
    permission_require($actor, 'maintenance.view');

    $cursor = $inspectionsCol->find([], ['sort' => ['created_at' => -1]]);
    $inspections = [];

    foreach ($cursor as $i) {
        $i = docToArray($i);

        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $i['tenant_id']]);
        if ($tenantDoc) {
            $tenantDoc = docToArray($tenantDoc);
        }

        $unitDoc = $unitsCol->findOne(['legacy_id' => (int) ($i['unit_id'] ?? 0)]);
        if ($unitDoc) {
            $unitDoc = docToArray($unitDoc);
        }

        $i['tenant'] = $tenantDoc;
        $i['unit'] = $unitDoc;
        $i['photos'] = [];
        foreach ($photosCol->find(['inspection_id' => (int) ($i['legacy_id'] ?? 0)], ['sort' => ['legacy_id' => 1]]) as $photo) {
            $photo = docToArray($photo);
            $i['photos'][] = [
                'id' => (int) ($photo['legacy_id'] ?? 0),
                'url' => $photo['file_url'] ?? null,
                'caption' => $photo['caption'] ?? null,
                'created_at' => normalize_bson($photo['created_at'] ?? null),
            ];
        }

        $inspections[] = $i;
    }

    json_out($inspections);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'maintenance.create');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $tenantId = to_legacy_id($data->tenant_id ?? null);
    $unitId = to_legacy_id($data->unit_id ?? null);
    $type = security_clean_text($data->type ?? '', 20);
    $notes = security_clean_text($data->notes ?? '', 2000);
    $status = isset($data->status) ? (string) $data->status : 'draft';

    if (!$tenantId || !$unitId || $type === '') {
        security_json_response(400, ["message" => "Tenant, unit and inspection type are required."]);
    }
    if (!in_array($type, ['move_in', 'move_out', 'routine'], true)) {
        security_json_response(400, ["message" => "Invalid inspection type."]);
    }
    if (!in_array($status, ['draft', 'completed'], true)) {
        security_json_response(400, ["message" => "Invalid inspection status."]);
    }

    $tenant = $tenantsCol->findOne(['legacy_id' => $tenantId]);
    $unit = $unitsCol->findOne(['legacy_id' => $unitId]);
    if (!$tenant || !$unit || (int) ($tenant['unit_id'] ?? 0) !== $unitId) {
        security_json_response(404, ["message" => "The tenant and unit relationship could not be verified."]);
    }

    $photoInputs = $data->photos ?? [];
    if (!is_array($photoInputs) || count($photoInputs) > 20) {
        security_json_response(400, ["message" => "Photos must be a list of no more than 20 images."]);
    }
    $photoDocs = [];
    foreach ($photoInputs as $photo) {
        if (!is_object($photo)) {
            security_json_response(400, ["message" => "Each inspection photo must include a valid URL."]);
        }
        $url = trim((string) ($photo->url ?? ''));
        $urlParts = parse_url($url);
        if (!filter_var($url, FILTER_VALIDATE_URL) || strtolower((string) ($urlParts['scheme'] ?? '')) !== 'https') {
            security_json_response(400, ["message" => "Each inspection photo must include a valid HTTPS URL."]);
        }
        $photoDocs[] = [
            'file_url' => $url,
            'caption' => security_clean_text($photo->caption ?? '', 200) ?: null,
        ];
    }

    $insert = db_insert('inspections', [
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'type' => $type,
        'status' => $status,
        'notes' => $notes !== '' ? $notes : null,
        'created_by' => (int) $user->user_id,
    ]);
    $inspectionId = (int) $insert['id'];
    $photos = [];
    try {
        foreach ($photoDocs as $photo) {
            $photoInsert = db_insert('inspection_photos', [
                'inspection_id' => $inspectionId,
                'file_url' => $photo['file_url'],
                'caption' => $photo['caption'],
                'created_by' => (int) $user->user_id,
            ]);
            $photos[] = [
                'id' => (int) $photoInsert['id'],
                'url' => $photo['file_url'],
                'caption' => $photo['caption'],
            ];
        }
    } catch (Throwable $e) {
        $photosCol->deleteMany(['inspection_id' => $inspectionId]);
        $inspectionsCol->deleteOne(['legacy_id' => $inspectionId]);
        error_log('Inspection photo save failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The inspection could not be saved. Please try again.']);
    }

    audit_log((int) $user->user_id, 'inspection.created', [
        'entity_type' => 'inspection',
        'entity_id' => $inspectionId,
        'meta' => ['type' => $type, 'status' => $status],
    ]);

    security_json_response(201, ["message" => "Inspection created.", "id" => $inspectionId, "photos" => $photos]);
}

if ($method === 'PATCH') {
    permission_require($actor, 'maintenance.update');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $inspectionId = to_legacy_id($data->id ?? null);
    $status = isset($data->status) && is_string($data->status) ? strtolower(trim($data->status)) : '';
    if (!$inspectionId || !in_array($status, ['draft', 'completed'], true)) {
        security_json_response(400, ['message' => 'A valid inspection id and status are required.']);
    }
    if (!$inspectionsCol->findOne(['legacy_id' => $inspectionId])) {
        security_json_response(404, ['message' => 'Inspection not found.']);
    }

    $updatedAt = new DateTime();
    $set = ['status' => $status, 'updated_at' => $updatedAt];
    if ($status === 'completed') {
        $set['completed_at'] = $updatedAt;
    }
    $inspectionsCol->updateOne(['legacy_id' => $inspectionId], ['$set' => $set]);
    audit_log((int) $user->user_id, 'inspection.status_changed', [
        'entity_type' => 'inspection',
        'entity_id' => $inspectionId,
        'meta' => ['status' => $status],
    ]);

    security_json_response(200, ['message' => 'Inspection updated.', 'id' => $inspectionId, 'status' => $status]);
}

security_json_response(405, ["message" => "Method not allowed."]);
