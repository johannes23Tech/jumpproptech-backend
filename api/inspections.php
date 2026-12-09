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

        $unitDoc = $unitsCol->findOne(['_id' => $i['unit_id']]);
        if ($unitDoc) {
            $unitDoc = docToArray($unitDoc);
        }

        $i['tenant'] = $tenantDoc;
        $i['unit'] = $unitDoc;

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

    $tenantId = strToObjectId($data->tenant_id ?? '');
    $unitId = strToObjectId($data->unit_id ?? '');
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

    $inspectionsCol = getCollection('inspections');
    $result = $inspectionsCol->insertOne([
        'legacy_id' => null,
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'type' => $type,
        'status' => $status,
        'notes' => $notes !== '' ? $notes : null,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $inspectionId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'inspection.created', [
        'entity_type' => 'inspection',
        'entity_id' => (string) $inspectionId,
        'meta' => ['type' => $type, 'status' => $status],
    ]);

    security_json_response(201, ["message" => "Inspection created.", "id" => (int) $result->getInsertedId()]);
}

security_json_response(405, ["message" => "Method not allowed."]);
