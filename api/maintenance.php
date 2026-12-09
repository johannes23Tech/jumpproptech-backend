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

$maintenanceCol = getCollection('maintenance');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$tenantsCol = getCollection('tenants');
$usersCol = getCollection('users');

if ($method === 'GET') {
    permission_require($actor, 'maintenance.view');

    $cursor = $maintenanceCol->find([], ['sort' => ['created_at' => -1]]);
    $tickets = [];

    foreach ($cursor as $m) {
        $m = docToArray($m);

        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $m['tenant_id']]);
        if ($tenantDoc) {
            $tenantDoc = docToArray($tenantDoc);
        }

        $unitDoc = $unitsCol->findOne(['_id' => $m['unit_id']]);
        if ($unitDoc) {
            $unitDoc = docToArray($unitDoc);
        }

        $propDoc = $propertiesCol->findOne(['legacy_id' => $unitDoc['property_id'] ?? $unitDoc['property_id'] ?? null]);
        if ($propDoc) {
            $propDoc = docToArray($propDoc);
        }

        $m['tenant'] = $tenantDoc;
        $m['unit'] = $unitDoc;
        $m['property'] = $propDoc;

        $tickets[] = $m;
    }

    json_out($tickets);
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
    $category = security_clean_text($data->category ?? '', 50);
    $description = security_clean_text($data->description ?? '', 2000);
    $priority = security_clean_text($data->priority ?? 'Routine', 20);
    $photo = security_clean_text($data->photo ?? '', 500);

    if (!$tenantId || !$unitId || $category === '' || $description === '') {
        security_json_response(400, ["message" => "Tenant, unit, category and description are required."]);
    }

    $maintenanceCol = getCollection('maintenance');
    $result = $maintenanceCol->insertOne([
        'legacy_id' => null,
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'category' => $category,
        'description' => $description,
        'priority' => $priority,
        'photo' => $photo !== '' ? $photo : null,
        'status' => 'open',
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $ticketId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'maintenance.created', [
        'entity_type' => 'maintenance',
        'entity_id' => (string) $ticketId,
        'meta' => ['category' => $category, 'priority' => $priority],
    ]);

    security_json_response(201, ["message" => "Maintenance request created.", "id" => (int) $result->getInsertedId()]);
}

security_json_response(405, ["message" => "Method not allowed."]);
