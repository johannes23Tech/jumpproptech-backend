<?php
// api/buildings.php
//
// Optional building/block layer inside a company-owned property.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

if ($method === 'GET') {
    permission_require($actor, 'properties.view');

    $propertyId = filter_var($_GET['property_id'] ?? null, FILTER_VALIDATE_INT);

    $buildingsCol = getCollection('buildings');
    $propertiesCol = getCollection('properties');
    $unitsCol = getCollection('units');

    $filter = [];
    if ($propertyId !== false && $propertyId !== null && $propertyId > 0) {
        $filter['property_id'] = $propertyId;
    }

    $rows = [];
    foreach ($buildingsCol->find($filter, ['sort' => ['name' => 1]]) as $b) {
        $b = docToArray($b);
        $property = $propertiesCol->findOne(['legacy_id' => (int) ($b['property_id'] ?? 0)]);
        $unitCount = (int) $unitsCol->countDocuments(['building_id' => (int) ($b['legacy_id'] ?? 0), 'archived_at' => null]);
        $rows[] = [
            'id' => (int) ($b['legacy_id'] ?? 0),
            'property_id' => (int) ($b['property_id'] ?? 0),
            'property_name' => $property ? ($property['name'] ?? '') : '',
            'name' => $b['name'] ?? '',
            'address' => $b['address'] ?? null,
            'unit_count' => $unitCount,
            '_id' => (string) ($b['_id'] ?? ''),
        ];
    }

    json_out($rows);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'properties.manage');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $propertyId = filter_var($data->property_id ?? 0, FILTER_VALIDATE_INT);
    $name = security_clean_text($data->name ?? '', 150);
    $address = security_clean_text($data->address ?? '', 255);

    if ($propertyId === false || $propertyId < 1 || $name === '') {
        security_json_response(400, ['message' => 'A property and building name are required.']);
    }

    $propertiesCol = getCollection('properties');
    $property = $propertiesCol->findOne(['legacy_id' => $propertyId, 'archived_at' => null]);
    if (!$property) {
        security_json_response(404, ['message' => 'Property not found or archived.']);
    }

    $insert = db_insert('buildings', [
        'property_id' => (int) $propertyId,
        'name' => $name,
        'address' => $address !== '' ? $address : null,
    ]);

    audit_log((int) $user->user_id, 'building.created', [
        'entity_type' => 'building',
        'entity_id' => $insert['id'],
        'meta' => ['property_id' => (int) $propertyId],
    ]);

    security_json_response(201, ['message' => 'Building created successfully.', 'id' => $insert['id']]);
}

if ($method === 'PATCH') {
    permission_require($actor, 'properties.manage');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $buildingId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($buildingId === false || $buildingId < 1) {
        security_json_response(400, ['message' => 'A valid building id is required.']);
    }

    $fields = [];
    if (isset($data->name)) {
        $name = security_clean_text($data->name, 150);
        if ($name === '') {
            security_json_response(400, ['message' => 'Building name cannot be empty.']);
        }
        $fields['name'] = $name;
    }
    if (isset($data->address)) {
        $address = security_clean_text($data->address, 255);
        $fields['address'] = $address !== '' ? $address : null;
    }

    if ($fields === []) {
        security_json_response(400, ['message' => 'Nothing to update.']);
    }

    db_update('buildings', $buildingId, $fields);

    audit_log((int) $user->user_id, 'building.updated', [
        'entity_type' => 'building',
        'entity_id' => $buildingId,
    ]);

    security_json_response(200, ['message' => 'Building updated.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
