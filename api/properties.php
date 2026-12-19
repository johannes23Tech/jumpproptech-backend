<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

// Verify user and get their ID/Role
$user = authenticate();
$actor = (array) $user;

if (permission_is_staff($actor)) {
    permission_require($actor, 'properties.view');
} else {
    security_json_response(403, ["message" => "Unauthorized access."]);
}

$method = $_SERVER['REQUEST_METHOD'];

// --- GET: Fetch Properties ---
// JUMP PROPTECH is a single-company portfolio. Every authorised staff member
// sees the company register.
if ($method === 'GET') {
    $includeArchived = isset($_GET['include_archived']) && (string) $_GET['include_archived'] === '1';

    $propertiesCol = getCollection('properties');
    $unitsCol = getCollection('units');

    $filter = [];
    if (!$includeArchived) {
        $filter['archived_at'] = null;
    }

    $cursor = $propertiesCol->find($filter, ['sort' => ['created_at' => -1]]);
    $properties = [];
    $unitCounts = [];
    foreach ($unitsCol->aggregate([
        ['$match' => ['archived_at' => null]],
        ['$group' => ['_id' => '$property_id', 'count' => ['$sum' => 1]]],
    ]) as $count) {
        $unitCounts[(int) ($count['_id'] ?? 0)] = (int) ($count['count'] ?? 0);
    }

    foreach ($cursor as $prop) {
        $prop = docToArray($prop);
        $prop['unit_count'] = $unitCounts[(int) ($prop['legacy_id'] ?? 0)] ?? 0;
        $properties[] = $prop;
    }

    json_out($properties);
    exit();
}

// --- POST: Create Property ---
if ($method === 'POST') {
    permission_require($actor, 'properties.manage');
    $propertiesCol = getCollection('properties');

    $data = json_decode(file_get_contents("php://input"));

    $companyId = isset($user->company_id) && $user->company_id ? (int) $user->company_id : null;

    $name = is_object($data) && isset($data->name) && is_string($data->name)
        ? security_clean_text($data->name, 100) : '';
    $address = is_object($data) && isset($data->address) && is_string($data->address)
        ? security_clean_text($data->address, 255) : '';
    $city = is_object($data) && isset($data->city) && is_string($data->city)
        ? security_clean_text($data->city, 100) : '';
    $province = is_object($data) && isset($data->province) && is_string($data->province)
        ? security_clean_text($data->province, 100) : '';
    $suburb = is_object($data) && isset($data->suburb) && is_string($data->suburb)
        ? security_clean_text($data->suburb, 100) : '';
    $postalCode = is_object($data) && isset($data->postal_code) && is_string($data->postal_code)
        ? security_clean_text($data->postal_code, 20) : '';
    $description = is_object($data) && isset($data->description) && is_string($data->description)
        ? security_clean_text($data->description, 2000) : '';
    $propertyType = is_object($data) && isset($data->property_type) && is_string($data->property_type)
        ? trim($data->property_type) : '';

    $allowedTypes = ['Precast Structure', 'Backroom', 'Apartment Block', 'House'];

    $validationErrors = [];
    if ($name === '') {
        $validationErrors[] = 'Name is required.';
    }
    if ($address === '') {
        $validationErrors[] = 'Address is required.';
    }
    $typeMatch = false;
    foreach ($allowedTypes as $type) {
        if (strcasecmp($propertyType, $type) === 0) {
            $propertyType = $type;
            $typeMatch = true;
            break;
        }
    }
    if (!$typeMatch) {
        $validationErrors[] = 'A valid property type is required (allowed: ' . implode(", ", $allowedTypes) . ').';
    }
    if ($validationErrors) {
        security_json_response(400, [
            "message" => implode(' ', $validationErrors)
        ]);
    }

    $doc = [
        'landlord_id' => (int) $user->user_id,
        'company_id' => $companyId,
        'name' => $name,
        'address' => $address !== '' ? $address : null,
        'city' => $city !== '' ? $city : null,
        'province' => $province !== '' ? $province : null,
        'suburb' => $suburb !== '' ? $suburb : null,
        'postal_code' => $postalCode !== '' ? $postalCode : null,
        'description' => $description !== '' ? $description : null,
        'property_type' => $propertyType,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];

    $insert = db_insert('properties', $doc);
    $propertyId = (int) $insert['id'];

    audit_log((int) $user->user_id, 'property.created', [
        'entity_type' => 'property',
        'entity_id' => (int) $propertyId,
        'meta' => ['company_id' => $companyId],
    ]);

    security_json_response(201, ["message" => "Property created successfully.", "id" => (int) $propertyId]);
}

// --- PATCH: update or archive a property ---
if ($method === 'PATCH') {
    permission_require($actor, 'properties.manage');

    $data = json_decode(file_get_contents("php://input"));

    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $propertyId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($propertyId === false || $propertyId < 1) {
        security_json_response(400, ["message" => "A valid property id is required."]);
    }

    $propertiesCol = getCollection('properties');
    $propertiesCollection = $propertiesCol;

    $updateSet = [];

    if (isset($data->name)) {
        $name = security_clean_text($data->name, 100);
        if ($name === '') {
            security_json_response(400, ["message" => "Property name cannot be empty."]);
        }
        $updateSet['name'] = $name;
    }
    if (isset($data->address)) {
        $address = security_clean_text($data->address, 255);
        if ($address === '') {
            security_json_response(400, ["message" => "Property address cannot be empty."]);
        }
        $updateSet['address'] = $address;
    }
    if (isset($data->property_type)) {
        $propertyType = is_string($data->property_type) ? trim($data->property_type) : '';
        $allowedTypes = ['Precast Structure', 'Backroom', 'Apartment Block', 'House'];
        if (!in_array($propertyType, $allowedTypes, true)) {
            security_json_response(400, ["message" => "Invalid property type."]);
        }
        $updateSet['property_type'] = $propertyType;
    }
    $optionalText = [
        'city' => 100,
        'province' => 100,
        'suburb' => 100,
        'postal_code' => 20,
        'description' => 2000,
    ];
    foreach ($optionalText as $field => $max) {
        if (isset($data->$field)) {
            $value = is_string($data->$field) ? security_clean_text($data->$field, $max) : '';
            $updateSet[$field] = $value !== '' ? $value : null;
        }
    }
    if (isset($data->archived)) {
        if ($data->archived) {
            $updateSet['archived_at'] = new DateTime();
        } else {
            $updateSet['archived_at'] = null;
        }
    }

    if (empty($updateSet)) {
        security_json_response(400, ["message" => "Nothing to update."]);
    }

    $updateSet['updated_at'] = new DateTime();

    $result = $propertiesCol->updateOne(
        ['legacy_id' => $propertyId],
        ['$set' => $updateSet]
    );

    if ($result->getMatchedCount() === 0) {
        security_json_response(404, ["message" => "Property not found."]);
    }

    audit_log((int) $user->user_id, 'property.updated', [
        'entity_type' => 'property',
        'entity_id' => $propertyId,
        'meta' => ['archived' => $data->archived ?? null],
    ]);

    security_json_response(200, ["message" => "Property updated."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
