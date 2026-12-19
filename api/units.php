<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;

permission_require($actor, 'units.view');

$method = $_SERVER['REQUEST_METHOD'];

// --- GET: Fetch Units ---
if ($method === 'GET') {
    $unitsCollection = getCollection('units');
    $propertiesCollection = getCollection('properties');
    $tokensCollection = getCollection('onboarding_tokens');

    // Pagination
    $page = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1;
    $limit = filter_var($_GET['limit'] ?? 20, FILTER_VALIDATE_INT) ?: 20;
    $limit = min($limit, 100); // max page size
    $skip = ($page - 1) * $limit;

    $includeArchived = isset($_GET['include_archived']) && (string) $_GET['include_archived'] === '1';

    $filter = [];
    if (!$includeArchived) {
        $filter['archived_at'] = null;
    }

    $unitsCursor = $unitsCollection->find($filter, ['sort' => ['_id' => -1], 'skip' => $skip, 'limit' => $limit]);

    $units = [];
    foreach ($unitsCursor as $unitDoc) {
        $unit = docToArray($unitDoc);

        // Get property name
        $propertyName = '';
        if (isset($unitDoc['property_id'])) {
            $prop = $propertiesCollection->findOne(['legacy_id' => (int) $unitDoc['property_id']]);
            if ($prop) {
                $propertyName = $prop['name'] ?? '';
            }
        }

        // Count active QR tokens
        $activeQrTokens = 0;
        if (isset($unitDoc['legacy_id'])) {
            $activeQrTokens = $tokensCollection->countDocuments([
                'unit_id' => (int) $unitDoc['legacy_id'],
                'revoked_at' => null,
                'used_at' => null,
                'expires_at' => ['$gt' => new DateTime()]
            ]);
        }

        $unit['property_name'] = $propertyName;
        $unit['active_qr_tokens'] = $activeQrTokens;

        // Convert ObjectId fields to strings
        $units[] = $unit;
    }

    // Count total for pagination metadata
    $total = $unitsCollection->countDocuments($filter);

    json_out([
        'page' => $page,
        'limit' => $limit,
        'total' => $total,
        'units' => $units,
    ]);
    exit();
}

// --- POST: Create Unit ---
if ($method === 'POST') {
    permission_require($actor, 'units.manage');

    $data = json_decode(file_get_contents("php://input"));

    if (!is_object($data)) {
        security_json_response(400, ["message" => "Incomplete data."]);
    }

    $propertyId = to_legacy_id($data->property_id ?? null);
    $buildingId = to_legacy_id($data->building_id ?? null);
    $unitNumber = security_clean_text($data->unit_number ?? '', 50);
    $sizeDimensions = security_clean_text($data->size_dimensions ?? '', 50);
    $includedItems = security_clean_text($data->included_items ?? '', 2000);
    $prepaidMeter = security_clean_text($data->prepaid_meter_number ?? '', 60);
    $monthlyRent = filter_var($data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);
    $status = isset($data->status) && is_string($data->status) ? $data->status : 'Vacant';
    $allowedStatuses = ['Vacant', 'Occupied', 'Maintenance'];

    if (!$propertyId || $unitNumber === '' || $sizeDimensions === ''
        || $monthlyRent === false || $monthlyRent < 0
        || !in_array($status, $allowedStatuses, true)) {
        security_json_response(400, ["message" => "Incomplete or invalid unit data."]);
    }

    // Verify property exists
    $propertiesCollection = getCollection('properties');
    $property = $propertiesCollection->findOne(['legacy_id' => $propertyId, 'archived_at' => null]);
    if (!$property) {
        security_json_response(404, ["message" => "Property not found."]);
    }

    // Verify building belongs to same property
    if ($buildingId) {
        $buildingCheck = getCollection('buildings')->findOne(['legacy_id' => $buildingId, 'property_id' => $propertyId]);
        if (!$buildingCheck) {
            security_json_response(404, ["message" => "Building not found for this property."]);
        }
    }

    $unitsCollection = getCollection('units');
    $insert = db_insert('units', [
        'property_id' => $propertyId,
        'building_id' => $buildingId,
        'unit_number' => $unitNumber,
        'size_dimensions' => $sizeDimensions,
        'is_furnished' => !empty($data->is_furnished),
        'included_items' => $includedItems,
        'prepaid_meter_number' => $prepaidMeter !== '' ? $prepaidMeter : null,
        'monthly_rent' => $monthlyRent,
        'status' => $status,
        'archived_at' => null,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime()
    ]);

    $unitId = (int) $insert['id'];

    audit_log((int) $user->user_id, 'unit.created', [
        'entity_type' => 'unit',
        'entity_id' => (string) $unitId,
        'meta' => ['property_id' => (string) $propertyId, 'building_id' => $buildingId ? (string) $buildingId : null],
    ]);

    security_json_response(201, ["message" => "Unit created successfully.", "id" => (string) $unitId]);
}

// --- PATCH: Update or archive a unit ---
if ($method === 'PATCH') {
    permission_require($actor, 'units.manage');

    $data = json_decode(file_get_contents("php://input"));

    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $unitId = to_legacy_id($data->id ?? null);
    if (!$unitId) {
        security_json_response(400, ["message" => "A valid unit id is required."]);
    }

    $unitsCollection = getCollection('units');
    $unit = $unitsCollection->findOne(['legacy_id' => $unitId]);
    if (!$unit) {
        security_json_response(404, ["message" => "Unit not found."]);
    }

    $updateFields = [];

    if (isset($data->unit_number)) {
        $unitNumber = security_clean_text($data->unit_number, 50);
        if ($unitNumber === '') {
            security_json_response(400, ["message" => "Unit number cannot be empty."]);
        }
        $updateFields['unit_number'] = $unitNumber;
    }
    if (isset($data->size_dimensions)) {
        $size = security_clean_text($data->size_dimensions, 50);
        if ($size === '') {
            security_json_response(400, ["message" => "Size cannot be empty."]);
        }
        $updateFields['size_dimensions'] = $size;
    }
    if (isset($data->monthly_rent)) {
        $rent = filter_var($data->monthly_rent, FILTER_VALIDATE_FLOAT);
        if ($rent === false || $rent < 0) {
            security_json_response(400, ["message" => "A valid monthly rent is required."]);
        }
        $updateFields['monthly_rent'] = $rent;
    }
    if (isset($data->status)) {
        $status = is_string($data->status) ? $data->status : '';
        if (!in_array($status, ['Vacant', 'Occupied', 'Maintenance'], true)) {
            security_json_response(400, ["message" => "Invalid unit status."]);
        }
        $updateFields['status'] = $status;
    }
    if (isset($data->is_furnished)) {
        $updateFields['is_furnished'] = $data->is_furnished ? true : false;
    }
    if (isset($data->included_items)) {
        $updateFields['included_items'] = security_clean_text($data->included_items, 2000);
    }
    if (isset($data->prepaid_meter_number)) {
        $meter = security_clean_text($data->prepaid_meter_number, 60);
        $updateFields['prepaid_meter_number'] = $meter !== '' ? $meter : null;
    }
    if (isset($data->building_id)) {
        $buildingId = to_legacy_id($data->building_id);
        if (!$buildingId) {
            $updateFields['building_id'] = null;
        } else {
            $buildingCheck = getCollection('buildings')->findOne(['legacy_id' => $buildingId, 'property_id' => $unit['property_id']]);
            if (!$buildingCheck) {
                security_json_response(404, ["message" => "Building not found for this property."]);
            }
            $updateFields['building_id'] = $buildingId;
        }
    }
    if (isset($data->archived)) {
        $updateFields['archived_at'] = $data->archived ? new DateTime() : null;
    }

    if (empty($updateFields)) {
        security_json_response(400, ["message" => "Nothing to update."]);
    }

    $updateFields['updated_at'] = new DateTime();

    $unitsCollection->updateOne(['legacy_id' => $unitId], ['$set' => $updateFields]);

    audit_log((int) $user->user_id, 'unit.updated', [
        'entity_type' => 'unit',
        'entity_id' => (string) $unitId,
        'meta' => ['archived' => $data->archived ?? null],
    ]);

    security_json_response(200, ["message" => "Unit updated."]);
}

security_json_response(405, ["message" => "Method not allowed."]);