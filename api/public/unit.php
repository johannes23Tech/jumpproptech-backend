<?php
require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/onboarding.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');
$tokensCollection = getCollection('onboarding_tokens');

// Rate limit public lookups
$retry = security_rate_limit_retry($conn, 'public_unit_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit($conn, 'public_unit_lookup', $ip, 60, 3600, 900);

$token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';

if ($token === '') {
    security_json_response(400, ['message' => 'A token is required.']);
}

// Find the active unit-scoped token
$unit = onboarding_find_active_token_mongo($conn, $token);

if ($unit === null) {
    security_json_response(404, [
        'message' => 'This unit QR link is invalid, expired or already used. Please contact the office for a new QR code.',
    ]);
}

// Fetch full unit details
$unitDoc = $unitsCollection->findOne(['_id' => strToObjectId($unit['unit_id'])]);
if (!$unitDoc) {
    security_json_response(404, ['message' => 'Unit not found.']);
}

if ((string) $unitDoc['status'] !== 'Vacant') {
    security_json_response(409, [
        'message' => 'This unit is no longer available.',
        'status' => $unitDoc['status'],
    ]);
}

// Get property info
$property = $propertiesCollection->findOne(['_id' => $unitDoc['property_id']]);
$propertyName = $property['name'] ?? '';
$propertyAddress = $property['address'] ?? null;

// Get building info if exists
$buildingName = null;
$buildingId = null;
if (isset($unitDoc['building_id']) && $unitDoc['building_id'] instanceof \MongoDB\BSON\ObjectId) {
    $building = $propertiesCollection->findOne(['_id' => $unitDoc['building_id']]);
    if ($building) {
        $buildingName = $building['name'] ?? null;
        $buildingId = (string) $unitDoc['building_id'];
    }
}

// Get photos if collection exists
$photos = [];
try {
    $photosCollection = getCollection('unit_photos');
    $photoCursor = $photosCollection->find(['unit_id' => $unitDoc['_id']])->sort(['is_available' => -1, '_id' => 1])->limit(10);
    foreach ($photoCursor as $photo) {
        $photos[] = [
            'id' => (string) $photo['_id'],
            'photo_url' => $photo['photo_url'] ?? '',
            'caption' => $photo['caption'] ?? null,
            'is_primary' => (int) ($photo['is_primary'] ?? 0),
        ];
    }
} catch (Throwable $e) {
    // Table may not exist - photos are optional
}

echo json_encode([
    'unit' => [
        'id' => (string) $unitDoc['_id'],
        'unit_number' => $unitDoc['unit_number'],
        'property_id' => (string) $unitDoc['property_id'],
        'property_name' => $propertyName,
        'property_address' => $propertyAddress,
        'building_id' => $buildingId,
        'building_name' => $buildingName,
        'size_dimensions' => $unitDoc['size_dimensions'] ?? null,
        'monthly_rent' => $unitDoc['monthly_rent'] ?? 0,
        'prepaid_meter_number' => $unitDoc['prepaid_meter_number'] ?? null,
        'status' => $unitDoc['status'] ?? 'Vacant',
    ],
    'photos' => array_map(function (array $photo) {
        return [
            'id' => $photo['id'],
            'photo_url' => $photo['photo_url'],
            'caption' => $photo['caption'],
            'is_primary' => (int) $photo['is_primary'],
        ];
    }, $photos),
    'token' => $token,
]);
