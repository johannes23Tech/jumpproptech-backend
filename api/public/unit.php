<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/onboarding.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');
$buildingsCollection = getCollection('buildings');

// Rate limit public lookups
$retry = security_rate_limit_retry('public_unit_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit('public_unit_lookup', $ip, 60, 3600, 900);

$token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';

if ($token === '') {
    security_json_response(400, ['message' => 'A token is required.']);
}

// Find the active unit-scoped token.
$unit = onboarding_find_active_token(null, $token);

if ($unit === null) {
    security_json_response(404, [
        'message' => 'This unit QR link is invalid, expired or already used. Please contact the office for a new QR code.',
    ]);
}

// Fetch full unit details.
$unitDoc = $unitsCollection->findOne(['legacy_id' => (int) $unit['unit_id']]);
if (!$unitDoc) {
    security_json_response(404, ['message' => 'Unit not found.']);
}

if ((string) $unitDoc['status'] !== 'Vacant') {
    security_json_response(409, [
        'message' => 'This unit is no longer available.',
        'status' => $unitDoc['status'],
    ]);
}

// Property and building info.
$property = $propertiesCollection->findOne(['legacy_id' => (int) ($unitDoc['property_id'] ?? 0)]);
$propertyName = $property['name'] ?? '';
$propertyAddress = $property['address'] ?? null;

$buildingName = null;
$buildingId = null;
if (!empty($unitDoc['building_id'])) {
    $building = $buildingsCollection->findOne(['legacy_id' => (int) $unitDoc['building_id']]);
    if ($building) {
        $buildingName = $building['name'] ?? null;
        $buildingId = (int) $unitDoc['building_id'];
    }
}

// Optional photos.
$photos = [];
try {
    $photosCollection = getCollection('unit_photos');
    $photoCursor = $photosCollection->find(
        ['unit_id' => (int) ($unitDoc['legacy_id'] ?? 0)],
        ['sort' => ['is_available' => -1, 'legacy_id' => 1], 'limit' => 10]
    );
    foreach ($photoCursor as $photo) {
        $photo = docToArray($photo);
        $photos[] = [
            'id' => (int) ($photo['legacy_id'] ?? 0),
            'photo_url' => $photo['photo_url'] ?? '',
            'caption' => $photo['caption'] ?? null,
            'is_primary' => (int) ($photo['is_primary'] ?? 0),
        ];
    }
} catch (Throwable $e) {
    // Photos are optional.
}

json_out([
    'unit' => [
        'id' => (int) ($unitDoc['legacy_id'] ?? 0),
        'unit_number' => $unitDoc['unit_number'],
        'property_id' => (int) ($unitDoc['property_id'] ?? 0),
        'property_name' => $propertyName,
        'property_address' => $propertyAddress,
        'building_id' => $buildingId,
        'building_name' => $buildingName,
        'size_dimensions' => $unitDoc['size_dimensions'] ?? null,
        'monthly_rent' => $unitDoc['monthly_rent'] ?? 0,
        'prepaid_meter_number' => $unitDoc['prepaid_meter_number'] ?? null,
        'status' => $unitDoc['status'] ?? 'Vacant',
    ],
    'photos' => $photos,
    'token' => $token,
]);
