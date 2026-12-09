<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');
$buildingsCollection = getCollection('buildings');
$tokensCollection = getCollection('onboarding_tokens');

// Rate limit public lookups
$retry = security_rate_limit_retry('available_units_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit('available_units_lookup', $ip, 60, 3600, 900);

// Only include units whose property is not archived.
$validPropertyIds = [];
foreach ($propertiesCollection->find(['archived_at' => null], ['projection' => ['legacy_id' => 1]]) as $prop) {
    $validPropertyIds[] = (int) ($prop['legacy_id'] ?? 0);
}

$filter = [
    'status' => 'Vacant',
    'archived_at' => null,
    'property_id' => ['$in' => $validPropertyIds],
];

$unitsCursor = $unitsCollection->find($filter, ['sort' => ['property_id' => 1, 'unit_number' => 1]]);

$units = [];
foreach ($unitsCursor as $unitDoc) {
    $unitDoc = docToArray($unitDoc);

    $property = $propertiesCollection->findOne(['legacy_id' => (int) ($unitDoc['property_id'] ?? 0)]);
    $building = !empty($unitDoc['building_id'])
        ? $buildingsCollection->findOne(['legacy_id' => (int) $unitDoc['building_id']])
        : null;

    // Count active QR tokens for this unit.
    $activeQrTokens = (int) $tokensCollection->countDocuments([
        'unit_id' => (int) ($unitDoc['legacy_id'] ?? 0),
        'revoked_at' => null,
        'used_at' => null,
        'expires_at' => ['$gt' => new DateTime()],
    ]);

    $units[] = [
        'id' => (int) ($unitDoc['legacy_id'] ?? 0),
        'unit_number' => $unitDoc['unit_number'],
        'property_id' => (int) ($unitDoc['property_id'] ?? 0),
        'property_name' => $property['name'] ?? '',
        'building_name' => $building['name'] ?? null,
        'size_dimensions' => $unitDoc['size_dimensions'] ?? null,
        'monthly_rent' => $unitDoc['monthly_rent'] ?? 0,
        'status' => 'Vacant',
        'prepaid_meter_number' => $unitDoc['prepaid_meter_number'] ?? null,
        'active_qr_tokens' => $activeQrTokens,
    ];
}

// Determine if all units across all non-archived properties are occupied.
$totalUnits = (int) $unitsCollection->countDocuments([
    'archived_at' => null,
    'property_id' => ['$in' => $validPropertyIds],
]);
$vacantCount = count($units);
$fullyOccupied = $totalUnits > 0 && $vacantCount === 0;

$message = $fullyOccupied
    ? 'All units are currently occupied. Please check back later or contact the property manager for upcoming availability.'
    : ($vacantCount === 1 ? 'One unit is available for viewing.' : "$vacantCount units are available for viewing.");

json_out([
    'units' => $units,
    'fully_occupied' => $fullyOccupied,
    'message' => $message,
]);
