<?php
require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');
$tokensCollection = getCollection('onboarding_tokens');

// Rate limit public lookups
$retry = security_rate_limit_retry($conn, 'available_units_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit($conn, 'available_units_lookup', $ip, 60, 3600, 900);

$filter = [
    'status' => 'Vacant',
    'archived_at' => null
];

// Only include properties that are not archived
$propertiesCursor = $propertiesCollection->find(['archived_at' => null], ['_id' => 1]);
$validPropertyIds = [];
foreach ($propertiesCursor as $prop) {
    $validPropertyIds[] = $prop['_id'];
}

$filter['property_id'] = ['$in' => $validPropertyIds];

$unitsCursor = $unitsCollection->find($filter, ['sort' => ['property_id' => 1, 'unit_number' => 1]]);

$units = [];
foreach ($unitsCursor as $unitDoc) {
    $unit = docToArray($unitDoc);
    
    $propertyName = '';
    if (isset($unitDoc['property_id']) && $unitDoc['property_id'] instanceof \MongoDB\BSON\ObjectId) {
        $prop = $propertiesCollection->findOne(['_id' => $unitDoc['property_id']]);
        if ($prop) {
            $propertyName = $prop['name'] ?? '';
        }
    }

    // Count active QR tokens
    $activeQrTokens = $tokensCollection->countDocuments([
        'unit_id' => $unitDoc['_id'],
        'revoked_at' => null,
        'used_at' => null,
        'expires_at' => ['$gt' => new DateTime()]
    ]);

    $units[] = [
        'id' => (string) $unitDoc['_id'],
        'unit_number' => $unitDoc['unit_number'],
        'property_name' => $propertyName,
        'building_name' => null, // Will be populated if building_id exists
        'size_dimensions' => $unitDoc['size_dimensions'] ?? null,
        'monthly_rent' => $unitDoc['monthly_rent'] ?? 0,
        'status' => 'Vacant',
        'prepaid_meter_number' => $unitDoc['prepaid_meter_number'] ?? null,
    ];
}

// Determine if all units across all non-archived properties are occupied
$totalUnits = $unitsCollection->countDocuments([
    'archived_at' => null,
    'property_id' => ['$in' => $validPropertyIds]
]);
$vacantCount = count($units);
$fullyOccupied = $totalUnits > 0 && $vacantCount === 0;

$message = $fullyOccupied
    ? 'All units are currently occupied. Please check back later or contact the property manager for upcoming availability.'
    : ($vacantCount === 1 ? 'One unit is available for viewing.' : "$vacantCount units are available for viewing.");

echo json_encode([
    'units' => $units,
    'fully_occupied' => $fullyOccupied,
    'message' => $message,
]);
