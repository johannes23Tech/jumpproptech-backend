<?php
// api/public/unit.php
//
// Public, unauthenticated endpoint for individual unit QR code landing pages.
//
// GET  ?token=<raw>   -> returns unit details for the public unit page
//
// Security: rate-limited per client IP. Returns only public unit details
// — no tenant or financial data.

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/onboarding.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

// Rate limit public lookups.
$retry = security_rate_limit_retry($conn, 'public_unit_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit($conn, 'public_unit_lookup', $ip, 60, 3600, 900);

$token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';

if ($token === '') {
    security_json_response(400, ['message' => 'A token is required.']);
}

// Find the active unit-scoped token.
$unit = onboarding_find_active_token($conn, $token);

if ($unit === null) {
    security_json_response(404, [
        'message' => 'This unit QR link is invalid, expired or already used. Please contact the office for a new QR code.',
    ]);
}

// Fetch full unit details including photos/amenities if available.
$stmt = $conn->prepare(
    "SELECT u.id, u.unit_number, u.size_dimensions, u.monthly_rent, u.prepaid_meter_number,
            u.status, u.archived_at,
            p.id AS property_id, p.name AS property_name, p.address AS property_address,
            b.id AS building_id, b.name AS building_name
     FROM units u
     JOIN properties p ON u.property_id = p.id
     LEFT JOIN buildings b ON u.building_id = b.id
     WHERE u.id = :unit_id
       AND u.archived_at IS NULL
       AND p.archived_at IS NULL
     LIMIT 1"
);
$stmt->execute([':unit_id' => $unit['unit_id']]);
$unitRow = $stmt->fetch(PDO::FETCH_ASSOC);

if (!$unitRow) {
    security_json_response(404, ['message' => 'Unit not found.']);
}

if ((string) $unitRow['status'] !== 'Vacant') {
    security_json_response(409, [
        'message' => 'This unit is no longer available.',
        'status' => $unitRow['status'],
    ]);
}

// Try to fetch unit photos from a photos table if it exists.
$photos = [];
try {
    $photoStmt = $conn->prepare(
        "SELECT id, photo_url, caption, is_primary
         FROM unit_photos
         WHERE unit_id = :unit_id
         ORDER BY is_primary DESC, id ASC
         LIMIT 10"
    );
    $photoStmt->execute([':unit_id' => $unitRow['id']]);
    $photos = $photoStmt->fetchAll(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    // Table may not exist — that's fine, photos are optional.
}

echo json_encode([
    'unit' => [
        'id' => (int) $unitRow['id'],
        'unit_number' => $unitRow['unit_number'],
        'property_id' => (int) $unitRow['property_id'],
        'property_name' => $unitRow['property_name'],
        'property_address' => $unitRow['property_address'],
        'building_id' => $unitRow['building_id'] !== null ? (int) $unitRow['building_id'] : null,
        'building_name' => $unitRow['building_name'],
        'size_dimensions' => $unitRow['size_dimensions'],
        'monthly_rent' => (float) $unitRow['monthly_rent'],
        'prepaid_meter_number' => $unitRow['prepaid_meter_number'],
        'status' => $unitRow['status'],
    ],
    'photos' => array_map(function (array $photo) {
        return [
            'id' => (int) $photo['id'],
            'photo_url' => $photo['photo_url'],
            'caption' => $photo['caption'],
            'is_primary' => (int) $photo['is_primary'],
        ];
    }, $photos),
    'token' => $token,
]);
