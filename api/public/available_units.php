<?php
// api/public/available_units.php
//
// Public, unauthenticated endpoint used by the marketing QR landing page.
//
// GET  -> lists all vacant (available) units and whether the property is fully occupied
//
// Security: rate-limited per client IP. Returns only public unit details
// (number, property, size, rent) — no tenant or financial data.

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';

$ip = security_client_ip();

// Rate limit public lookups to prevent scraping.
$retry = security_rate_limit_retry($conn, 'available_units_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit($conn, 'available_units_lookup', $ip, 60, 3600, 900);

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

// ---------------------------------------------------------------------------
// GET: list vacant units
// ---------------------------------------------------------------------------
$stmt = $conn->query(
    "SELECT u.id, u.unit_number, u.size_dimensions, u.monthly_rent, u.prepaid_meter_number,
            p.name AS property_name, b.name AS building_name
     FROM units u
     JOIN properties p ON u.property_id = p.id
     LEFT JOIN buildings b ON u.building_id = b.id
     WHERE u.status = 'Vacant'
       AND u.archived_at IS NULL
       AND p.archived_at IS NULL
     ORDER BY p.name ASC, u.unit_number ASC"
);
$units = $stmt->fetchAll(PDO::FETCH_ASSOC);

// Determine if all units across all non-archived properties are occupied.
$totalStmt = $conn->query(
    "SELECT COUNT(*) AS total_units
     FROM units u
     JOIN properties p ON u.property_id = p.id
     WHERE u.archived_at IS NULL
       AND p.archived_at IS NULL"
);
$totalUnits = (int) $totalStmt->fetchColumn();

$vacantCount = count($units);
$fullyOccupied = $totalUnits > 0 && $vacantCount === 0;

$message = $fullyOccupied
    ? 'All units are currently occupied. Please check back later or contact the property manager for upcoming availability.'
    : ($vacantCount === 1 ? 'One unit is available for viewing.' : "$vacantCount units are available for viewing.");

echo json_encode([
    'units' => array_map(function (array $unit) {
        return [
            'id' => (int) $unit['id'],
            'unit_number' => $unit['unit_number'],
            'property_name' => $unit['property_name'],
            'building_name' => $unit['building_name'],
            'size_dimensions' => $unit['size_dimensions'],
            'monthly_rent' => (float) $unit['monthly_rent'],
            'status' => 'Vacant',
            'prepaid_meter_number' => $unit['prepaid_meter_number'],
        ];
    }, $units),
    'fully_occupied' => $fullyOccupied,
    'message' => $message,
]);
