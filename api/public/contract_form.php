<?php
// api/public/contract_form.php
//
// Public, unauthenticated endpoint used after a viewing is booked.
//
// GET  ?unit_id=X  -> returns the digital contract (Google Form) URL for a unit
//
// Security: rate-limited per client IP. Only returns the form URL and
// contract reference — no tenant or financial data.

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

// Rate limit public lookups.
$retry = security_rate_limit_retry($conn, 'contract_form_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit($conn, 'contract_form_lookup', $ip, 60, 3600, 900);

$unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
if ($unitId === false || $unitId < 1) {
    security_json_response(400, ['message' => 'A valid unit id is required.']);
}

// Verify the unit exists and is vacant.
$unitStmt = $conn->prepare(
    "SELECT u.id, u.unit_number, p.name AS property_name, u.status
     FROM units u
     JOIN properties p ON u.property_id = p.id
     WHERE u.id = :unit_id
       AND u.archived_at IS NULL
       AND p.archived_at IS NULL
     LIMIT 1"
);
$unitStmt->execute([':unit_id' => $unitId]);
$unit = $unitStmt->fetch(PDO::FETCH_ASSOC);

if (!$unit) {
    security_json_response(404, ['message' => 'Unit not found.']);
}
if ((string) $unit['status'] !== 'Vacant') {
    security_json_response(409, ['message' => 'This unit is not available.']);
}

// Find the active contract form for this unit.
$formStmt = $conn->prepare(
    "SELECT cf.id, cf.unit_id, cf.lease_contract_id, cf.google_form_url,
            cf.title, cf.description, cf.contract_reference, cf.is_active
     FROM contract_forms cf
     WHERE cf.unit_id = :unit_id
       AND cf.is_active = 1
     ORDER BY cf.id DESC
     LIMIT 1"
);
$formStmt->execute([':unit_id' => $unitId]);
$form = $formStmt->fetch(PDO::FETCH_ASSOC);

if (!$form || empty($form['google_form_url'])) {
    security_json_response(404, [
        'message' => 'No digital contract form is available for this unit yet.',
    ]);
}

echo json_encode([
    'unit_id' => (int) $form['unit_id'],
    'unit_number' => $unit['unit_number'],
    'property_name' => $unit['property_name'],
    'google_form_url' => $form['google_form_url'],
    'contract_id' => $form['lease_contract_id'] !== null ? (int) $form['lease_contract_id'] : null,
    'contract_reference' => $form['contract_reference'],
    'title' => $form['title'],
    'description' => $form['description'],
]);
