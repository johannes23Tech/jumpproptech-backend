<?php
// api/public/contract_form.php
//
// Public, unauthenticated endpoint used after a viewing is booked.
//
// GET  ?unit_id=X  -> returns the digital contract (Google Form) URL for a unit
//
// Security: rate-limited per client IP. Only returns the form URL and
// contract reference — no tenant or financial data.

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$contractFormsCollection = getCollection('contract_forms');
$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');

// Rate limit public lookups
$retry = security_rate_limit_retry('contract_form_lookup', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
}
security_rate_limit_hit('contract_form_lookup', $ip, 60, 3600, 900);

$unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
if ($unitId === false || $unitId < 1) {
    security_json_response(400, ['message' => 'A valid unit id is required.']);
}

// Verify the unit exists and is vacant
$unitDoc = $unitsCollection->findOne(['legacy_id' => $unitId, 'status' => 'Vacant', 'archived_at' => null]);
if (!$unitDoc) {
    security_json_response(404, ['message' => 'Unit not found.']);
}

$property = $propertiesCollection->findOne(['legacy_id' => (int) ($unitDoc['property_id'] ?? 0)]);
$propertyName = $property['name'] ?? '';

// Find the active contract form for this unit
$formDoc = $contractFormsCollection->findOne(
    ['unit_id' => $unitId, 'is_active' => true],
    ['sort' => ['legacy_id' => -1]]
);

if (!$formDoc || empty($formDoc['google_form_url'])) {
    security_json_response(404, [
        'message' => 'No digital contract form is available for this unit yet.',
    ]);
}

json_out([
    'unit_id' => $unitId,
    'unit_number' => $unitDoc['unit_number'] ?? null,
    'property_name' => $propertyName,
    'google_form_url' => $formDoc['google_form_url'],
    'contract_id' => isset($formDoc['lease_contract_id']) ? (int) $formDoc['lease_contract_id'] : null,
    'contract_reference' => $formDoc['contract_reference'] ?? null,
    'title' => $formDoc['title'] ?? null,
    'description' => $formDoc['description'] ?? null,
]);
