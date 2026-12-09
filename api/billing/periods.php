<?php
// api/billing/periods.php — MongoDB native
//
// Server-side billing period list. Returns an ordered array of periods with
// their access state and allowed actions, computed entirely server-side in
// the canonical billing timezone (Africa/Johannesburg).
//
// GET /api/billing/periods
//   Query: ?tenant_id=<id>  (staff only; tenants see their own)
//   Response:
//     { "currentPeriodKey": "2026-07", "periods": [...] }

declare(strict_types=1);

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/billing_period.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$isStaff = permission_is_staff($actor);

// Resolve the tenant whose periods are being requested.
$targetTenantId = null;
if ($isStaff) {
    $rawTenantId = isset($_GET['tenant_id']) && is_string($_GET['tenant_id'])
        ? trim((string) $_GET['tenant_id'])
        : null;
    if ($rawTenantId !== null && $rawTenantId !== '') {
        $parsed = filter_var($rawTenantId, FILTER_VALIDATE_INT);
        if ($parsed === false || $parsed < 1) {
            security_json_response(400, ['message' => 'A valid tenant_id is required.']);
        }
        $targetTenantId = (int) $parsed;
    }
} else {
    // Tenants see only their own periods.
    $tenantsCol = getCollection('tenants');
    $doc = $tenantsCol->findOne(['user_id' => (int) $user->user_id]);
    $targetTenantId = $doc ? (int) ($doc['legacy_id'] ?? $doc['_id']) : null;
}

if ($targetTenantId === null) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

// Staff need payments.view to list another tenant's periods.
if ($isStaff && $targetTenantId !== null) {
    permission_require($actor, 'payments.view');
}

// Fetch rent records for the tenant, indexed by period key.
$rentCol = getCollection('rent_records');
$cursor = $rentCol->find(['tenant_id' => $targetTenantId], ['sort' => ['month_for' => 1]]);

$invoices = [];
foreach ($cursor as $record) {
    $record = docToArray($record);
    $periodKey = isset($record['month_for']) ? substr((string) $record['month_for'], 0, 7) : null;
    if ($periodKey !== null) {
        $invoices[$periodKey] = $record;
    }
}

// Build the period list server-side.
$periods = billing_periods($invoices);

json_out([
    'currentPeriodKey' => currentPeriodKey(),
    'periods' => $periods,
]);
exit();
