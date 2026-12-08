<?php
// api/billing/periods.php
//
// Server-side billing period list. Returns an ordered array of periods with
// their access state and allowed actions, computed entirely server-side in
// the canonical billing timezone (Africa/Johannesburg).
//
// The frontend MUST render from this response and MUST NOT compute period
// state or "is this the current month" from the device clock.
//
// GET /api/billing/periods
//   Query: ?tenant_id=<id>  (staff only; tenants see their own)
//   Response:
//     {
//       "currentPeriodKey": "2026-07",
//       "periods": [
//         {
//           "periodKey": "2026-06",
//           "state": "PAST_VIEW | PAST_RESTRICTED | CURRENT | CURRENT_GRACE | LOCKED | HIDDEN",
//           "actions": { "viewReceipt": bool, "payNow": bool, "unlockOn": "YYYY-MM-DD|null" },
//           "summary": "Paid · receipt available" | null
//         },
//         ...
//       ]
//     }

declare(strict_types=1);

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/rent.php';
require_once '../config/billing_period.php';
require_once '../middleware/check_role.php';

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
    $stmt = $conn->prepare('SELECT id FROM tenants WHERE user_id = :user_id ORDER BY id ASC LIMIT 1');
    $stmt->execute([':user_id' => (int) $user->user_id]);
    $id = $stmt->fetchColumn();
    $targetTenantId = $id === false ? null : (int) $id;
}

if ($targetTenantId === null) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

// Staff need payments.view to list another tenant's periods.
if ($isStaff && $targetTenantId !== null) {
    permission_require($actor, 'payments.view');
}

// Fetch rent records for the tenant, indexed by period key.
$invoices = [];
$stmt = $conn->prepare(
    "SELECT r.id, r.tenant_id, r.unit_id, r.lease_id, r.month_for, r.due_date,
            r.amount, r.status, r.payment_method, r.paid_date, r.receipt_number
     FROM rent_records r
     WHERE r.tenant_id = :tenant_id
     ORDER BY r.month_for ASC"
);
$stmt->execute([':tenant_id' => $targetTenantId]);
foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $record) {
    $periodKey = date('Y-m', strtotime((string) $record['month_for']));
    // Keep the most recent record per period (there should only be one).
    $invoices[$periodKey] = $record;
}

// Build the period list server-side.
$periods = billing_periods($invoices);

echo json_encode([
    'currentPeriodKey' => currentPeriodKey(),
    'periods' => $periods,
]);
exit();
