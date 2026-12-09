<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/mailer.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$data = json_decode(file_get_contents("php://input"));

if (!is_object($data)) {
    security_json_response(400, ["message" => "Invalid request body."]);
}

$rentId = isset($data->rent_id) ? filter_var($data->rent_id, FILTER_VALIDATE_INT) : false;
$receiptNumber = isset($data->receipt_number) ? trim((string) $data->receipt_number) : '';

if ((!$rentId || $rentId < 1) && $receiptNumber === '') {
    security_json_response(400, ["message" => "A rent record id or receipt number is required."]);
}

// Resolve the record from the database. The recipient email is never taken
// from the request: it is the tenant's registered address.
$rentCol = getCollection('rent_records');
$filter = $rentId ? ['legacy_id' => (int) $rentId] : ['receipt_number' => $receiptNumber];
$rentRecord = $rentCol->findOne($filter);
if (!$rentRecord) {
    security_json_response(404, ["message" => "Receipt not found."]);
}
$rentRecord = docToArray($rentRecord);

$tenant = getCollection('tenants')->findOne(['legacy_id' => (int) ($rentRecord['tenant_id'] ?? 0)]);
$tenant = $tenant ? docToArray($tenant) : null;
$tenantUser = $tenant ? getCollection('users')->findOne(['legacy_id' => (int) ($tenant['user_id'] ?? 0)]) : null;
$unit = !empty($rentRecord['unit_id']) ? getCollection('units')->findOne(['legacy_id' => (int) $rentRecord['unit_id']]) : null;

$record = [
    'id' => (int) ($rentRecord['legacy_id'] ?? 0),
    'receipt_number' => $rentRecord['receipt_number'] ?? null,
    'status' => $rentRecord['status'] ?? null,
    'amount' => $rentRecord['amount'] ?? 0,
    'paid_date' => normalize_bson($rentRecord['paid_date'] ?? null),
    'tenant_user_id' => $tenant ? (int) ($tenant['user_id'] ?? 0) : null,
    'tenant_email' => $tenantUser['email'] ?? ($tenant['email'] ?? null),
];

// Authorization: the tenant may request their own receipt; staff need
// payments.view and see the company-wide register.
$allowed = false;
if ($user->role === 'tenant') {
    $allowed = (int) $record['tenant_user_id'] === (int) $user->user_id;
} elseif (permission_can($actor, 'payments.view')) {
    $allowed = true;
}

if (!$allowed) {
    security_json_response(404, ["message" => "Receipt not found."]);
}

if ($record['status'] !== 'Paid' || empty($record['receipt_number'])) {
    security_json_response(400, ["message" => "A receipt is only available once payment has been recorded."]);
}

if (empty($record['tenant_email']) || !security_is_email($record['tenant_email'])) {
    security_json_response(422, ["message" => "The tenant has no valid email address on file."]);
}

// Cap outbound receipt emails per user to prevent mail abuse.
$retryAfter = security_rate_limit_retry('send_receipt', (string) $user->user_id);
if ($retryAfter > 0) {
    security_json_response(
        429,
        ["message" => "Too many receipt emails. Please try again later."],
        ["Retry-After" => (string) $retryAfter]
    );
}

$safeReceipt = htmlspecialchars($record['receipt_number'], ENT_QUOTES, 'UTF-8');
$safeAmount = htmlspecialchars(number_format((float) $record['amount'], 2), ENT_QUOTES, 'UTF-8');
$safeDate = htmlspecialchars((string) $record['paid_date'], ENT_QUOTES, 'UTF-8');
$subject = 'Payment Receipt - ' . str_replace(["\r", "\n"], '', $record['receipt_number']);

$emailBody = "
    <div style='font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #E5DDCD; border-radius: 8px;'>
        <h2 style='color: #C5A059;'>Jump PropTech Payment Receipt</h2>
        <p>Thank you for your payment. Your receipt details are below:</p>
        <div style='background: #FAF7F2; padding: 20px; border-radius: 8px; margin: 20px 0;'>
            <p style='margin: 5px 0;'><strong>Receipt Number:</strong> {$safeReceipt}</p>
            <p style='margin: 5px 0;'><strong>Amount:</strong> {$safeAmount}</p>
            <p style='margin: 5px 0;'><strong>Paid On:</strong> {$safeDate}</p>
            <p style='margin: 5px 0;'><strong>Status:</strong> <span style='color: #2E7D32; font-weight: bold;'>PAID</span></p>
        </div>
        <p>You can log in to your tenant portal to download the official PDF copy of this receipt.</p>
        <br>
        <p style='font-size: 12px; color: #888; text-align: center;'>Smarter Property Management. Stronger Communities.</p>
    </div>
";

$emailSent = sendEmail($record['tenant_email'], $subject, $emailBody);

// Count this send whether it succeeded or not.
security_rate_limit_hit('send_receipt', (string) $user->user_id, 10, 900, 900);

if ($emailSent) {
    audit_log((int) $user->user_id, 'receipt.emailed', [
        'entity_type' => 'rent_record',
        'entity_id' => (int) $record['id'],
        'meta' => ['receipt_number' => $record['receipt_number']],
    ]);
    security_json_response(200, ["message" => "Receipt emailed successfully!"]);
}

audit_log((int) $user->user_id, 'receipt.email_failed', [
    'entity_type' => 'rent_record',
    'entity_id' => (int) $record['id'],
    'outcome' => 'failure',
]);

error_log('Receipt email could not be sent for rent record ' . $record['id']);
security_json_response(500, ["message" => "Failed to send email."]);
