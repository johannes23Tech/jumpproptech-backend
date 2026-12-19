<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/mailer.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/rent.php';
require_once __DIR__ . '/../../config/leases.php';

$expected = getenv('CRON_SECRET');
if ($expected === false || strlen($expected) < 16) {
    http_response_code(403);
    exit("Unauthorized");
}

// Read the secret from a header, never from the query string: URLs end up in
// access logs, proxy logs, monitoring tools and browser history.
$secret = '';
if (!empty($_SERVER['HTTP_X_CRON_SECRET'])) {
    $secret = (string) $_SERVER['HTTP_X_CRON_SECRET'];
} else {
    $authHeader = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    if (stripos($authHeader, 'Bearer ') === 0) {
        $secret = substr($authHeader, 7);
    }
}

// Temporary migration escape hatch only. Leave this unset in production.
if ($secret === '' && getenv('CRON_ALLOW_QUERY_SECRET') === '1') {
    $secret = (string) ($_GET['key'] ?? '');
}

if ($secret === '' || !hash_equals($expected, $secret)) {
    http_response_code(403);
    exit("Unauthorized");
}

header('Cache-Control: no-store');

$e = static function ($value): string {
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
};

$nextMonth = date('Y-m-01', strtotime('+1 month'));

$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');

$sent = 0;
$failed = 0;
$generated = 0;

foreach ($tenantsCol->find([]) as $tenant) {
    $tenant = docToArray($tenant);
    if (!security_is_email($tenant['email'] ?? '')) {
        $failed++;
        continue;
    }

    $unit = !empty($tenant['unit_id']) ? $unitsCol->findOne(['legacy_id' => (int) $tenant['unit_id']]) : null;
    $property = $unit && !empty($unit['property_id']) ? $propertiesCol->findOne(['legacy_id' => (int) $unit['property_id']]) : null;

    // Make sure the upcoming month's obligation exists before invoicing.
    $lease = lease_current((int) ($tenant['legacy_id'] ?? 0));
    if ($lease !== null && ($lease['status'] ?? '') === 'active') {
        $generated += rent_generate_obligations_mongo(
            (int) $tenant['legacy_id'],
            (int) ($tenant['unit_id'] ?? 0),
            (int) ($lease['legacy_id'] ?? 0),
            (string) normalize_bson($lease['start_date'] ?? ''),
            (string) normalize_bson($lease['end_date'] ?? ''),
            (float) ($lease['monthly_rent'] ?? 0),
            (int) ($tenant['rent_due_day'] ?? 1)
        );
    }

    // Escape every database value before building the HTML email.
    $body = "
        <div style='font-family: Arial; padding: 20px; border: 1px solid #ddd;'>
            <h2 style='color: #C5A059;'>Jump PropTech Invoice</h2>
            <p>Hi {$e($tenant['name'] ?? '')},</p>
            <p>Your rent invoice for the upcoming month is now available.</p>
            <ul>
                <li><strong>Property:</strong> {$e($property['name'] ?? '')} - Unit {$e($unit['unit_number'] ?? '')}</li>
                <li><strong>Amount Due:</strong> R {$e($tenant['monthly_rent'] ?? 0)}</li>
                <li><strong>Due Date:</strong> 1st of next month</li>
            </ul>
            <p>Please log into your tenant portal to view your statement.</p>
        </div>
    ";

    if (sendEmail($tenant['email'], "Rent Invoice - " . date('F Y', strtotime('+1 month')), $body)) {
        $sent++;
    } else {
        $failed++;
    }
}

audit_log(null, 'system.invoices.sent', [
    'meta' => ['sent' => $sent, 'failed' => $failed, 'month' => $nextMonth, 'obligations_generated' => $generated],
]);

json_out(["message" => "Invoices sent", "count" => $sent, "failed" => $failed]);
