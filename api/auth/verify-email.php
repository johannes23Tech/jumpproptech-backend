<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';

$data = $_GET ?? [];

$token = isset($data['token']) && is_string($data['token']) ? trim((string) $data['token']) : '';

if ($token === '') {
    security_json_response(400, ['message' => 'Verification token is required.']);
}

$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$ipLock = $rateCol->findOne([
    'bucket' => 'verify_email_ip',
    'identifier' => hash('sha256', 'verify_email|ip|' . $ip),
    'locked_until' => ['$gt' => $now],
]);
if ($ipLock) {
    security_json_response(429, ['message' => 'Too many attempts. Please try again later.']);
}

$usersCol = getCollection('users');
$user = $usersCol->findOne([
    'email_verify_token' => $token,
    'email_verify_expires_at' => ['$gt' => new DateTime()],
]);

if (!$user) {
    $rateCol->updateOne(
        ['bucket' => 'verify_email_ip', 'identifier' => hash('sha256', 'verify_email|ip|' . $ip)],
        ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
        ['upsert' => true]
    );
    $attempts = $rateCol->findOne([
        'bucket' => 'verify_email_ip',
        'identifier' => hash('sha256', 'verify_email|ip|' . $ip),
    ]);
    if ($attempts && (int) ($attempts['attempts'] ?? 0) >= 10) {
        $lockUntil = (clone $now)->modify('+3600 seconds');
        $rateCol->updateOne(
            ['bucket' => 'verify_email_ip', 'identifier' => hash('sha256', 'verify_email|ip|' . $ip)],
            ['$set' => ['locked_until' => $lockUntil]]
        );
    }
    security_json_response(400, ['message' => 'Invalid or expired verification token.']);
}

$usersCol->updateOne(
    ['_id' => $user['_id']],
    [
        '$set' => [
            'email_verified' => true,
            'email_verify_token' => null,
            'email_verify_expires_at' => null,
            'updated_at' => new DateTime(),
        ],
    ]
);

audit_log((int) ($user['legacy_id'] ?? 0), 'auth.email_verified', [
    'entity_type' => 'user',
    'entity_id' => (int) ($user['legacy_id'] ?? 0),
    'outcome' => 'success'
]);

security_json_response(200, [
    'message' => 'Email verified successfully. You can now log in.',
]);