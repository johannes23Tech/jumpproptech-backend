<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../config/sms.php';

use MongoDB\BSON\ObjectId;

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['otp_token']) || !is_string($data['otp_token'])
    || !isset($data['code']) || !is_string($data['code'])) {
    security_json_response(400, ['message' => 'OTP token and code are required.']);
}

$otpToken = trim((string) $data['otp_token']);
$code = trim((string) $data['code']);

if (!preg_match('/^\d{6}$/', $code)) {
    security_json_response(400, ['message' => 'Code must be a 6-digit number.']);
}

$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$ipLock = $rateCol->findOne([
    'bucket' => 'otp_login_ip',
    'identifier' => hash('sha256', 'otp_login|ip|' . $ip),
    'locked_until' => ['$gt' => $now],
]);
if ($ipLock) {
    security_json_response(429, ['message' => 'Too many attempts. Please try again later.']);
}

$usersCol = getCollection('users');
$user = $usersCol->findOne([
    'sms_otp_token' => $otpToken,
    'sms_otp_expires_at' => ['$gt' => $now],
]);

if (!$user) {
    $rateCol->updateOne(
        ['bucket' => 'otp_login_ip', 'identifier' => hash('sha256', 'otp_login|ip|' . $ip)],
        ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
        ['upsert' => true]
    );
    $attempts = $rateCol->findOne([
        'bucket' => 'otp_login_ip',
        'identifier' => hash('sha256', 'otp_login|ip|' . $ip),
    ]);
    if ($attempts && (int) ($attempts['attempts'] ?? 0) >= 5) {
        $lockUntil = (clone $now)->modify('+3600 seconds');
        $rateCol->updateOne(
            ['bucket' => 'otp_login_ip', 'identifier' => hash('sha256', 'otp_login|ip|' . $ip)],
            ['$set' => ['locked_until' => $lockUntil]]
        );
    }
    security_json_response(400, ['message' => 'Invalid or expired verification code.']);
}

$otpHash = $user['sms_otp_hash'] ?? null;
$otpAttempts = (int) ($user['sms_otp_attempts'] ?? 0);

if (!$otpHash || !sms_verify_otp($code, $otpHash)) {
    $usersCol->updateOne(
        ['_id' => $user['_id']],
        ['$inc' => ['sms_otp_attempts' => 1]]
    );

    if ($otpAttempts + 1 >= 5) {
        $usersCol->updateOne(
            ['_id' => $user['_id']],
            [
                '$set' => [
                    'sms_otp_token' => null,
                    'sms_otp_hash' => null,
                    'sms_otp_expires_at' => null,
                    'sms_otp_attempts' => 0,
                ]
            ]
        );
        security_json_response(400, ['message' => 'Too many failed attempts. Please request a new code.']);
    }
    security_json_response(400, ['message' => 'Invalid verification code.']);
}

$usersCol->updateOne(
    ['_id' => $user['_id']],
    [
        '$set' => [
            'sms_otp_token' => null,
            'sms_otp_hash' => null,
            'sms_otp_expires_at' => null,
            'sms_otp_attempts' => 0,
            'updated_at' => $now,
        ],
    ]
);

$rateCol->deleteOne(
    ['bucket' => 'otp_login_ip', 'identifier' => hash('sha256', 'otp_login|ip|' . $ip)],
);

audit_log((int) ($user['legacy_id'] ?? 0), 'auth.sms_otp_login', [
    'entity_type' => 'user',
    'entity_id' => (int) ($user['legacy_id'] ?? 0),
    'outcome' => 'success'
]);

require_once __DIR__ . '/../../config/jwt.php';
require_once __DIR__ . '/../../config/permissions.php';

$mint = jwt_mint_access_token([
    'id' => (int) ($user['legacy_id'] ?? 0),
    'role' => $user['role'] ?? 'tenant',
    'token_version' => (int) ($user['token_version'] ?? 0),
]);

security_json_response(200, [
    "message" => "Login successful.",
    "token" => $mint['token'],
    "user" => permission_user_payload([
        'id' => (int) ($user['legacy_id'] ?? 0),
        'full_name' => $user['full_name'] ?? '',
        'email' => $user['email'] ?? '',
        'role' => $user['role'] ?? 'tenant',
        'staff_role' => $user['staff_role'] ?? null,
        'account_type' => $user['account_type'] ?? 'tenant',
        'permissions' => $user['permissions'] ?? [],
    ]),
]);