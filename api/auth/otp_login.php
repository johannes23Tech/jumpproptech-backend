<?php
// api/auth/otp_login.php — Verify SMS OTP and issue JWT
//
// POST /api/auth/otp_login.php
// Body: { otp_token, code }
//
// Verifies the SMS OTP sent during login and issues a JWT access token.

declare(strict_types=1);

require_once '../../config/db.php';
require_once '../../config/jwt.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/permissions.php';
require_once '../../config/sessions.php';
require_once '../../config/sms.php';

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

// Rate limit per IP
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

// Find user with matching, non-expired OTP token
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
    if ($attempts && (int) ($attempts['attempts'] ?? 0) >= SMS_OTP_MAX_ATTEMPTS) {
        $lockUntil = (clone $now)->modify('+3600 seconds');
        $rateCol->updateOne(
            ['bucket' => 'otp_login_ip', 'identifier' => hash('sha256', 'otp_login|ip|' . $ip)],
            ['$set' => ['locked_until' => $lockUntil]]
        );
    }
    security_json_response(400, ['message' => 'Invalid or expired verification code.']);
}

// Verify OTP code
$otpHash = $user['sms_otp_hash'] ?? null;
$otpAttempts = (int) ($user['sms_otp_attempts'] ?? 0);

if (!$otpHash || !sms_verify_otp($code, $otpHash)) {
    // Increment failed attempts
    $usersCol->updateOne(
        ['_id' => $user['_id']],
        ['$inc' => ['sms_otp_attempts' => 1]]
    );

    if ($otpAttempts + 1 >= SMS_OTP_MAX_ATTEMPTS) {
        // Invalidate OTP token after too many attempts
        $usersCol->updateOne(
            ['_id' => $user['_id']],
            [
                '$set' => [
                    'sms_otp_token' => null,
                    'sms_otp_hash' => null,
                    'sms_otp_expires_at' => null,
                    'sms_otp_attempts' => 0,
                ],
            ]
        );
        security_json_response(400, ['message' => 'Too many failed attempts. Please request a new code.']);
    }
    security_json_response(400, ['message' => 'Invalid verification code.']);
}

// OTP verified successfully — clear OTP data and issue JWT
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

// Clear OTP rate limit
$rateCol->deleteOne([
    'bucket' => 'otp_login_ip',
    'identifier' => hash('sha256', 'otp_login|ip|' . $ip),
]);

audit_log(
    (int) ($user['legacy_id'] ?? 0),
    'auth.sms_otp_login',
    ['entity_type' => 'user', 'entity_id' => (int) ($user['legacy_id'] ?? 0), 'outcome' => 'success']
);

// Mint JWT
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
