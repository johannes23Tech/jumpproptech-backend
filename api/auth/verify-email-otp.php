<?php
// api/auth/verify-email-otp.php
//
// Verifies a 6-digit email verification code and marks the account email as
// verified. The code is compared against its stored bcrypt hash — never
// compared as plaintext — then single-use invalidated.
//
// Frontend flow:
//   POST { email, code }  ->  email_verified = true  ->  redirect to Login
//
// Related: send-email-otp.php

declare(strict_types=1);

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';

const EMAIL_OTP_MAX_ATTEMPTS = 5;
const EMAIL_OTP_LOCK_SECONDS = 3600;

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['email']) || !is_string($data['email']) || trim($data['email']) === ''
    || !isset($data['code']) || !is_string($data['code'])) {
    security_json_response(400, ['message' => 'Email address and verification code are required.']);
}

$email = strtolower(trim((string) $data['email']));
$code = trim((string) $data['code']);

if (!preg_match('/^\d{6}$/', $code)) {
    security_json_response(400, ['message' => 'Code must be a 6-digit number.']);
}

if (!security_is_email($email)) {
    security_json_response(400, ['message' => 'Please enter a valid email address.']);
}

$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$ipLock = $rateCol->findOne([
    'bucket' => 'email_otp_verify_ip',
    'identifier' => hash('sha256', 'verify_email_otp|ip|' . $ip),
    'locked_until' => ['$gt' => $now],
]);
if ($ipLock) {
    security_json_response(429, ['message' => 'Too many attempts. Please try again later.']);
}

$usersCol = getCollection('users');
$user = $usersCol->findOne(['email' => $email]);

// Generic failure message: never reveal whether the account or code exists.
$invalidMessage = 'Invalid or expired verification code.';

if (!$user) {
    security_rate_limit_hit('email_otp_verify_ip', $ip, EMAIL_OTP_MAX_ATTEMPTS, 3600, EMAIL_OTP_LOCK_SECONDS);
    audit_log(null, 'auth.email_otp.verify_denied', [
        'actor_email' => $email,
        'outcome' => 'failure',
        'meta' => ['reason' => 'no_account'],
    ]);
    security_json_response(400, ['message' => $invalidMessage]);
}

if ((int) ($user['email_verified'] ?? 0) === 1) {
    security_json_response(200, [
        'message' => 'This email address is already verified. You can log in.',
        'email_verified' => true,
    ]);
}

$otpsCol = getCollection('email_otps');
$otp = $otpsCol->findOne([
    'email' => $email,
    'used' => false,
    'expires_at' => ['$gt' => $now],
], ['sort' => ['created_at' => -1]]);

if (!$otp || !password_verify($code, $otp['code_hash'] ?? '')) {
    $otpAttempts = (int) ($otp['attempts'] ?? 0) + 1;
    $update = ['$inc' => ['attempts' => 1]];
    if ($otpAttempts >= EMAIL_OTP_MAX_ATTEMPTS) {
        $update['$set'] = ['used' => true];
    }
    $otpsCol->updateOne(['_id' => $otp['_id']], $update);

    security_rate_limit_hit('email_otp_verify_ip', $ip, EMAIL_OTP_MAX_ATTEMPTS, 3600, EMAIL_OTP_LOCK_SECONDS);

    audit_log((int) ($user['legacy_id'] ?? 0), 'auth.email_otp.verify_denied', [
        'entity_type' => 'user',
        'entity_id' => (int) ($user['legacy_id'] ?? 0),
        'outcome' => 'failure',
        'meta' => ['reason' => 'invalid_code'],
    ]);

    security_json_response(400, ['message' => $invalidMessage]);
}

// Single-use: mark the code as consumed.
$otpsCol->updateOne(
    ['_id' => $otp['_id']],
    ['$set' => ['used' => true, 'used_at' => $now]]
);

// Mark the account email as verified and clear any legacy verify token.
$usersCol->updateOne(
    ['_id' => $user['_id']],
    [
        '$set' => [
            'email_verified' => true,
            'email_verify_token' => null,
            'email_verify_expires_at' => null,
            'updated_at' => $now,
        ],
    ]
);

audit_log((int) ($user['legacy_id'] ?? 0), 'auth.email_otp.verified', [
    'entity_type' => 'user',
    'entity_id' => (int) ($user['legacy_id'] ?? 0),
    'outcome' => 'success',
]);

security_json_response(200, [
    'message' => 'Email verified successfully. You can now log in.',
    'email_verified' => true,
]);
