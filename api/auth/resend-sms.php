<?php
// api/auth/resend-sms.php — Resend SMS verification code
//
// POST /api/auth/resend-sms.php
// Body: { phone_number }
//
// Rate limited: max 3 per hour per phone number + IP.

declare(strict_types=1);

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/sms.php';
require_once '../../config/audit.php';

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['phone_number']) || !is_string($data['phone_number'])) {
    security_json_response(400, ['message' => 'Phone number is required.']);
}

$phone = sms_normalize_phone((string) $data['phone_number']);
if ($phone === null) {
    security_json_response(400, ['message' => 'Invalid phone number format. Use E.164 format (e.g. +27821234567).']);
}

$ip = security_client_ip();

// Check rate limit
$retryAfter = sms_rate_limit_retry($phone, $ip);
if ($retryAfter > 0) {
    security_json_response(429, [
        'message' => 'Too many SMS requests. Please try again later.',
        'retry_after' => $retryAfter,
    ]);
}

// Find user by phone number
$usersCol = getCollection('users');
$user = $usersCol->findOne(['phone_number' => $phone]);

// Generic response regardless of whether user exists (prevents enumeration)
if (!$user || (int) ($user['phone_verified'] ?? 0) === 1) {
    security_json_response(200, [
        'message' => 'If an unverified account exists for this phone number, a verification code has been sent.',
    ]);
}

// Generate SMS OTP
$otpCode = sms_generate_otp();
$otpHash = sms_hash_otp($otpCode);
$expiresAt = (clone $now = new DateTime())->modify('+10 minutes');

// Send SMS
$smsResult = sms_send_otp($phone, $otpCode, 'verification');

if (!$smsResult['success']) {
    security_json_response(500, ['message' => $smsResult['message']]);
}

// Store OTP hash and expiry
$usersCol->updateOne(
    ['_id' => $user['_id']],
    [
        '$set' => [
            'phone_verify_token' => bin2hex(random_bytes(32)),
            'phone_verify_token_hash' => $otpHash,
            'phone_verify_expires_at' => $expiresAt,
            'updated_at' => $now,
        ],
    ]
);

// Record rate limit hit
$smsHits = sms_rate_limit_hit($phone, $ip);

audit_log(
    (int) ($user['legacy_id'] ?? 0),
    'auth.phone_verification_resent',
    ['entity_type' => 'user', 'entity_id' => (int) ($user['legacy_id'] ?? 0), 'outcome' => 'success']
);

security_json_response(200, [
    'message' => 'Verification code sent. Please check your phone.',
]);
