<?php
// api/auth/update-phone.php â€” Change phone number (requires re-verification)
//
// POST /api/auth/update-phone.php
// Body: { phone_number, password }
//
// Requires authentication. Sends new SMS verification to new phone.
// Old phone remains verified until new one is confirmed.

declare(strict_types=1);

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/sms.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['phone_number']) || !is_string($data['phone_number'])
    || !isset($data['password']) || !is_string($data['password'])) {
    security_json_response(400, ['message' => 'Phone number and password are required.']);
}

$newPhone = sms_normalize_phone((string) $data['phone_number']);
if ($newPhone === null) {
    security_json_response(400, ['message' => 'Invalid phone number. Use E.164 format (e.g. +27821234567).']);
}

$userId = (int) ($user->user_id ?? 0);
if ($userId < 1) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

$usersCol = getCollection('users');
$userDoc = $usersCol->findOne(['legacy_id' => $userId]);

if (!$userDoc) {
    security_json_response(404, ['message' => 'User not found.']);
}

// Verify password
if (!password_verify($data['password'], $userDoc['password_hash'] ?? '')) {
    security_json_response(401, ['message' => 'Invalid password.']);
}

// Check if phone already taken by another user
$existing = $usersCol->findOne([
    'phone_number' => $newPhone,
    '_id' => ['$ne' => $userDoc['_id']],
]);
if ($existing) {
    security_json_response(409, ['message' => 'This phone number is already in use.']);
}

// Rate limit per IP
$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$retryAfter = sms_rate_limit_retry($newPhone, $ip);
if ($retryAfter > 0) {
    security_json_response(429, [
        'message' => 'Too many SMS requests. Please try again later.',
        'retry_after' => $retryAfter,
    ]);
}

// Generate SMS OTP for new phone
$otpCode = sms_generate_otp();
$otpHash = sms_hash_otp($otpCode);
$expiresAt = (clone $now)->modify('+10 minutes');
$verifyToken = bin2hex(random_bytes(32));

// Send SMS
$smsResult = sms_send_otp($newPhone, $otpCode, 'phone_change');

if (!$smsResult['success']) {
    security_json_response(500, ['message' => $smsResult['message']]);
}

// Store pending phone change
$usersCol->updateOne(
    ['_id' => $userDoc['_id']],
    [
        '$set' => [
            'pending_phone_number' => $newPhone,
            'phone_verify_token' => $verifyToken,
            'phone_verify_token_hash' => $otpHash,
            'phone_verify_expires_at' => $expiresAt,
            'updated_at' => $now,
        ],
    ]
);

// Record rate limit hit
$sms_rate_limit_hit($newPhone, $ip);

audit_log(
    $userId,
    'auth.phone_change_requested',
    [
        'entity_type' => 'user',
        'entity_id' => $userId,
        'outcome' => 'success',
        'meta' => ['new_phone_masked' => substr($newPhone, 0, 4) . '****' . substr($newPhone, -4)],
    ]
);

security_json_response(200, [
    'message' => 'Verification code sent to your new phone number. Please verify to complete the change.',
]);
