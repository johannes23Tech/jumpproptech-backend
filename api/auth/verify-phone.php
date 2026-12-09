<?php
// api/auth/verify-phone.php — Verify phone via SMS OTP code
//
// POST /api/auth/verify-phone.php
// Body: { phone_token, code }
//
// Marks phone_verified = true on the user account.

declare(strict_types=1);

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/sms.php';

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['phone_token']) || !is_string($data['phone_token'])
    || !isset($data['code']) || !is_string($data['code'])) {
    security_json_response(400, ['message' => 'Phone token and code are required.']);
}

$phoneToken = trim((string) $data['phone_token']);
$code = trim((string) $data['code']);

if (!preg_match('/^\d{6}$/', $code)) {
    security_json_response(400, ['message' => 'Code must be a 6-digit number.']);
}

// Rate limit per IP
$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$ipLock = $rateCol->findOne([
    'bucket' => 'verify_phone_ip',
    'identifier' => hash('sha256', 'verify_phone|ip|' . $ip),
    'locked_until' => ['$gt' => $now],
]);
if ($ipLock) {
    security_json_response(429, ['message' => 'Too many attempts. Please try again later.']);
}

// Find user with matching, non-expired phone verification token
$usersCol = getCollection('users');
$user = $usersCol->findOne([
    'phone_verify_token' => $phoneToken,
    'phone_verify_expires_at' => ['$gt' => new DateTime()],
]);

if (!$user) {
    $rateCol->updateOne(
        ['bucket' => 'verify_phone_ip', 'identifier' => hash('sha256', 'verify_phone|ip|' . $ip)],
        ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
        ['upsert' => true]
    );
    $attempts = $rateCol->findOne([
        'bucket' => 'verify_phone_ip',
        'identifier' => hash('sha256', 'verify_phone|ip|' . $ip),
    ]);
    if ($attempts && (int) ($attempts['attempts'] ?? 0) >= 10) {
        $lockUntil = (clone $now)->modify('+3600 seconds');
        $rateCol->updateOne(
            ['bucket' => 'verify_phone_ip', 'identifier' => hash('sha256', 'verify_phone|ip|' . $ip)],
            ['$set' => ['locked_until' => $lockUntil]]
        );
    }
    security_json_response(400, ['message' => 'Invalid or expired phone verification token.']);
}

// Verify the OTP code against stored hash
$otpHash = $user['phone_verify_token_hash'] ?? null;
if (!$otpHash || !sms_verify_otp($code, $otpHash)) {
    $rateCol->updateOne(
        ['bucket' => 'verify_phone_ip', 'identifier' => hash('sha256', 'verify_phone|ip|' . $ip)],
        ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
        ['upsert' => true]
    );
    security_json_response(400, ['message' => 'Invalid verification code.']);
}

// Mark phone as verified and clear tokens
$updateSet = [
    'phone_verified' => true,
    'phone_verify_token' => null,
    'phone_verify_token_hash' => null,
    'phone_verify_expires_at' => null,
    'updated_at' => new DateTime(),
];

// If there's a pending phone number change, apply it
if (isset($user['pending_phone_number']) && $user['pending_phone_number'] !== null) {
    $updateSet['phone_number'] = $user['pending_phone_number'];
    $updateSet['pending_phone_number'] = null;
}

$usersCol->updateOne(
    ['_id' => $user['_id']],
    ['$set' => $updateSet]
);

audit_log(
    (int) ($user['legacy_id'] ?? 0),
    'auth.phone_verified',
    ['entity_type' => 'user', 'entity_id' => (int) ($user['legacy_id'] ?? 0), 'outcome' => 'success']
);

security_json_response(200, [
    'message' => 'Phone verified successfully. You can now log in.',
]);
