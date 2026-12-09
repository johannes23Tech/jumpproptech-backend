<?php
// api/auth/login.php — MongoDB native authentication with verification checks
//
// POST /api/auth/login.php
// Body: { email, password }
//
// Flow:
// 1. Validate credentials
// 2. Check email_verified and phone_verified (403 if not verified)
// 3. If sms_mfa_enabled: return otp_required + otp_token (send SMS OTP)
// 4. Otherwise: issue JWT directly

declare(strict_types=1);

require_once '../../config/db.php';
require_once '../../config/jwt.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/mfa.php';
require_once '../../config/permissions.php';
require_once '../../config/sessions.php';
require_once '../../config/sms.php';

use MongoDB\BSON\ObjectId;

const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_MAX_IP_ATTEMPTS = 50;
const LOGIN_WINDOW = 900;
const LOGIN_LOCK = 900;
const LOGIN_DUMMY_HASH = '$2y$12$PKWOMhfWdTWLl56uO4HijeD5BxjBd4sXpePiVYrjWhsgu9Dy6u2MW';

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['email']) || !is_string($data['email']) || $data['email'] === ''
    || !isset($data['password']) || !is_string($data['password']) || $data['password'] === '') {
    security_json_response(400, ["message" => "Email and password are required."]);
}

$email = strtolower(trim((string) $data['email']));
$ip = security_client_ip();
$emailKey = $email . '|' . $ip;

// Rate limit check (MongoDB)
$rateCol = getCollection('rate_limits');
$now = new DateTime();

// Check per-email lock
$emailLock = $rateCol->findOne([
    'bucket' => 'login',
    'identifier' => hash('sha256', $emailKey),
    'locked_until' => ['$gt' => $now]
]);
if ($emailLock) {
    security_json_response(429, ["message" => "Too many login attempts. Please try again later."]);
}

// Find user by email in MongoDB
$usersCol = getCollection('users');
$userDoc = $usersCol->findOne(['email' => $email]);

// Always run bcrypt verify to prevent timing attacks
$passwordOk = $userDoc
    ? password_verify($data['password'], $userDoc['password_hash'] ?? LOGIN_DUMMY_HASH)
    : password_verify($data['password'], LOGIN_DUMMY_HASH);

if ($userDoc && $passwordOk) {
    if (isset($userDoc['is_active']) && (int) $userDoc['is_active'] === 0) {
        security_json_response(403, ["message" => "This account is inactive. Contact an administrator."]);
    }

    // Check email verification
    if ((int) ($userDoc['email_verified'] ?? 0) !== 1) {
        security_json_response(403, [
            "message" => "Please verify your email address before logging in. Check your inbox for a verification link.",
            "requires_email_verification" => true,
        ]);
    }

    // Check phone verification
    if ((int) ($userDoc['phone_verified'] ?? 0) !== 1) {
        security_json_response(403, [
            "message" => "Please verify your phone number before logging in. A verification code was sent via SMS.",
            "requires_phone_verification" => true,
        ]);
    }

    // Clear email rate limit on success
    $rateCol->deleteOne(['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)]);

    // Password rehash if needed
    if (function_exists('password_needs_rehash') && password_needs_rehash($userDoc['password_hash'], PASSWORD_BCRYPT, ['cost' => 12])) {
        $usersCol->updateOne(
            ['_id' => $userDoc['_id']],
            ['$set' => ['password_hash' => security_hash_password($data['password'])]]
        );
    }

    // SMS MFA check (separate from authenticator app MFA)
    $smsMfaEnabled = isset($userDoc['sms_mfa_enabled']) && (int) $userDoc['sms_mfa_enabled'] === 1;
    if ($smsMfaEnabled) {
        // Generate SMS OTP for login
        $otpCode = sms_generate_otp();
        $otpHash = sms_hash_otp($otpCode);
        $otpExpires = (clone $now)->modify('+5 minutes');
        $otpToken = bin2hex(random_bytes(32));

        // Store OTP hash and token
        $usersCol->updateOne(
            ['_id' => $userDoc['_id']],
            [
                '$set' => [
                    'sms_otp_hash' => $otpHash,
                    'sms_otp_expires_at' => $otpExpires,
                    'sms_otp_token' => $otpToken,
                    'sms_otp_attempts' => 0,
                    'updated_at' => $now,
                ],
            ]
        );

        // Send SMS
        $phone = $userDoc['phone_number'] ?? null;
        if ($phone) {
            sms_send_otp($phone, $otpCode, 'login');
        }

        security_json_response(200, [
            "otp_required" => true,
            "otp_token" => $otpToken,
            "message" => "Enter the 6-digit code sent to your phone.",
            "phone_masked" => substr($phone, 0, 4) . '****' . substr($phone, -4),
        ]);
    }

    // Authenticator app MFA check (TOTP)
    $mfaEnabled = isset($userDoc['mfa_enabled']) && (int) $userDoc['mfa_enabled'] === 1;
    if ($mfaEnabled) {
        security_json_response(200, [
            "mfa_required" => true,
            "mfa_token" => bin2hex(random_bytes(16)),
            "message" => "Enter the 6-digit code from your authenticator app.",
        ]);
    }

    // Mint JWT
    $mint = jwt_mint_access_token([
        'id' => (int) ($userDoc['legacy_id'] ?? 0),
        'role' => $userDoc['role'] ?? 'tenant',
        'token_version' => (int) ($userDoc['token_version'] ?? 0),
    ]);

    security_json_response(200, [
        "message" => "Login successful.",
        "token" => $mint['token'],
        "user" => permission_user_payload([
            'id' => (int) ($userDoc['legacy_id'] ?? 0),
            'full_name' => $userDoc['full_name'] ?? '',
            'email' => $userDoc['email'] ?? '',
            'role' => $userDoc['role'] ?? 'tenant',
            'staff_role' => $userDoc['staff_role'] ?? null,
            'account_type' => $userDoc['account_type'] ?? 'tenant',
            'permissions' => $userDoc['permissions'] ?? [],
        ]),
    ]);
}

// Failed login: record rate limit
$rateCol->updateOne(
    ['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)],
    ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
    ['upsert' => true]
);

$attempts = $rateCol->findOne(['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)]);
if ($attempts && (int) $attempts['attempts'] >= LOGIN_MAX_ATTEMPTS) {
    $lockUntil = (clone $now)->modify('+'.LOGIN_LOCK.' seconds');
    $rateCol->updateOne(
        ['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)],
        ['$set' => ['locked_until' => $lockUntil]]
    );
    security_json_response(429, ["message" => "Too many login attempts. Please try again later."]);
}

security_json_response(401, ["message" => "Invalid credentials."]);
