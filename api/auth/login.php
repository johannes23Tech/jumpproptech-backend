<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/jwt.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/mfa.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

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

$rateCol = getCollection('rate_limits');
$now = new DateTime();

$emailLock = $rateCol->findOne([
    'bucket' => 'login',
    'identifier' => hash('sha256', $emailKey),
    'locked_until' => ['$gt' => $now]
]);
if ($emailLock) {
    $retryAfter = security_rate_limit_retry('login', $emailKey);
    security_json_response(
        429,
        ["message" => "Too many login attempts. Please try again later."],
        $retryAfter > 0 ? ["Retry-After" => (string) $retryAfter] : []
    );
}

$usersCol = getCollection('users');
$userDoc = $usersCol->findOne(['email' => $email]);

$passwordOk = $userDoc
    ? password_verify($data['password'], $userDoc['password_hash'] ?? LOGIN_DUMMY_HASH)
    : password_verify($data['password'], LOGIN_DUMMY_HASH);

if ($userDoc && $passwordOk) {
    if (isset($userDoc['is_active']) && (int) $userDoc['is_active'] === 0) {
        security_json_response(403, ["message" => "This account is inactive. Contact an administrator."]);
    }

    $rateCol->deleteOne(['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)]);

    if (function_exists('password_needs_rehash') && password_needs_rehash($userDoc['password_hash'], PASSWORD_BCRYPT, ['cost' => 12])) {
        $usersCol->updateOne(
            ['_id' => $userDoc['_id']],
            ['$set' => ['password_hash' => security_hash_password($data['password'])]]
        );
    }

    $mfaEnabled = isset($userDoc['mfa_enabled']) && (int) $userDoc['mfa_enabled'] === 1;
    if ($mfaEnabled) {
        $challengeToken = mfa_issue_challenge_token(
            (int) ($userDoc['legacy_id'] ?? 0),
            (int) ($userDoc['token_version'] ?? 0)
        );
        audit_log((int) ($userDoc['legacy_id'] ?? 0), 'auth.mfa.challenge', [
            'actor_email' => $userDoc['email'] ?? null,
            'outcome' => 'success',
        ]);
        security_json_response(200, [
            "mfa_required" => true,
            "mfa_token" => $challengeToken,
            "message" => "Enter the 6-digit code from your authenticator app.",
        ]);
    }

    $mint = jwt_mint_access_token([
        'id' => (int) ($userDoc['legacy_id'] ?? 0),
        'role' => $userDoc['role'] ?? 'tenant',
        'token_version' => (int) ($userDoc['token_version'] ?? 0),
    ]);
    session_record($mint);
    audit_log((int) ($userDoc['legacy_id'] ?? 0), 'auth.login.success', [
        'actor_email' => $userDoc['email'] ?? null,
        'meta' => ['role' => permission_role_for_user($userDoc)],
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

$rateCol->updateOne(
    ['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)],
    ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
    ['upsert' => true]
);

$attempts = $rateCol->findOne(['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)]);
if ($attempts && (int) $attempts['attempts'] >= LOGIN_MAX_ATTEMPTS) {
    $lockUntil = (clone $now)->modify('+' . LOGIN_LOCK . ' seconds');
    $rateCol->updateOne(
        ['bucket' => 'login', 'identifier' => hash('sha256', $emailKey)],
        ['$set' => ['locked_until' => $lockUntil]]
    );
    audit_log(null, 'auth.login.failure', [
        'actor_email' => $email,
        'outcome' => 'denied',
        'meta' => ['reason' => 'rate_limited'],
    ]);
    security_json_response(
        429,
        ["message" => "Too many login attempts. Please try again later."],
        ["Retry-After" => (string) LOGIN_LOCK]
    );
}

audit_log(null, 'auth.login.failure', [
    'actor_email' => $email,
    'outcome' => 'failure',
    'meta' => ['reason' => 'invalid_credentials'],
]);
security_json_response(401, ["message" => "Invalid credentials."]);