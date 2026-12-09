<?php
// POST /api/auth/mfa_enable.php - confirm a TOTP code and turn MFA on.
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/mfa.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

const MFA_MAX_ATTEMPTS = 5;
const MFA_WINDOW = 900;
const MFA_LOCK = 900;

$user = authenticate();
$userId = (int) $user->user_id;

$data = json_decode(file_get_contents("php://input"));
$code = is_object($data) && isset($data->code) && is_string($data->code)
    ? trim($data->code)
    : '';

if ($code === '') {
    security_json_response(400, ["message" => "Enter the 6-digit code from your authenticator app."]);
}

$retryAfter = security_rate_limit_retry('mfa_verify', (string) $userId);
if ($retryAfter > 0) {
    security_json_response(
        429,
        ["message" => "Too many attempts. Please try again later."],
        ["Retry-After" => (string) $retryAfter]
    );
}

$state = mfa_user_state($userId);
if ($state === null) {
    security_json_response(503, ["message" => "Multi-factor authentication is temporarily unavailable."]);
}
if (empty($state['secret'])) {
    security_json_response(400, ["message" => "Start MFA setup before confirming a code."]);
}
if (!empty($state['enabled'])) {
    security_json_response(409, ["message" => "Multi-factor authentication is already enabled."]);
}

$usedStep = null;
if (!mfa_verify_code((string) $state['secret'], $code, $usedStep)) {
    $lockSeconds = security_rate_limit_hit('mfa_verify', (string) $userId, MFA_MAX_ATTEMPTS, MFA_WINDOW, MFA_LOCK);

    audit_log($userId, 'auth.mfa.enable_failed', [
        'outcome' => $lockSeconds > 0 ? 'denied' : 'failure',
        'entity_type' => 'user',
        'entity_id' => $userId,
    ]);

    if ($lockSeconds > 0) {
        security_json_response(
            429,
            ["message" => "Too many attempts. Please try again later."],
            ["Retry-After" => (string) $lockSeconds]
        );
    }

    security_json_response(400, ["message" => "That code is not valid. Check your device clock and try again."]);
}

// The code is valid. Generate single-use recovery codes and enable MFA.
$recoveryCodes = mfa_generate_recovery_codes();

try {
    $usersCol = getCollection('users');

    $result = $usersCol->updateOne(
        [
            'legacy_id' => $userId,
            'mfa_enabled' => 0,
            '$or' => [
                ['mfa_last_step' => null],
                ['mfa_last_step' => ['$lt' => $usedStep]],
            ],
        ],
        [
            '$set' => [
                'mfa_enabled' => 1,
                'mfa_recovery_codes' => mfa_hash_recovery_codes($recoveryCodes),
                'mfa_last_step' => $usedStep,
                'updated_at' => new DateTime(),
            ],
            '$inc' => ['token_version' => 1],
        ]
    );

    // modifiedCount !== 1 means the code was already used, MFA was enabled by a
    // concurrent request, or the step was replayed. Never hand out recovery
    // codes in that case.
    if ($result->getModifiedCount() !== 1) {
        security_json_response(409, [
            "message" => "That code has already been used or MFA is already enabled. Start setup again.",
        ]);
    }

    $row = $usersCol->findOne(
        ['legacy_id' => $userId],
        ['projection' => ['token_version' => 1, 'role' => 1]]
    );
} catch (Throwable $e) {
    error_log('MFA enable failed: ' . $e->getMessage());
    security_json_response(500, ["message" => "Multi-factor authentication could not be enabled."]);
}

security_rate_limit_clear('mfa_verify', (string) $userId);

session_revoke_all_for_user($userId, 'mfa_enabled');

audit_log($userId, 'auth.mfa.enabled', [
    'entity_type' => 'user',
    'entity_id' => $userId,
]);

// Other sessions are signed out; keep this device signed in.
$mint = jwt_mint_access_token([
    'id' => $userId,
    'role' => $row['role'] ?? $user->role,
    'token_version' => (int) ($row['token_version'] ?? 0),
]);
session_record($mint);

security_json_response(200, [
    "message" => "Multi-factor authentication is now enabled. Store your recovery codes somewhere safe.",
    "enabled" => true,
    "token" => $mint['token'],
    // Shown once. The server only keeps bcrypt hashes.
    "recovery_codes" => $recoveryCodes,
]);
