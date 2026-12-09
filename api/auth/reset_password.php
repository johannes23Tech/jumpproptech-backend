<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';

const RESET_IP_ATTEMPTS = 10;
const RESET_WINDOW = 900;
const RESET_LOCK = 900;

$data = json_decode(file_get_contents("php://input"));

if (!is_object($data) || !isset($data->token) || !is_string($data->token) || $data->token === '') {
    security_json_response(400, ["message" => "Reset token is required."]);
}

$token = $data->token;
$password = '';
foreach (['password', 'newPassword', 'new_password'] as $passwordField) {
    if (isset($data->$passwordField) && is_string($data->$passwordField)) {
        $password = $data->$passwordField;
        break;
    }
}

if ($token === '' || strlen($token) < 32 || strlen($token) > 128) {
    security_json_response(400, ["message" => "This reset link is invalid or has expired."]);
}

$policyError = security_validate_password($password);
if ($policyError !== null) {
    security_json_response(400, ["message" => $policyError]);
}

$ip = security_client_ip();
$retryAfter = security_rate_limit_retry('reset_ip', $ip);
if ($retryAfter > 0) {
    audit_log(null, 'auth.password.reset_denied', [
        'outcome' => 'denied',
        'meta' => ['reason' => 'rate_limited'],
    ]);
    security_json_response(
        429,
        ["message" => "Too many reset attempts. Please try again later."],
        ["Retry-After" => (string) $retryAfter]
    );
}

$lockSeconds = security_rate_limit_hit('reset_ip', $ip, RESET_IP_ATTEMPTS, RESET_WINDOW, RESET_LOCK);
if ($lockSeconds > 0) {
    audit_log(null, 'auth.password.reset_denied', [
        'outcome' => 'denied',
        'meta' => ['reason' => 'locked'],
    ]);
    security_json_response(
        429,
        ["message" => "Too many reset attempts. Please try again later."],
        ["Retry-After" => (string) $lockSeconds]
    );
}

$invalidMessage = "This reset link is invalid or has expired.";

try {
    $tokenHash = hash('sha256', $token);
    $resets = getCollection('password_resets');
    $usersCol = getCollection('users');
    $now = new DateTime();

    // Token must exist, be younger than 30 minutes and not already used.
    $reset = $resets->findOne(
        [
            'token' => $tokenHash,
            'created_at' => ['$gte' => (clone $now)->modify('-30 minutes')],
        ],
        ['sort' => ['created_at' => -1]]
    );

    if (!$reset || empty($reset['email'])) {
        audit_log(null, 'auth.password.reset_failed', [
            'outcome' => 'failure',
            'meta' => ['reason' => 'invalid_or_expired_token'],
        ]);
        security_json_response(400, ["message" => $invalidMessage]);
    }

    $email = (string) $reset['email'];
    $user = $usersCol->findOne(['email' => $email], ['projection' => ['legacy_id' => 1]]);
    $userId = $user ? (int) ($user['legacy_id'] ?? 0) : 0;

    if (!$userId) {
        // Orphaned token: clean it up and give the same generic answer.
        $resets->deleteMany(['email' => $email]);
        audit_log(null, 'auth.password.reset_failed', [
            'actor_email' => $email,
            'outcome' => 'failure',
            'meta' => ['reason' => 'orphaned_token'],
        ]);
        security_json_response(400, ["message" => $invalidMessage]);
    }

    $newHash = security_hash_password($password);

    // Bumping token_version invalidates every existing session for the account.
    $usersCol->updateOne(
        ['legacy_id' => $userId],
        [
            '$set' => ['password_hash' => $newHash, 'updated_at' => new DateTime()],
            '$inc' => ['token_version' => 1],
        ]
    );

    // Single use: remove every outstanding token for this account.
    $resets->deleteMany(['email' => $email]);

    security_rate_limit_clear('reset_ip', $ip);

    audit_log($userId, 'auth.password.reset', [
        'actor_email' => $email,
        'entity_type' => 'user',
        'entity_id' => $userId,
        'meta' => ['sessions_invalidated' => true],
    ]);

    security_json_response(200, ["message" => "Password updated successfully. You can now log in."]);
} catch (Throwable $e) {
    error_log('Password reset error: ' . $e->getMessage());
    security_json_response(500, ["message" => "Password could not be updated. Please try again."]);
}
