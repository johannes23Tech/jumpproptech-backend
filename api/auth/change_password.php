<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/jwt.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';
require_once __DIR__ . '/../../vendor/autoload.php';

// Authenticate the user (requires a valid JWT token)
$user = authenticate();
$userId = (int) $user->user_id;

$data = json_decode(file_get_contents("php://input"));

if (!is_object($data)
    || empty($data->currentPassword) || !is_string($data->currentPassword)
    || empty($data->newPassword) || !is_string($data->newPassword)) {
    security_json_response(400, ["message" => "Both current and new passwords are required."]);
}

$retryAfter = security_rate_limit_retry('change_password', (string) $userId);
if ($retryAfter > 0) {
    security_json_response(429, ["message" => "Too many attempts. Please try again later."], ["Retry-After" => (string) $retryAfter]);
}

try {
    $usersCol = getCollection('users');

    // 1. Fetch the current user's password hash
    $userData = $usersCol->findOne(['legacy_id' => $userId]);

    if (!$userData) {
        security_json_response(404, ["message" => "User not found."]);
    }

    // 2. Verify the current password
    if (!password_verify($data->currentPassword, (string) ($userData['password_hash'] ?? ''))) {
        security_rate_limit_hit('change_password', (string) $userId, 5, 900, 900);
        audit_log($userId, 'auth.password.change_failed', [
            'outcome' => 'failure',
            'meta' => ['reason' => 'incorrect_current_password'],
        ]);
        security_json_response(401, ["message" => "Incorrect current password."]);
    }

    $policyError = security_validate_password($data->newPassword);
    if ($policyError !== null) {
        security_json_response(400, ["message" => $policyError]);
    }

    // 3. Hash the new password and invalidate every other session.
    $newHash = security_hash_password($data->newPassword);

    $usersCol->updateOne(
        ['legacy_id' => $userId],
        [
            '$set' => ['password_hash' => $newHash, 'updated_at' => new DateTime()],
            '$inc' => ['token_version' => 1],
        ]
    );

    $updated = $usersCol->findOne(['legacy_id' => $userId]);
    $newVersion = (int) ($updated['token_version'] ?? 0);

    security_rate_limit_clear('change_password', (string) $userId);

    session_revoke_all_for_user($userId, 'password_changed');

    audit_log($userId, 'auth.password.changed', [
        'entity_type' => 'user',
        'entity_id' => $userId,
        'meta' => ['sessions_invalidated' => true],
    ]);

    // Keep the current device signed in with a fresh token; every other
    // token (older version) is now rejected.
    $mint = jwt_mint_access_token([
        'id' => $userId,
        'role' => $updated['role'] ?? $user->role,
        'token_version' => $newVersion,
    ]);
    session_record($mint);

    security_json_response(200, [
        "message" => "Password updated successfully. Other sessions have been signed out.",
        "token" => $mint['token'],
    ]);
} catch (Throwable $e) {
    error_log("Password change failed: " . $e->getMessage());
    security_json_response(500, ["message" => "Failed to update password. Please try again."]);
}
