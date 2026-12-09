<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$usersCol = getCollection('users');

$data = json_decode(file_get_contents("php://input"));
$logoutAll = is_object($data) && !empty($data->all);

if ($logoutAll) {
    // Global logout: invalidate every token issued before this moment.
    $usersCol->updateOne(
        ['legacy_id' => (int) $user->user_id],
        ['$inc' => ['token_version' => 1], '$set' => ['updated_at' => new DateTime()]]
    );

    session_revoke_all_for_user((int) $user->user_id, 'logout_all');

    audit_log((int) $user->user_id, 'auth.logout_all', [
        'meta' => ['jti' => $user->jti ?? null],
    ]);

    security_json_response(200, ["message" => "Logged out of all devices."]);
}

// Single-device logout: deny-list this token until its natural expiry.
$expiresAt = isset($user->exp) ? (int) $user->exp : (time() + JWT_EXPIRY);
$revoked = security_revoke_token((string) $user->jti, $expiresAt);

if ($revoked) {
    session_mark_revoked((string) $user->jti, 'logout');
}

audit_log((int) $user->user_id, 'auth.logout', [
    'meta' => ['jti' => $user->jti ?? null, 'revoked' => $revoked],
]);

if (!$revoked) {
    // The token could not be deny-listed. Fail closed for the caller by
    // bumping the version instead of silently pretending it was revoked.
    $usersCol->updateOne(
        ['legacy_id' => (int) $user->user_id],
        ['$inc' => ['token_version' => 1], '$set' => ['updated_at' => new DateTime()]]
    );
    session_revoke_all_for_user((int) $user->user_id, 'logout_fallback_revoke_all');
    security_json_response(200, ["message" => "Logged out of all devices."]);
}

security_json_response(200, ["message" => "Logged out."]);
