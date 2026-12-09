<?php
// api/control_center/sessions.php
//
// Super Admin Control Center: active/recent session & device visibility and
// revocation (based on user_sessions issuance tracking + token controls).
//
// GET  ?user_id=&status=active|revoked|expired|all&limit=&offset=
// POST { action: revoke_session, id } or { action: revoke_user, user_id }

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

$method = $_SERVER['REQUEST_METHOD'];
$sessionsCol = getCollection('user_sessions');
$usersCol = getCollection('users');

if ($method === 'GET') {
    $userId = filter_var($_GET['user_id'] ?? null, FILTER_VALIDATE_INT);
    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : 'active';
    $limit = filter_var($_GET['limit'] ?? 100, FILTER_VALIDATE_INT);
    $offset = filter_var($_GET['offset'] ?? 0, FILTER_VALIDATE_INT);

    if (!in_array($status, ['active', 'revoked', 'expired', 'all'], true)) $status = 'active';
    if ($limit === false || $limit < 1) $limit = 100;
    if ($limit > 300) $limit = 300;
    if ($offset === false || $offset < 0) $offset = 0;

    $filter = [];
    if ($userId !== false && $userId !== null && $userId > 0) {
        $filter['user_id'] = $userId;
    }

    $now = new DateTime();
    if ($status === 'active') {
        $filter['revoked_at'] = null;
        $filter['expires_at'] = ['$gt' => $now];
    } elseif ($status === 'revoked') {
        $filter['revoked_at'] = ['$ne' => null];
    } elseif ($status === 'expired') {
        $filter['revoked_at'] = null;
        $filter['expires_at'] = ['$lte' => $now];
    }

    $total = (int) $sessionsCol->countDocuments($filter);

    $sessions = [];
    foreach ($sessionsCol->find($filter, ['sort' => ['legacy_id' => -1], 'skip' => $offset, 'limit' => $limit]) as $row) {
        $row = docToArray($row);
        $account = $usersCol->findOne(['legacy_id' => (int) ($row['user_id'] ?? 0)]);
        $sessions[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'user_id' => (int) ($row['user_id'] ?? 0),
            'user_name' => $account['full_name'] ?? null,
            'user_email' => $account['email'] ?? null,
            'user_role' => $account['staff_role'] ?? ($account['role'] ?? null),
            'ip' => $row['ip'] ?? null,
            'user_agent' => $row['user_agent'] ?? null,
            'issued_at' => normalize_bson($row['issued_at'] ?? null),
            'expires_at' => normalize_bson($row['expires_at'] ?? null),
            'last_seen_at' => normalize_bson($row['last_seen_at'] ?? null),
            'revoked_at' => normalize_bson($row['revoked_at'] ?? null),
            'revoke_reason' => $row['revoke_reason'] ?? null,
            'token_version' => (int) ($account['token_version'] ?? 0),
        ];
    }

    security_json_response(200, [
        'sessions' => $sessions,
        'total' => $total,
        'limit' => $limit,
        'offset' => $offset,
        'available' => true,
        'note' => 'Session records are tracked for logins issued after session tracking was enabled. Token version bumps invalidate older sessions even if not individually listed as revoked.',
    ]);
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : '';

    if ($action === 'revoke_user') {
        $targetUserId = filter_var($data->user_id ?? 0, FILTER_VALIDATE_INT);
        if ($targetUserId === false || $targetUserId < 1) {
            security_json_response(400, ['message' => 'A valid user id is required.']);
        }
        $usersCol->updateOne(['legacy_id' => $targetUserId], ['$inc' => ['token_version' => 1]]);
        session_revoke_all_for_user((int) $targetUserId, 'admin_revoke_user_sessions');

        audit_log((int) $user->user_id, 'admin.sessions.revoked_user', [
            'entity_type' => 'user',
            'entity_id' => (int) $targetUserId,
        ]);
        security_json_response(200, ['message' => 'All sessions revoked for this user.']);
    }

    // Per-session revoke by issuance record id: we cannot recover the raw jti
    // (we store only a hash), so we revoke by bumping token_version for that
    // user (global) and mark records accordingly. This is explicit and safe.
    if ($action === 'revoke_session') {
        $sessionId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        if ($sessionId === false || $sessionId < 1) {
            security_json_response(400, ['message' => 'A valid session id is required.']);
        }
        $session = $sessionsCol->findOne(['legacy_id' => $sessionId]);
        if (!$session) {
            security_json_response(404, ['message' => 'Session not found.']);
        }
        $targetUserId = (int) ($session['user_id'] ?? 0);
        $usersCol->updateOne(['legacy_id' => $targetUserId], ['$inc' => ['token_version' => 1]]);
        session_revoke_all_for_user($targetUserId, 'admin_revoke_session_request');

        audit_log((int) $user->user_id, 'admin.sessions.revoked', [
            'entity_type' => 'user_session',
            'entity_id' => (int) $sessionId,
            'meta' => ['user_id' => $targetUserId, 'scope' => 'user_all_tokens_rotated'],
        ]);
        security_json_response(200, ['message' => 'User tokens rotated; all sessions for that user were revoked.']);
    }

    security_json_response(400, ['message' => 'Unsupported action.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
