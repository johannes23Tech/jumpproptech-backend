<?php
// api/control_center/overview.php
//
// Super Admin Control Center: high-level system/security overview.

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$usersCol = getCollection('users');

$counts = [
    'total_users' => (int) $usersCol->countDocuments(),
    'staff_users' => (int) $usersCol->countDocuments(['role' => ['$ne' => 'tenant'], 'account_type' => ['$ne' => 'tenant']]),
    'tenant_users' => (int) $usersCol->countDocuments(['$or' => [['role' => 'tenant'], ['account_type' => 'tenant']]]),
    'active_users' => (int) $usersCol->countDocuments(['is_active' => 1]),
    'inactive_users' => (int) $usersCol->countDocuments(['is_active' => 0]),
    'mfa_enabled_users' => (int) $usersCol->countDocuments(['mfa_enabled' => 1]),
    'properties' => (int) getCollection('properties')->countDocuments(),
    'units' => (int) getCollection('units')->countDocuments(),
];

$recentSecurity = [];
$auditCol = getCollection('audit_logs');
$cursor = $auditCol->find(
    ['$or' => [
        ['action' => ['$regex' => '^(auth|admin|staff)\.']],
        ['outcome' => ['$in' => ['failure', 'denied']]],
    ]],
    ['sort' => ['_id' => -1], 'limit' => 15]
);
foreach ($cursor as $row) {
    $row = docToArray($row);
    $meta = $row['meta'] ?? null;
    if (is_string($meta) && $meta !== '') {
        $decoded = json_decode($meta, true);
        if (json_last_error() === JSON_ERROR_NONE) $meta = $decoded;
    }
    $recentSecurity[] = [
        'id' => (int) ($row['legacy_id'] ?? 0) ?: (string) ($row['_id'] ?? ''),
        'actor_user_id' => isset($row['actor_user_id']) ? (int) $row['actor_user_id'] : null,
        'actor_email' => $row['actor_email'] ?? null,
        'action' => $row['action'] ?? null,
        'outcome' => $row['outcome'] ?? null,
        'ip' => $row['ip'] ?? null,
        'created_at' => normalize_bson($row['created_at'] ?? null),
        'meta' => $meta,
    ];
}

$authStats24h = ['success' => 0, 'failure' => 0, 'denied' => 0];
$since = new DateTime('-24 hours');
foreach ($auditCol->aggregate([
    ['$match' => ['action' => ['$regex' => '^auth\.'], 'created_at' => ['$gte' => $since]]],
    ['$group' => ['_id' => '$outcome', 'c' => ['$sum' => 1]]],
]) as $row) {
    $k = (string) ($row['_id'] ?? '');
    if (isset($authStats24h[$k])) $authStats24h[$k] = (int) $row['c'];
}

$activeSessions = null;
try {
    $activeSessions = (int) getCollection('user_sessions')->countDocuments([
        'revoked_at' => null,
        'expires_at' => ['$gt' => new DateTime()],
    ]);
} catch (Throwable $e) {
}

security_json_response(200, [
    'counts' => $counts,
    'auth_24h' => $authStats24h,
    'active_sessions_tracked' => $activeSessions,
    'recent_security_events' => $recentSecurity,
]);
