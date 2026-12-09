<?php
// api/control_center/permissions.php
//
// Super Admin Control Center: role/permission matrix audit view.
// GET: returns role definitions, permissions per role, user counts per role,
// and recent role/permission-related audit events.

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$counts = [];
try {
    foreach (getCollection('users')->find([], ['projection' => ['role' => 1, 'account_type' => 1, 'staff_role' => 1]]) as $row) {
        if (($row['role'] ?? null) === 'tenant' || ($row['account_type'] ?? null) === 'tenant') {
            $roleKey = 'tenant';
        } elseif (!empty($row['staff_role'])) {
            $roleKey = (string) $row['staff_role'];
        } else {
            $roleKey = (string) ($row['role'] ?? 'unknown');
        }
        $counts[$roleKey] = ($counts[$roleKey] ?? 0) + 1;
    }
} catch (Throwable $e) {
    // best effort
}

$recent = [];
try {
    $cursor = getCollection('audit_logs')->find(
        ['$or' => [
            ['action' => ['$regex' => '^staff\.']],
            ['action' => ['$regex' => '^admin\.account\.role']],
            ['action' => ['$regex' => '^admin\.account\.']],
        ]],
        ['sort' => ['legacy_id' => -1], 'limit' => 50]
    );
    foreach ($cursor as $row) {
        $row = docToArray($row);
        $meta = $row['meta'] ?? null;
        if (is_string($meta) && $meta !== '') {
            $decoded = json_decode($meta, true);
            if (json_last_error() === JSON_ERROR_NONE) $meta = $decoded;
        }
        $recent[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'actor_user_id' => isset($row['actor_user_id']) ? (int) $row['actor_user_id'] : null,
            'actor_email' => $row['actor_email'] ?? null,
            'action' => $row['action'] ?? null,
            'entity_type' => $row['entity_type'] ?? null,
            'entity_id' => isset($row['entity_id']) ? (int) $row['entity_id'] : null,
            'outcome' => $row['outcome'] ?? null,
            'meta' => $meta,
            'created_at' => normalize_bson($row['created_at'] ?? null),
        ];
    }
} catch (Throwable $e) {
}

$roles = [];
foreach (JPT_STAFF_ROLES as $role) {
    $roles[] = [
        'role' => $role,
        'label' => JPT_STAFF_ROLE_LABELS[$role] ?? $role,
        'permissions' => JPT_ROLE_PERMISSIONS[$role] ?? [],
        'user_count' => $counts[$role] ?? 0,
    ];
}
$roles[] = [
    'role' => 'tenant',
    'label' => JPT_STAFF_ROLE_LABELS['tenant'] ?? 'Tenant',
    'permissions' => [],
    'user_count' => $counts['tenant'] ?? 0,
];

security_json_response(200, [
    'roles' => $roles,
    'legacy_counts' => $counts,
    'recent_changes' => $recent,
    'all_permissions' => array_values(array_unique(array_merge(...array_values(array_map(function ($p) {
        return $p === ['*'] ? ['* (all permissions)'] : $p;
    }, JPT_ROLE_PERMISSIONS))))),
]);
