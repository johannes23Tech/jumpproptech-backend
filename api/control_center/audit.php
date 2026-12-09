<?php
// api/control_center/audit.php
//
// Super Admin Control Center: audit/activity and auth/security event viewer.
// GET ?q=&action=&outcome=&actor_id=&from=&to=&limit=&offset=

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

$q = isset($_GET['q']) && is_string($_GET['q']) ? trim($_GET['q']) : '';
$action = isset($_GET['action']) && is_string($_GET['action']) ? trim($_GET['action']) : '';
$outcome = isset($_GET['outcome']) && is_string($_GET['outcome']) ? strtolower(trim($_GET['outcome'])) : '';
$actorId = filter_var($_GET['actor_id'] ?? null, FILTER_VALIDATE_INT);
$from = isset($_GET['from']) && is_string($_GET['from']) ? trim($_GET['from']) : '';
$to = isset($_GET['to']) && is_string($_GET['to']) ? trim($_GET['to']) : '';
$limit = filter_var($_GET['limit'] ?? 100, FILTER_VALIDATE_INT);
$offset = filter_var($_GET['offset'] ?? 0, FILTER_VALIDATE_INT);

if ($limit === false || $limit < 1) $limit = 100;
if ($limit > 500) $limit = 500;
if ($offset === false || $offset < 0) $offset = 0;

$filter = [];

if ($action !== '') {
    $filter['action'] = ['$regex' => preg_quote($action, '/'), '$options' => 'i'];
}
if (in_array($outcome, ['success', 'failure', 'denied'], true)) {
    $filter['outcome'] = $outcome;
}
if ($actorId !== false && $actorId !== null && $actorId > 0) {
    $filter['actor_user_id'] = $actorId;
}
if ($from !== '' && preg_match('/^\d{4}-\d{2}-\d{2}/', $from)) {
    $filter['created_at'] = ['$gte' => new DateTime($from . (strlen($from) === 10 ? ' 00:00:00' : ''))];
}
if ($to !== '' && preg_match('/^\d{4}-\d{2}-\d{2}/', $to)) {
    $filter['created_at']['$lte'] = new DateTime($to . (strlen($to) === 10 ? ' 23:59:59' : ''));
}
if ($q !== '') {
    $regex = ['$regex' => preg_quote($q, '/'), '$options' => 'i'];
    $or = [
        ['action' => $regex],
        ['actor_email' => $regex],
        ['entity_type' => $regex],
        ['ip' => $regex],
    ];
    if (ctype_digit($q)) {
        $or[] = ['entity_id' => (int) $q];
        $or[] = ['actor_user_id' => (int) $q];
    }
    $filter['$or'] = $or;
}

$auditCol = getCollection('audit_logs');
$usersCol = getCollection('users');

$total = (int) $auditCol->countDocuments($filter);

$events = [];
foreach ($auditCol->find($filter, ['sort' => ['legacy_id' => -1], 'skip' => $offset, 'limit' => $limit]) as $row) {
    $row = docToArray($row);
    $account = !empty($row['actor_user_id']) ? $usersCol->findOne(['legacy_id' => (int) $row['actor_user_id']]) : null;

    $meta = $row['meta'] ?? null;
    if (is_string($meta) && $meta !== '') {
        $decoded = json_decode($meta, true);
        if (json_last_error() === JSON_ERROR_NONE) $meta = $decoded;
    }

    $events[] = [
        'id' => (int) ($row['legacy_id'] ?? 0),
        'actor_user_id' => isset($row['actor_user_id']) ? (int) $row['actor_user_id'] : null,
        'actor_email' => $row['actor_email'] ?? null,
        'actor_name' => $account['full_name'] ?? null,
        'actor_role' => $account['staff_role'] ?? ($account['role'] ?? null),
        'action' => $row['action'] ?? null,
        'entity_type' => $row['entity_type'] ?? null,
        'entity_id' => isset($row['entity_id']) ? (int) $row['entity_id'] : null,
        'outcome' => $row['outcome'] ?? null,
        'ip' => $row['ip'] ?? null,
        'user_agent' => $row['user_agent'] ?? null,
        'meta' => $meta,
        'created_at' => normalize_bson($row['created_at'] ?? null),
    ];
}

security_json_response(200, [
    'events' => $events,
    'total' => $total,
    'limit' => $limit,
    'offset' => $offset,
]);
