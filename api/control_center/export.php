<?php
// api/control_center/export.php
//
// Super Admin Control Center: audited data export (CSV/JSON download).
// GET ?type=accounts|audit&format=csv|json&... (same filters as source endpoints, limited)

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$type = isset($_GET['type']) && is_string($_GET['type']) ? strtolower(trim($_GET['type'])) : '';
$format = isset($_GET['format']) && is_string($_GET['format']) ? strtolower(trim($_GET['format'])) : 'csv';
if (!in_array($type, ['accounts', 'audit'], true)) {
    security_json_response(400, ['message' => 'A valid export type is required (accounts or audit).']);
}
if (!in_array($format, ['csv', 'json'], true)) $format = 'csv';

$data = [];
$filename = 'export';

if ($type === 'accounts') {
    $cursor = getCollection('users')->find([], ['sort' => ['legacy_id' => -1], 'limit' => 5000]);
    foreach ($cursor as $r) {
        $r = docToArray($r);
        $data[] = [
            'id' => (int) ($r['legacy_id'] ?? 0),
            'full_name' => $r['full_name'] ?? null,
            'email' => $r['email'] ?? null,
            'phone' => $r['phone'] ?? $r['phone_number'] ?? null,
            'effective_role' => permission_role_for_user($r),
            'account_type' => (($r['role'] ?? null) === 'tenant' || ($r['account_type'] ?? null) === 'tenant') ? 'tenant' : 'staff',
            'is_active' => (int) ($r['is_active'] ?? 1) === 1,
            'mfa_enabled' => (int) ($r['mfa_enabled'] ?? 0) === 1,
            'token_version' => (int) ($r['token_version'] ?? 0),
            'company_id' => $r['company_id'] ?? null,
            'created_at' => normalize_bson($r['created_at'] ?? null),
        ];
    }
    $filename = 'accounts_export';
} elseif ($type === 'audit') {
    $cursor = getCollection('audit_logs')->find([], ['sort' => ['legacy_id' => -1], 'limit' => 10000]);
    foreach ($cursor as $r) {
        $r = docToArray($r);
        $data[] = [
            'id' => (int) ($r['legacy_id'] ?? 0),
            'actor_user_id' => $r['actor_user_id'] ?? null,
            'actor_email' => $r['actor_email'] ?? null,
            'action' => $r['action'] ?? null,
            'entity_type' => $r['entity_type'] ?? null,
            'entity_id' => $r['entity_id'] ?? null,
            'outcome' => $r['outcome'] ?? null,
            'ip' => $r['ip'] ?? null,
            'user_agent' => $r['user_agent'] ?? null,
            'meta' => $r['meta'] ?? null,
            'created_at' => normalize_bson($r['created_at'] ?? null),
        ];
    }
    $filename = 'audit_export';
}

audit_log((int) $user->user_id, 'admin.data.exported', [
    'entity_type' => 'export',
    'meta' => ['type' => $type, 'format' => $format, 'rows' => count($data)],
]);

$ts = gmdate('Ymd_His');
if ($format === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '_' . $ts . '.json"');
    json_out(['exported_at' => gmdate('c'), 'type' => $type, 'count' => count($data), 'rows' => $data], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit();
}

// CSV
header('Content-Type: text/csv; charset=utf-8');
header('Content-Disposition: attachment; filename="' . $filename . '_' . $ts . '.csv"');
$out = fopen('php://output', 'w');
if ($data) {
    fputcsv($out, array_keys($data[0]));
    foreach ($data as $row) {
        $flat = [];
        foreach ($row as $v) {
            if (is_bool($v)) $v = $v ? '1' : '0';
            elseif (is_array($v) || is_object($v)) $v = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $flat[] = $v;
        }
        fputcsv($out, $flat);
    }
} else {
    fputcsv($out, ['no_data']);
}
fclose($out);
exit();
