<?php
// api/control_center/accounts.php
//
// Super Admin Control Center: registry of all registered accounts (staff +
// tenants) with safe details, and audited high-sensitivity actions.
//
// GET   ?q=&type=all|staff|tenant&status=all|active|inactive&role=&limit=&offset=
// POST  { id, action: activate|deactivate|force_logout|reset_mfa|change_role|trigger_password_reset, ... }

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/sessions.php';
require_once __DIR__ . '/../../config/mailer.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

$method = $_SERVER['REQUEST_METHOD'];

function cc_bool($v, ?bool $default = null): ?bool
{
    if ($v === null) return $default;
    $b = filter_var($v, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    return $b === null ? $default : $b;
}

/** Latest audit-log entry for a user, optionally filtered by action. */
function cc_last_audit(int $userId, ?string $action = null): ?array
{
    $filter = ['actor_user_id' => $userId];
    if ($action !== null) {
        $filter['action'] = $action;
    }
    $doc = getCollection('audit_logs')->findOne($filter, ['sort' => ['created_at' => -1]]);
    return $doc ? docToArray($doc) : null;
}

if ($method === 'GET') {
    $q = isset($_GET['q']) && is_string($_GET['q']) ? trim($_GET['q']) : '';
    $type = isset($_GET['type']) && is_string($_GET['type']) ? strtolower(trim($_GET['type'])) : 'all';
    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : 'all';
    $role = isset($_GET['role']) && is_string($_GET['role']) ? strtolower(trim($_GET['role'])) : '';
    $limit = filter_var($_GET['limit'] ?? 50, FILTER_VALIDATE_INT);
    $offset = filter_var($_GET['offset'] ?? 0, FILTER_VALIDATE_INT);

    if (!in_array($type, ['all', 'staff', 'tenant'], true)) $type = 'all';
    if (!in_array($status, ['all', 'active', 'inactive'], true)) $status = 'all';
    if ($limit === false || $limit < 1) $limit = 50;
    if ($limit > 200) $limit = 200;
    if ($offset === false || $offset < 0) $offset = 0;

    $filter = [];

    if ($type === 'staff') {
        $filter['role'] = ['$ne' => 'tenant'];
        $filter['account_type'] = ['$ne' => 'tenant'];
    } elseif ($type === 'tenant') {
        $filter['$or'] = [['role' => 'tenant'], ['account_type' => 'tenant']];
    }

    if ($status === 'active') {
        $filter['is_active'] = 1;
    } elseif ($status === 'inactive') {
        $filter['is_active'] = 0;
    }

    if ($role !== '' && in_array($role, array_merge(JPT_STAFF_ROLES, ['tenant']), true)) {
        $filter['$and'] = [[
            '$or' => [
                ['staff_role' => $role],
                ['role' => $role],
            ],
        ]];
    }

    if ($q !== '') {
        $regex = ['$regex' => preg_quote($q, '/'), '$options' => 'i'];
        $idFilter = ctype_digit($q) ? [['legacy_id' => (int) $q]] : [];
        $filter['$or'] = array_merge([
            ['full_name' => $regex],
            ['email' => $regex],
            ['phone' => $regex],
            ['phone_number' => $regex],
        ], $idFilter);
    }

    $usersCol = getCollection('users');
    $tenantsCol = getCollection('tenants');
    $unitsCol = getCollection('units');
    $propertiesCol = getCollection('properties');

    $total = (int) $usersCol->countDocuments($filter);

    $accounts = [];
    foreach ($usersCol->find($filter, ['sort' => ['legacy_id' => -1], 'skip' => $offset, 'limit' => $limit]) as $row) {
        $row = docToArray($row);
        $userId = (int) ($row['legacy_id'] ?? 0);
        $effective = permission_role_for_user($row);
        $isTenant = (($row['role'] ?? null) === 'tenant' || ($row['account_type'] ?? null) === 'tenant');

        $tenant = $isTenant ? $tenantsCol->findOne(['user_id' => (string) $userId]) : null;
        $tenant = $tenant ? docToArray($tenant) : null;
        $unit = $tenant && !empty($tenant['unit_id']) ? $unitsCol->findOne(['legacy_id' => (int) $tenant['unit_id']]) : null;
        $property = $unit && !empty($unit['property_id']) ? $propertiesCol->findOne(['legacy_id' => (int) $unit['property_id']]) : null;

        $lastLogin = cc_last_audit($userId, 'auth.login.success');
        $lastActivity = cc_last_audit($userId);

        $accounts[] = [
            'id' => $userId,
            'full_name' => (string) ($row['full_name'] ?? ''),
            'email' => (string) ($row['email'] ?? ''),
            'phone' => $row['phone'] ?? $row['phone_number'] ?? null,
            'company_id' => isset($row['company_id']) ? (int) $row['company_id'] : null,
            'legacy_role' => $row['role'] ?? null,
            'staff_role' => $row['staff_role'] ?? null,
            'effective_role' => $effective,
            'account_type' => $isTenant ? 'tenant' : 'staff',
            'is_active' => (int) ($row['is_active'] ?? 1) === 1,
            'created_at' => normalize_bson($row['created_at'] ?? null),
            'token_version' => (int) ($row['token_version'] ?? 0),
            'mfa_enabled' => (int) ($row['mfa_enabled'] ?? 0) === 1,
            'mfa_recovery_configured' => !empty($row['mfa_recovery_codes']),
            'last_login_at' => $lastLogin ? normalize_bson($lastLogin['created_at'] ?? null) : null,
            'last_activity_at' => $lastActivity ? normalize_bson($lastActivity['created_at'] ?? null) : null,
            'last_login_ip' => $lastLogin['ip'] ?? null,
            'last_login_user_agent' => $lastLogin['user_agent'] ?? null,
            'tenant' => $isTenant ? [
                'tenant_id' => $tenant ? (int) ($tenant['legacy_id'] ?? 0) : null,
                'tenancy_status' => $tenant['status'] ?? null,
                'unit_id' => $tenant ? (int) ($tenant['unit_id'] ?? 0) : null,
                'unit_number' => $unit['unit_number'] ?? null,
                'property_id' => $unit ? (int) ($unit['property_id'] ?? 0) : null,
                'property_name' => $property['name'] ?? null,
                'monthly_rent' => $tenant['monthly_rent'] ?? null,
            ] : null,
        ];
    }

    security_json_response(200, [
        'accounts' => $accounts,
        'total' => $total,
        'limit' => $limit,
        'offset' => $offset,
    ]);
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $targetId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : '';

    if ($targetId === false || $targetId < 1) {
        security_json_response(400, ['message' => 'A valid account id is required.']);
    }

    $usersCol = getCollection('users');
    $target = $usersCol->findOne(['legacy_id' => $targetId]);
    if (!$target) {
        security_json_response(404, ['message' => 'Account not found.']);
    }
    $target = docToArray($target);

    $targetIsTenant = (($target['role'] ?? null) === 'tenant' || ($target['account_type'] ?? null) === 'tenant');
    $targetEffective = permission_role_for_user($target);

    if ($action === 'activate' || $action === 'deactivate') {
        $activate = $action === 'activate';
        if (!$activate && $targetId === (int) $user->user_id) {
            security_json_response(400, ['message' => 'You cannot deactivate your own account.']);
        }

        $set = ['is_active' => $activate ? 1 : 0, 'updated_at' => new DateTime()];
        if (!$activate) {
            $set['token_version'] = ((int) ($target['token_version'] ?? 0)) + 1;
        }
        $usersCol->updateOne(['legacy_id' => $targetId], ['$set' => $set]);

        if (!$activate) {
            session_revoke_all_for_user($targetId, 'account_deactivated');
        }

        audit_log((int) $user->user_id, $activate ? 'admin.account.activated' : 'admin.account.deactivated', [
            'entity_type' => 'user',
            'entity_id' => $targetId,
            'meta' => ['email' => $target['email'] ?? null, 'reason' => security_clean_text($data->reason ?? '', 200)],
        ]);

        security_json_response(200, ['message' => $activate ? 'Account activated.' : 'Account deactivated and sessions revoked.']);
    }

    if ($action === 'force_logout') {
        $usersCol->updateOne(
            ['legacy_id' => $targetId],
            ['$set' => ['token_version' => ((int) ($target['token_version'] ?? 0)) + 1, 'updated_at' => new DateTime()]]
        );
        session_revoke_all_for_user($targetId, 'admin_force_logout');

        audit_log((int) $user->user_id, 'admin.account.force_logout', [
            'entity_type' => 'user',
            'entity_id' => $targetId,
            'meta' => ['email' => $target['email'] ?? null],
        ]);

        security_json_response(200, ['message' => 'All sessions revoked for this account.']);
    }

    if ($action === 'reset_mfa') {
        $usersCol->updateOne(
            ['legacy_id' => $targetId],
            ['$set' => [
                'mfa_enabled' => 0,
                'mfa_secret' => null,
                'mfa_recovery_codes' => null,
                'mfa_last_step' => null,
                'token_version' => ((int) ($target['token_version'] ?? 0)) + 1,
                'updated_at' => new DateTime(),
            ]]
        );
        session_revoke_all_for_user($targetId, 'admin_mfa_reset');

        audit_log((int) $user->user_id, 'admin.account.mfa_reset', [
            'entity_type' => 'user',
            'entity_id' => $targetId,
            'meta' => ['email' => $target['email'] ?? null],
        ]);

        security_json_response(200, ['message' => 'MFA reset and sessions revoked for this account.']);
    }

    if ($action === 'change_role') {
        if ($targetIsTenant) {
            security_json_response(400, ['message' => 'Tenant account roles cannot be changed here.']);
        }

        $newRole = isset($data->staff_role) && is_string($data->staff_role) ? trim($data->staff_role) : '';
        if (!in_array($newRole, JPT_STAFF_ROLES, true)) {
            security_json_response(400, ['message' => 'A valid staff role is required.']);
        }
        if ($targetId === (int) $user->user_id) {
            security_json_response(400, ['message' => 'You cannot change your own role.']);
        }

        $legacy = permission_legacy_role_for_staff($newRole);
        $usersCol->updateOne(
            ['legacy_id' => $targetId, 'role' => ['$ne' => 'tenant'], 'account_type' => ['$ne' => 'tenant']],
            ['$set' => [
                'staff_role' => $newRole,
                'role' => $legacy,
                'token_version' => ((int) ($target['token_version'] ?? 0)) + 1,
                'updated_at' => new DateTime(),
            ]]
        );
        session_revoke_all_for_user($targetId, 'admin_role_changed');

        audit_log((int) $user->user_id, 'admin.account.role_changed', [
            'entity_type' => 'user',
            'entity_id' => $targetId,
            'meta' => [
                'email' => $target['email'] ?? null,
                'from' => $targetEffective,
                'to' => $newRole,
            ],
        ]);

        security_json_response(200, ['message' => 'Staff role updated and sessions revoked.']);
    }

    if ($action === 'trigger_password_reset') {
        $email = (string) ($target['email'] ?? '');
        if (!security_is_email($email)) {
            security_json_response(400, ['message' => 'Account does not have a valid email address.']);
        }

        try {
            $resets = getCollection('password_resets');
            $now = new DateTime();
            $resets->deleteMany(['created_at' => ['$lt' => (clone $now)->modify('-1 day')]]);

            $token = bin2hex(random_bytes(32));
            $tokenHash = hash('sha256', $token);

            $resets->deleteMany(['email' => $email]);
            $resets->insertOne([
                'email' => $email,
                'token' => $tokenHash,
                'created_at' => $now,
            ]);

            $frontend = rtrim(getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app', '/');
            $resetLink = $frontend . '/reset-password?token=' . $token;

            $emailBody = "
                <div style='font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #E5DDCD; border-radius: 8px;'>
                    <h2 style='color: #C5A059;'>Jump PropTech Password Reset</h2>
                    <p>Hello,</p>
                    <p>An administrator initiated a password reset for your account. This link expires in 30 minutes and can only be used once.</p>
                    <div style='text-align: center; margin: 30px 0;'>
                        <a href='{$resetLink}' style='display: inline-block; padding: 14px 28px; background-color: #C5A059; color: #000; text-decoration: none; font-weight: bold; border-radius: 6px;'>Reset Password</a>
                    </div>
                    <p>If you did not expect this, please contact the office.</p>
                </div>
            ";

            $sent = sendEmail($email, 'Reset Your Jump PropTech Password', $emailBody);
        } catch (Throwable $e) {
            error_log('Admin-triggered password reset failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'Password reset could not be initiated.']);
        }

        audit_log((int) $user->user_id, 'admin.account.password_reset_triggered', [
            'entity_type' => 'user',
            'entity_id' => $targetId,
            'meta' => ['email' => $email, 'email_sent' => (bool) $sent],
        ]);

        security_json_response(200, [
            'message' => $sent
                ? 'Password reset email sent to the account holder.'
                : 'Password reset initiated, but the email could not be sent. Share a new reset request if needed.',
        ]);
    }

    security_json_response(400, ['message' => 'Unsupported action.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
