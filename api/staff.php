<?php
// api/staff.php
//
// Staff account management for the internal JUMP PROPTECH platform.
// Replaces the retired landlord/agency sign-up flow.
//
// GET    /api/staff.php          - list staff accounts
// POST   /api/staff.php          - create a staff account
// PATCH  /api/staff.php          - change a staff role or active state
//
// All actions require the staff.view / staff.manage permissions and are
// audited. Tenants are never managed through this endpoint.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/sessions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];
$actorIsSuperAdmin = permission_role_for_user($actor) === 'super_administrator';

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$usersCol = getCollection('users');

if ($method === 'GET') {
    permission_require($actor, 'staff.view');

    $cursor = $usersCol->find(
        ['role' => ['$ne' => 'tenant'], 'account_type' => ['$ne' => 'tenant']],
        [
            'sort' => ['full_name' => 1],
            'projection' => [
                '_id' => 0,
                'legacy_id' => 1,
                'full_name' => 1,
                'email' => 1,
                'phone' => 1,
                'phone_number' => 1,
                'role' => 1,
                'staff_role' => 1,
                'account_type' => 1,
                'company_id' => 1,
                'is_active' => 1,
                'mfa_enabled' => 1,
                'created_at' => 1,
                'updated_at' => 1,
            ],
        ]
    );
    $staff = [];

    foreach ($cursor as $u) {
        $u = docToArray($u);
        $staff[] = [
            'id' => (int) ($u['legacy_id'] ?? 0),
            'legacy_id' => (int) ($u['legacy_id'] ?? 0),
            'full_name' => (string) ($u['full_name'] ?? ''),
            'email' => (string) ($u['email'] ?? ''),
            'phone' => $u['phone'] ?? $u['phone_number'] ?? null,
            'role' => $u['role'] ?? null,
            'staff_role' => $u['staff_role'] ?? null,
            'effective_role' => permission_role_for_user($u),
            'account_type' => 'staff',
            'company_id' => isset($u['company_id']) ? (int) $u['company_id'] : null,
            'is_active' => (int) ($u['is_active'] ?? 1) === 1,
            'mfa_enabled' => (int) ($u['mfa_enabled'] ?? 0) === 1,
            'created_at' => normalize_bson($u['created_at'] ?? null),
            'updated_at' => normalize_bson($u['updated_at'] ?? null),
        ];
    }

    if (isset($_GET['id'])) {
        $requestedId = filter_var($_GET['id'], FILTER_VALIDATE_INT);
        if ($requestedId === false || $requestedId < 1) {
            security_json_response(400, ['message' => 'Invalid staff id.']);
        }
        foreach ($staff as $member) {
            if ((int) $member['id'] === (int) $requestedId) {
                security_json_response(200, ['staff' => $member]);
            }
        }
        security_json_response(404, ['message' => 'Staff account not found.']);
    }

    json_out($staff);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'staff.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $fullName = security_clean_text($data->full_name ?? '', 100);
    $email = strtolower(trim((string) ($data->email ?? '')));
    $password = (string) ($data->password ?? '');
    $staffRole = isset($data->staff_role) ? (string) $data->staff_role : '';
    $isActive = isset($data->is_active) ? (bool) $data->is_active : true;

    if ($fullName === '' || !security_is_email($email)) {
        security_json_response(400, ["message" => "A valid name and email are required."]);
    }

    $policyError = security_validate_password($password);
    if ($policyError !== null) {
        security_json_response(400, ["message" => $policyError]);
    }

    if (!in_array($staffRole, JPT_STAFF_ROLES, true)) {
        security_json_response(400, ["message" => "A valid staff role is required."]);
    }
    if ($staffRole === 'super_administrator' && !$actorIsSuperAdmin) {
        security_json_response(403, ["message" => "Only a Super Administrator can create another Super Administrator."]);
    }

    if ($usersCol->findOne(['email' => $email])) {
        security_json_response(409, ["message" => "An account with this email already exists."]);
    }

    $hashedPassword = security_hash_password($password);

    $userDoc = [

        'full_name' => $fullName,
        'email' => $email,
        'password_hash' => $hashedPassword,
        'phone' => null,
        'company_id' => $actor['company_id'] ?? null,
        'role' => permission_legacy_role_for_staff($staffRole),
        'staff_role' => $staffRole,
        'account_type' => 'staff',
        'is_active' => (int) $isActive,
        'token_version' => 0,
        'mfa_enabled' => 0,
        'permissions' => [],
    ];

    $insert = db_insert('users', $userDoc);
    $userId = (int) $insert['id'];

    audit_log((int) $user->user_id, 'staff.created', [
        'entity_type' => 'user',
        'entity_id' => $userId,
        'meta' => ['role' => $staffRole, 'email' => $email],
    ]);

    security_json_response(201, ["message" => "Staff account created."]);
}

if ($method === 'PATCH') {
    permission_require($actor, 'staff.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $staffId = to_legacy_id($data->id ?? null);
    if (!$staffId) {
        security_json_response(400, ["message" => "A valid staff id is required."]);
    }

    $target = $usersCol->findOne(['legacy_id' => $staffId]);
    if (!$target) {
        security_json_response(404, ["message" => "Staff account not found."]);
    }
    $target = docToArray($target);
    if (($target['role'] ?? null) === 'tenant' || ($target['account_type'] ?? null) === 'tenant') {
        security_json_response(400, ["message" => "Tenant accounts are not managed through this endpoint."]);
    }
    if (!$actorIsSuperAdmin && permission_role_for_user($target) === 'super_administrator') {
        security_json_response(403, ["message" => "Only a Super Administrator can manage a Super Administrator account."]);
    }

    $updateSet = [];

    if (isset($data->fullName) || isset($data->full_name)) {
        $rawName = $data->fullName ?? $data->full_name;
        if (!is_string($rawName)) {
            security_json_response(400, ["message" => "Name must be text."]);
        }
        $name = security_clean_text($rawName, 100);
        if ($name === '') {
            security_json_response(400, ["message" => "Name cannot be empty."]);
        }
        $updateSet['full_name'] = $name;
    }
    if (isset($data->email)) {
        if (!is_string($data->email)) {
            security_json_response(400, ["message" => "A valid email is required."]);
        }
        $email = strtolower(trim($data->email));
        if (!security_is_email($email)) {
            security_json_response(400, ["message" => "A valid email is required."]);
        }
        $duplicate = $usersCol->findOne([
            'email' => $email,
            'legacy_id' => ['$ne' => $staffId],
        ]);
        if ($duplicate !== null) {
            security_json_response(409, ["message" => "An account with this email already exists."]);
        }
        $updateSet['email'] = $email;
    }
    if (property_exists($data, 'password')) {
        if (!is_string($data->password)) {
            security_json_response(400, ["message" => "Password must be text."]);
        }
        $password = $data->password;
        $policyError = security_validate_password($password);
        if ($policyError !== null) {
            security_json_response(400, ["message" => $policyError]);
        }
        $updateSet['password_hash'] = security_hash_password($password);
    }
    if (property_exists($data, 'phone') || property_exists($data, 'phoneNumber')) {
        $rawPhone = $data->phone ?? $data->phoneNumber ?? null;
        if ($rawPhone !== null && !is_string($rawPhone)) {
            security_json_response(400, ["message" => "Phone number must be text."]);
        }
        $phone = security_clean_text($rawPhone ?? '', 20);
        $updateSet['phone'] = $phone !== '' ? $phone : null;
    }
    if (isset($data->staffRole)) {
        if (!is_string($data->staffRole) || !in_array($data->staffRole, JPT_STAFF_ROLES, true)) {
            security_json_response(400, ["message" => "A valid staff role is required."]);
        }
        if ($data->staffRole === 'super_administrator' && !$actorIsSuperAdmin) {
            security_json_response(403, ["message" => "Only a Super Administrator can assign the Super Administrator role."]);
        }
        $updateSet['staff_role'] = $data->staffRole;
        $updateSet['role'] = permission_legacy_role_for_staff($data->staffRole);
        $updateSet['account_type'] = 'staff';
    }
    if (isset($data->is_active)) {
        $updateSet['is_active'] = (bool) $data->is_active;
    }

    if (empty($updateSet)) {
        security_json_response(400, ["message" => "Nothing to update."]);
    }

    if (
        $staffId === (int) $user->user_id
        && (isset($updateSet['staff_role'])
            || isset($updateSet['password_hash'])
            || (($updateSet['is_active'] ?? true) === false))
    ) {
        security_json_response(400, [
            "message" => "You cannot change your own role or password or deactivate your own account here.",
        ]);
    }

    $revokeSessions = isset($updateSet['staff_role'])
        || isset($updateSet['is_active'])
        || isset($updateSet['password_hash'])
        || isset($updateSet['email']);
    if ($revokeSessions) {
        $updateSet['token_version'] = (int) ($target['token_version'] ?? 0) + 1;
    }
    $updateSet['updated_at'] = new DateTime();

    $usersCol->updateOne(
        ['legacy_id' => $staffId],
        ['$set' => $updateSet]
    );

    if ($revokeSessions) {
        session_revoke_all_for_user($staffId, 'staff_account_updated');
    }

    audit_log((int) $user->user_id, 'staff.updated', [
        'entity_type' => 'user',
        'entity_id' => $staffId,
        'meta' => [
            'from_role' => permission_role_for_user($target),
            'to_role' => $updateSet['staff_role'] ?? permission_role_for_user($target),
            'is_active' => $updateSet['is_active'] ?? null,
        ],
    ]);

    security_json_response(200, ["message" => "Staff account updated."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
