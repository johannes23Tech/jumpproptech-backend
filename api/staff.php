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
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$usersCol = getCollection('users');

if ($method === 'GET') {
    permission_require($actor, 'staff.view');

    $cursor = $usersCol->find([], ['sort' => ['full_name' => 1]]);
    $staff = [];

    foreach ($cursor as $u) {
        $u = docToArray($u);
        $staff[] = $u;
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

    if (!staff_valid_role($staffRole)) {
        security_json_response(400, ["message" => "A valid staff role is required."]);
    }

    if ($usersCol->findOne(['email' => $email])) {
        security_json_response(409, ["message" => "An account with this email already exists."]);
    }

    $hashedPassword = security_hash_password($password);

    $userDoc = [
        'legacy_id' => null,
        'full_name' => $fullName,
        'email' => $email,
        'password_hash' => $hashedPassword,
        'phone' => null,
        'role' => $staffRole,
        'staff_role' => $staffRole,
        'account_type' => 'staff',
        'is_active' => (int) $isActive,
        'token_version' => 0,
        'mfa_enabled' => 0,
        'permissions' => [],
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];

    $result = $usersCol->insertOne($userDoc);
    $userId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'staff.created', [
        'entity_type' => 'user',
        'entity_id' => (string) $userId,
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

    $staffId = strToObjectId($data->id ?? '');
    if (!$staffId) {
        security_json_response(400, ["message" => "A valid staff id is required."]);
    }

    $updateSet = [];

    if (isset($data->fullName)) {
        $name = security_clean_text($data->fullName, 100);
        if ($name === '') {
            security_json_response(400, ["message" => "Name cannot be empty."]);
        }
        $updateSet['full_name'] = $name;
    }
    if (isset($data->email)) {
        $email = strtolower(trim((string) $data->email));
        if ($email !== '' && !security_is_email($email)) {
            security_json_response(400, ["message" => "A valid email is required."]);
        }
        $updateSet['email'] = $email;
    }
    if (isset($data->password)) {
        $password = (string) $data->password;
        $policyError = security_validate_password($password);
        if ($policyError !== null) {
            security_json_response(400, ["message" => $policyError]);
        }
        $updateSet['password_hash'] = security_hash_password($password);
    }
    if (isset($data->staffRole)) {
        if (!staff_valid_role($data->staffRole)) {
            security_json_response(400, ["message" => "A valid staff role is required."]);
        }
        $updateSet['staff_role'] = $data->staffRole;
        $updateSet['role'] = $data->staffRole;
    }
    if (isset($data->is_active)) {
        $updateSet['is_active'] = (bool) $data->is_active;
    }

    if (empty($updateSet)) {
        security_json_response(400, ["message" => "Nothing to update."]);
    }

    $updateSet['updated_at'] = new DateTime();

    $usersCol->updateOne(
        ['_id' => $staffId],
        ['$set' => $updateSet]
    );

    audit_log((int) $user->user_id, 'staff.updated', [
        'entity_type' => 'user',
        'entity_id' => (string) $staffId,
    ]);

    security_json_response(200, ["message" => "Staff account updated."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
