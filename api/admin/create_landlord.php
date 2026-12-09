<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();

// LEGACY: this endpoint predates the internal staff model. New staff accounts
// must be created through api/staff.php. It is retained only for historical
// compatibility and is restricted to staff managers.
permission_require((array) $user, 'staff.manage');

$data = json_decode(file_get_contents("php://input"));

if (!is_object($data)
    || empty($data->full_name) || !is_string($data->full_name)
    || empty($data->email) || !is_string($data->email)
    || empty($data->password) || !is_string($data->password)) {
    security_json_response(400, ["message" => "All fields are required."]);
}

$fullName = security_clean_text($data->full_name, 100);
$email = strtolower(trim($data->email));
$phone = security_clean_text($data->phone ?? '', 20);

if ($fullName === '' || !security_is_email($email)) {
    security_json_response(400, ["message" => "A valid name and email are required."]);
}

$policyError = security_validate_password($data->password);
if ($policyError !== null) {
    security_json_response(400, ["message" => $policyError]);
}

$retryAfter = security_rate_limit_retry('create_landlord', (string) $user->user_id);
if ($retryAfter > 0) {
    security_json_response(429, ["message" => "Too many requests. Please try again later."], ["Retry-After" => (string) $retryAfter]);
}

try {
    $usersCol = getCollection('users');

    // Check if email exists
    if ($usersCol->findOne(['email' => $email]) !== null) {
        audit_log((int) $user->user_id, 'admin.landlord.create_rejected', [
            'actor_email' => $user->email ?? null,
            'outcome' => 'failure',
            'meta' => ['reason' => 'email_exists', 'target_email' => $email],
        ]);
        security_json_response(400, ["message" => "Email already exists."]);
    }

    $insert = db_insert('users', [
        'full_name' => $fullName,
        'email' => $email,
        'password_hash' => security_hash_password($data->password),
        'phone_number' => $phone !== '' ? $phone : null,
        'role' => 'landlord',
        'account_type' => 'staff',
        'is_active' => 1,
        'email_verified' => true,
        'phone_verified' => false,
        'token_version' => 0,
    ]);

    $newId = (int) $insert['id'];

    security_rate_limit_hit('create_landlord', (string) $user->user_id, 20, 3600, 3600);

    audit_log((int) $user->user_id, 'admin.landlord.created', [
        'actor_email' => $user->email ?? null,
        'entity_type' => 'user',
        'entity_id' => $newId,
        'meta' => ['target_email' => $email],
    ]);

    security_json_response(201, ["message" => "Landlord created successfully.", "id" => $newId]);
} catch (Throwable $e) {
    error_log('Landlord creation failed: ' . $e->getMessage());
    security_json_response(500, ["message" => "Landlord could not be created."]);
}
