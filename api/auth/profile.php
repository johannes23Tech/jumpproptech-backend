<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$userId = (int) $user->user_id;
$users = getCollection('users');
$account = $users->findOne(['legacy_id' => $userId]);

if ($account === null) {
    security_json_response(404, ['message' => 'Account not found.']);
}

$account = docToArray($account);
if (!permission_is_staff($account)) {
    security_json_response(403, [
        'message' => 'Staff profiles are managed here. Tenant profiles use /api/tenant_profile.php.',
    ]);
}

$profilePayload = static function (array $row): array {
    return [
        'id' => (int) ($row['legacy_id'] ?? 0),
        'full_name' => (string) ($row['full_name'] ?? ''),
        'email' => (string) ($row['email'] ?? ''),
        'phone' => $row['phone'] ?? $row['phone_number'] ?? null,
        'role' => permission_role_for_user($row),
        'dashboard_key' => permission_dashboard_key_for_user($row),
        'mfa_enabled' => (int) ($row['mfa_enabled'] ?? 0) === 1,
    ];
};

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method === 'GET') {
    security_json_response(200, ['profile' => $profilePayload($account)]);
}

if ($method !== 'PATCH') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data)) {
    security_json_response(400, ['message' => 'Invalid request body.']);
}

$allowedFields = ['full_name', 'fullName', 'phone', 'phone_number'];
foreach (array_keys(get_object_vars($data)) as $field) {
    if (!in_array($field, $allowedFields, true)) {
        security_json_response(400, [
            'message' => 'Only full name and phone can be edited in a staff profile. Password changes use the password-change endpoint.',
        ]);
    }
}

$updates = [];
$changedFields = [];

if (property_exists($data, 'full_name') || property_exists($data, 'fullName')) {
    $rawName = $data->full_name ?? $data->fullName ?? null;
    if (!is_string($rawName)) {
        security_json_response(400, ['message' => 'Full name must be text.']);
    }

    $fullName = security_clean_text($rawName, 100);
    if ($fullName === '') {
        security_json_response(400, ['message' => 'Full name cannot be empty.']);
    }
    $updates['full_name'] = $fullName;
    $changedFields[] = 'full_name';
}

if (property_exists($data, 'phone') || property_exists($data, 'phone_number')) {
    $rawPhone = $data->phone ?? $data->phone_number ?? null;
    if ($rawPhone !== null && !is_string($rawPhone)) {
        security_json_response(400, ['message' => 'Phone number must be text.']);
    }

    $phone = security_clean_text($rawPhone ?? '', 20);
    $updates['phone'] = $phone !== '' ? $phone : null;
    $changedFields[] = 'phone';
}

if ($updates === []) {
    security_json_response(400, ['message' => 'Provide a full name or phone number to update.']);
}

$updates['updated_at'] = new DateTime();

try {
    $result = $users->updateOne(['legacy_id' => $userId], ['$set' => $updates]);
    if ($result->getMatchedCount() !== 1) {
        security_json_response(404, ['message' => 'Account not found.']);
    }

    audit_log($userId, 'staff.profile.updated', [
        'entity_type' => 'user',
        'entity_id' => $userId,
        'meta' => ['fields' => $changedFields],
    ]);

    $updated = $users->findOne(['legacy_id' => $userId]);
    if ($updated === null) {
        security_json_response(500, ['message' => 'Profile could not be loaded after updating.']);
    }

    security_json_response(200, [
        'message' => 'Profile updated successfully.',
        'profile' => $profilePayload(docToArray($updated)),
    ]);
} catch (Throwable $e) {
    error_log('Staff profile update failed: ' . $e->getMessage());
    security_json_response(500, ['message' => 'Profile could not be updated. Please try again.']);
}
