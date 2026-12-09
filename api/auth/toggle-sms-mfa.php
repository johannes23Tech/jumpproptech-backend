<?php
// api/auth/toggle-sms-mfa.php — Enable/disable SMS OTP for login
//
// POST /api/auth/toggle-sms-mfa.php
// Body: { enabled: true|false }
//
// Requires authentication. Only the account owner can toggle their own SMS MFA.

declare(strict_types=1);

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/permissions.php';
require_once '../../middleware/check_role.php';
require_once '../../config/sms.php';

$user = authenticate();
$actor = (array) $user;
$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['enabled']) || !is_bool($data['enabled'])) {
    security_json_response(400, ['message' => 'enabled field (boolean) is required.']);
}

$enabled = (bool) $data['enabled'];
$userId = (int) ($user->user_id ?? 0);

// Users can only toggle their own SMS MFA
if ($userId < 1) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

$usersCol = getCollection('users');
$userDoc = $usersCol->findOne(['legacy_id' => $userId]);

if (!$userDoc) {
    security_json_response(404, ['message' => 'User not found.']);
}

// Phone must be verified before enabling SMS MFA
if ($enabled && (int) ($userDoc['phone_verified'] ?? 0) !== 1) {
    security_json_response(400, ['message' => 'Phone number must be verified before enabling SMS MFA.']);
}

$usersCol->updateOne(
    ['_id' => $userDoc['_id']],
    [
        '$set' => [
            'sms_mfa_enabled' => $enabled ? 1 : 0,
            'updated_at' => new DateTime(),
        ],
    ]
);

audit_log(
    $userId,
    'auth.sms_mfa_toggle',
    [
        'entity_type' => 'user',
        'entity_id' => $userId,
        'outcome' => 'success',
        'meta' => ['sms_mfa_enabled' => $enabled],
    ]
);

security_json_response(200, [
    'message' => 'SMS MFA ' . ($enabled ? 'enabled' : 'disabled') . '.',
    'sms_mfa_enabled' => $enabled,
]);
