<?php
// api/public/invite.php
//
// Public, unauthenticated endpoint for tenant invitation activation.
//
// GET  ?token=<raw>   -> verify invitation token and return application context
// POST { token, password, confirm_password } -> activate tenant account
//
// Module 6: Tenant Account Registration

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/onboarding.php';

$ip = security_client_ip();
$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET' && $method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$invitationsCol = getCollection('tenant_invitations');
$applicationsCol = getCollection('tenant_applications');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$usersCol = getCollection('users');
$tenantsCol = getCollection('tenants');

/**
 * Resolve a raw invitation token to its invitation, application, unit and
 * property. Returns null when the token is invalid, expired or already used.
 */
function invite_resolve(string $token): ?array
{
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        return null;
    }

    $invitation = getCollection('tenant_invitations')->findOne([
        'token_hash' => hash('sha256', $token),
        'status' => 'pending',
        'expires_at' => ['$gt' => new DateTime()],
    ]);
    if ($invitation === null) {
        return null;
    }
    $invitation = docToArray($invitation);

    $application = getCollection('tenant_applications')->findOne(['legacy_id' => (int) ($invitation['application_id'] ?? 0)]);
    $unit = getCollection('units')->findOne(['legacy_id' => (int) ($invitation['unit_id'] ?? 0)]);
    $property = $unit ? getCollection('properties')->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]) : null;

    return [
        'invitation' => $invitation,
        'application' => $application ? docToArray($application) : [],
        'unit' => $unit ? docToArray($unit) : [],
        'property' => $property ? docToArray($property) : [],
    ];
}

// ---------------------------------------------------------------------------
// GET: verify invitation token
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    $retry = security_rate_limit_retry('invite_lookup', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit('invite_lookup', $ip, 60, 3600, 900);

    $token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        security_json_response(400, ['message' => 'Invalid invitation token.']);
    }

    $resolved = invite_resolve($token);
    if ($resolved === null) {
        security_json_response(404, [
            'message' => 'This invitation link is invalid, expired or has already been used.',
        ]);
    }

    $invite = $resolved['invitation'];
    $application = $resolved['application'];
    $unit = $resolved['unit'];
    $property = $resolved['property'];

    // Check if the email already has an account.
    $existingUser = $usersCol->findOne(['email' => $invite['email'] ?? '']);

    json_out([
        'valid' => true,
        'invitation_id' => (int) ($invite['legacy_id'] ?? 0),
        'email' => $invite['email'] ?? null,
        'full_name' => $application['full_name'] ?? null,
        'unit_number' => $unit['unit_number'] ?? null,
        'property_name' => $property['name'] ?? null,
        'property_address' => $property['address'] ?? null,
        'expires_at' => normalize_bson($invite['expires_at'] ?? null),
        'existing_account' => $existingUser !== null,
        'existing_role' => $existingUser['role'] ?? null,
        'application_data' => [
            'id_number' => $application['id_number'] ?? null,
            'date_of_birth' => normalize_bson($application['date_of_birth'] ?? null),
            'contact_phone' => $application['contact_phone'] ?? null,
            'whatsapp_phone' => $application['whatsapp_phone'] ?? null,
            'current_address' => $application['current_address'] ?? null,
            'emergency_contact_name' => $application['emergency_contact_name'] ?? null,
            'emergency_contact_phone' => $application['emergency_contact_phone'] ?? null,
            'move_in_date' => normalize_bson($application['move_in_date'] ?? null),
            'lease_commencement_date' => normalize_bson($application['lease_commencement_date'] ?? null),
            'lease_duration' => $application['lease_duration'] ?? null,
            'occupants' => (int) ($application['occupants'] ?? 1),
            'monthly_rent' => (float) ($application['monthly_rent'] ?? 0),
            'security_deposit' => (float) ($application['security_deposit'] ?? 0),
            'rent_due_day' => (int) ($application['rent_due_day'] ?? 1),
            'payment_method' => $application['payment_method'] ?? null,
            'employment_info' => $application['employment_info'] ?? null,
            'additional_info' => $application['additional_info'] ?? null,
        ],
    ]);
    exit();
}

// ---------------------------------------------------------------------------
// POST: activate tenant account
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $retry = security_rate_limit_retry('invite_activate', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Too many activation attempts. Please try again later.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit('invite_activate', $ip, 10, 3600, 1800);

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $token = isset($data->token) && is_string($data->token) ? trim($data->token) : '';
    $password = isset($data->password) && is_string($data->password) ? $data->password : '';
    $confirmPassword = isset($data->confirm_password) && is_string($data->confirm_password) ? $data->confirm_password : '';

    // Validate password
    $policyError = security_validate_password($password);
    if ($policyError !== null) {
        security_json_response(400, ['message' => $policyError]);
    }
    if ($password !== $confirmPassword) {
        security_json_response(400, ['message' => 'Passwords do not match.']);
    }

    // Find the invitation
    $resolved = invite_resolve($token);
    if ($resolved === null) {
        security_json_response(404, [
            'message' => 'This invitation link is invalid, expired or has already been used.',
        ]);
    }

    $invite = $resolved['invitation'];
    $application = $resolved['application'];
    $unit = $resolved['unit'];
    $property = $resolved['property'];

    // Check if the email already has an account.
    $existingUser = $usersCol->findOne(['email' => $invite['email'] ?? '']);

    if ($existingUser !== null) {
        // Link existing account to this application.
        $newUserId = (int) $existingUser['legacy_id'];
        if (($existingUser['account_type'] ?? null) !== 'tenant' || ($existingUser['role'] ?? null) !== 'tenant') {
            $usersCol->updateOne(
                ['legacy_id' => $newUserId],
                ['$set' => ['role' => 'tenant', 'account_type' => 'tenant', 'updated_at' => new DateTime()]]
            );
        }
    } else {
        // Create new user account.
        $insert = db_insert('users', [
            'full_name' => $application['full_name'] ?? $invite['email'],
            'email' => $invite['email'],
            'password_hash' => security_hash_password($password),
            'phone_number' => $application['phone'] ?? null,
            'role' => 'tenant',
            'account_type' => 'tenant',
            'is_active' => 1,
            'email_verified' => true,
            'phone_verified' => false,
            'token_version' => 0,
        ]);
        $newUserId = (int) $insert['id'];
    }

    try {
        $now = new DateTime();

        // Create tenant record from the application data.
        $ownerId = (int) ($property['owner_id'] ?? 0);
        if ($ownerId < 1) {
            $ownerId = 1; // Default to the first admin
        }

        $tenantInsert = db_insert('tenants', [
            'owner_id' => $ownerId,
            'user_id' => (string) $newUserId,
            'unit_id' => (int) ($invite['unit_id'] ?? 0),
            'status' => 'active',
            'name' => $application['full_name'] ?? null,
            'phone' => $application['phone'] ?? null,
            'email' => $invite['email'] ?? null,
            'lease_start' => $application['lease_start'] ?? null,
            'lease_end' => $application['lease_end'] ?? null,
            'deposit' => $application['deposit'] ?? 0,
            'monthly_rent' => $application['monthly_rent'] ?? 0,
            'rent_due_day' => $application['rent_due_day'] ?? 1,
            'id_number' => $application['id_number'] ?? null,
            'emergency_contact_name' => $application['emergency_contact_name'] ?? null,
            'emergency_contact_phone' => $application['emergency_contact_phone'] ?? null,
            'occupants' => (int) ($application['occupants'] ?? 1),
        ]);
        $newTenantId = (int) $tenantInsert['id'];

        // Mark invitation as activated.
        $invitationsCol->updateOne(
            ['legacy_id' => (int) ($invite['legacy_id'] ?? 0)],
            ['$set' => ['status' => 'activated', 'activated_at' => $now]]
        );

        // Update application with tenant_id and user_id.
        $applicationsCol->updateOne(
            ['legacy_id' => (int) ($invite['application_id'] ?? 0)],
            ['$set' => ['tenant_id' => $newTenantId, 'user_id' => $newUserId, 'updated_at' => $now]]
        );

        // Update unit status to Occupied.
        $unitsCol->updateOne(
            ['legacy_id' => (int) ($invite['unit_id'] ?? 0)],
            ['$set' => ['status' => 'Occupied', 'updated_at' => $now]]
        );

        // Create the first rent record.
        $leaseStart = $application['lease_start'] ?? date('Y-m-01');
        $dueDay = (int) ($application['rent_due_day'] ?? 1);
        $monthlyRent = (float) ($application['monthly_rent'] ?? 0);
        db_insert('rent_records', [
            'tenant_id' => $newTenantId,
            'unit_id' => (int) ($invite['unit_id'] ?? 0),
            'month_for' => date('Y-m-01'),
            'due_date' => date('Y-m-01', strtotime("+$dueDay days")),
            'amount' => $monthlyRent,
            'status' => 'Pending',
            'effective_status' => 'Pending',
            'payments' => [],
        ]);
    } catch (Throwable $e) {
        error_log('Tenant activation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'Account activation failed. Please try again.']);
    }

    audit_log($newUserId, 'tenant.activated', [
        'entity_type' => 'tenant',
        'entity_id' => $newTenantId,
        'meta' => ['application_id' => $invite['application_id'] ?? null, 'unit_id' => $invite['unit_id'] ?? null],
    ]);

    security_json_response(200, [
        'message' => 'Account activated successfully. You can now sign in.',
        'tenant_id' => $newTenantId,
        'user_id' => $newUserId,
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
