<?php
// api/public/invite.php
//
// Public, unauthenticated endpoint for tenant invitation activation.
//
// GET  ?token=<raw>   -> verify invitation token and return application context
// POST { token, password, confirm_password } -> activate tenant account
//
// Module 6: Tenant Account Registration

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/onboarding.php';

$ip = security_client_ip();
$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'GET' && $method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

// ---------------------------------------------------------------------------
// GET: verify invitation token
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    $retry = security_rate_limit_retry($conn, 'invite_lookup', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit($conn, 'invite_lookup', $ip, 60, 3600, 900);

    $token = isset($_GET['token']) && is_string($_GET['token']) ? trim($_GET['token']) : '';
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        security_json_response(400, ['message' => 'Invalid invitation token.']);
    }

    $stmt = $conn->prepare(
        "SELECT ti.id, ti.application_id, ti.unit_id, ti.email, ti.token_hash,
                ti.status, ti.expires_at, ti.activated_at,
                a.full_name, a.id_number, a.date_of_birth, a.contact_phone,
                a.whatsapp_phone, a.current_address, a.emergency_contact_name,
                a.emergency_contact_phone, a.move_in_date, a.lease_commencement_date,
                a.lease_duration, a.occupants, a.monthly_rent, a.security_deposit,
                a.rent_due_day, a.payment_method, a.employment_info, a.additional_info,
                u.unit_number, p.name AS property_name, p.address AS property_address
         FROM tenant_invitations ti
         JOIN tenant_applications a ON ti.application_id = a.id
         JOIN units u ON ti.unit_id = u.id
         JOIN properties p ON u.property_id = p.id
         WHERE ti.token_hash = :hash
           AND ti.status = 'pending'
           AND ti.expires_at > NOW()
         LIMIT 1"
    );
    $stmt->execute([':hash' => hash('sha256', $token)]);
    $invite = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$invite) {
        security_json_response(404, [
            'message' => 'This invitation link is invalid, expired or has already been used.',
        ]);
    }

    // Check if email already has an account
    $emailCheck = $conn->prepare('SELECT id, role FROM users WHERE email = :email LIMIT 1');
    $emailCheck->execute([':email' => $invite['email']]);
    $existingUser = $emailCheck->fetch(PDO::FETCH_ASSOC);

    echo json_encode([
        'valid' => true,
        'invitation_id' => (int) $invite['id'],
        'email' => $invite['email'],
        'full_name' => $invite['full_name'],
        'unit_number' => $invite['unit_number'],
        'property_name' => $invite['property_name'],
        'property_address' => $invite['property_address'],
        'expires_at' => $invite['expires_at'],
        'existing_account' => $existingUser !== false,
        'existing_role' => $existingUser['role'] ?? null,
        'application_data' => [
            'id_number' => $invite['id_number'],
            'date_of_birth' => $invite['date_of_birth'],
            'contact_phone' => $invite['contact_phone'],
            'whatsapp_phone' => $invite['whatsapp_phone'],
            'current_address' => $invite['current_address'],
            'emergency_contact_name' => $invite['emergency_contact_name'],
            'emergency_contact_phone' => $invite['emergency_contact_phone'],
            'move_in_date' => $invite['move_in_date'],
            'lease_commencement_date' => $invite['lease_commencement_date'],
            'lease_duration' => $invite['lease_duration'],
            'occupants' => (int) $invite['occupants'],
            'monthly_rent' => (float) $invite['monthly_rent'],
            'security_deposit' => (float) $invite['security_deposit'],
            'rent_due_day' => (int) $invite['rent_due_day'],
            'payment_method' => $invite['payment_method'],
            'employment_info' => $invite['employment_info'],
            'additional_info' => $invite['additional_info'],
        ],
    ]);
}

// ---------------------------------------------------------------------------
// POST: activate tenant account
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $retry = security_rate_limit_retry($conn, 'invite_activate', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Too many activation attempts. Please try again later.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit($conn, 'invite_activate', $ip, 10, 3600, 1800);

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
    $stmt = $conn->prepare(
        "SELECT ti.id, ti.application_id, ti.unit_id, ti.email, ti.token_hash,
                ti.status, ti.expires_at,
                a.full_name, a.phone, a.id_number,
                p.owner_id, p.name AS property_name
         FROM tenant_invitations ti
         JOIN tenant_applications a ON ti.application_id = a.id
         JOIN units u ON ti.unit_id = u.id
         JOIN properties p ON u.property_id = p.id
         WHERE ti.token_hash = :hash
           AND ti.status = 'pending'
           AND ti.expires_at > NOW()
         LIMIT 1"
    );
    $stmt->execute([':hash' => hash('sha256', $token)]);
    $invite = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$invite) {
        security_json_response(404, [
            'message' => 'This invitation link is invalid, expired or has already been used.',
        ]);
    }

    // Check if email already has an account
    $emailCheck = $conn->prepare('SELECT id, role, account_type FROM users WHERE email = :email LIMIT 1');
    $emailCheck->execute([':email' => $invite['email']]);
    $existingUser = $emailCheck->fetch(PDO::FETCH_ASSOC);

    if ($existingUser !== false) {
        // Link existing account to this application
        $newUserId = (int) $existingUser['id'];
        // Update role if needed
        if ($existingUser['account_type'] !== 'tenant' || $existingUser['role'] !== 'tenant') {
            $conn->prepare(
                "UPDATE users SET role = 'tenant', account_type = 'tenant' WHERE id = :id"
            )->execute([':id' => $newUserId]);
        }
    } else {
        // Create new user account
        $userInsert = $conn->prepare(
            "INSERT INTO users (full_name, email, password_hash, phone, role, account_type, subscription_status)
             VALUES (:full_name, :email, :password_hash, :phone, 'tenant', 'tenant', 'active')"
        );
        $userInsert->execute([
            ':full_name' => $invite['full_name'],
            ':email' => $invite['email'],
            ':password_hash' => security_hash_password($password),
            ':phone' => $invite['phone'],
        ]);
        $newUserId = (int) $conn->lastInsertId();
    }

    try {
        $conn->beginTransaction();

        // Create tenant record
        $ownerId = (int) ($invite['owner_id'] ?? 0);
        if ($ownerId < 1) {
            $ownerId = 1; // Default to first admin
        }

        $tenantInsert = $conn->prepare(
            "INSERT INTO tenants
                (owner_id, user_id, unit_id, status, name, phone, email, lease_start,
                 lease_end, deposit, monthly_rent, id_number,
                 emergency_contact_name, emergency_contact_phone, occupants)
             VALUES
                (:owner_id, :user_id, :unit_id, 'active', :name, :phone, :email, :lease_start,
                 :lease_end, :deposit, :monthly_rent, :id_number,
                 :emergency_name, :emergency_phone, :occupants)"
        );
        // We need lease dates from the application data
        // The application data was stored in the application table
        $appStmt = $conn->prepare(
            "SELECT lease_start, lease_end, deposit, monthly_rent, rent_due_day, id_number,
                    emergency_contact_name, emergency_contact_phone, occupants
             FROM tenant_applications WHERE id = :app_id"
        );
        $appStmt->execute([':app_id' => $invite['application_id']]);
        $appData = $appStmt->fetch(PDO::FETCH_ASSOC);

        $tenantInsert->execute([
            ':owner_id' => $ownerId,
            ':user_id' => $newUserId,
            ':unit_id' => $invite['unit_id'],
            ':name' => $invite['full_name'],
            ':phone' => $invite['phone'],
            ':email' => $invite['email'],
            ':lease_start' => $appData['lease_start'] ?? null,
            ':lease_end' => $appData['lease_end'] ?? null,
            ':deposit' => $appData['deposit'] ?? 0,
            ':monthly_rent' => $appData['monthly_rent'] ?? 0,
            ':id_number' => $appData['id_number'] ?? null,
            ':emergency_name' => $appData['emergency_contact_name'] ?? null,
            ':emergency_phone' => $appData['emergency_contact_phone'] ?? null,
            ':occupants' => (int) ($appData['occupants'] ?? 1),
        ]);
        $newTenantId = (int) $conn->lastInsertId();

        // Mark invitation as activated
        $conn->prepare(
            "UPDATE tenant_invitations SET status = 'activated', activated_at = NOW()
             WHERE id = :id"
        )->execute([':id' => $invite['id']]);

        // Update application with tenant_id and user_id
        $conn->prepare(
            "UPDATE tenant_applications
             SET tenant_id = :tenant_id, user_id = :user_id
             WHERE id = :app_id"
        )->execute([
            ':tenant_id' => $newTenantId,
            ':user_id' => $newUserId,
            ':app_id' => $invite['application_id'],
        ]);

        // Update unit status to Occupied
        $conn->prepare(
            "UPDATE units SET status = 'Occupied' WHERE id = :unit_id"
        )->execute([':unit_id' => $invite['unit_id']]);

        // Create first rent record
        $leaseStart = $appData['lease_start'] ?? date('Y-m-01');
        $dueDay = $appData['rent_due_day'] ?? 1;
        $monthlyRent = $appData['monthly_rent'] ?? 0;
        $conn->prepare(
            "INSERT INTO rent_records (tenant_id, unit_id, month_for, due_date, amount, status)
             VALUES (:tenant_id, :unit_id, :month, :due_date, :amount, 'Pending')"
        )->execute([
            ':tenant_id' => $newTenantId,
            ':unit_id' => $invite['unit_id'],
            ':month' => date('Y-m-01'),
            ':due_date' => date('Y-m-01', strtotime("+$dueDay days")),
            ':amount' => $monthlyRent,
        ]);

        $conn->commit();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->rollBack();
        }
        error_log('Tenant activation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'Account activation failed. Please try again.']);
    }

    audit_log($conn, $newUserId, 'tenant.activated', [
        'entity_type' => 'tenant',
        'entity_id' => $newTenantId,
        'meta' => ['application_id' => $invite['application_id'], 'unit_id' => $invite['unit_id']],
    ]);

    security_json_response(200, [
        'message' => 'Account activated successfully. You can now sign in.',
        'tenant_id' => $newTenantId,
        'user_id' => $newUserId,
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
