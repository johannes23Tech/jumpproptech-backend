<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;

// Tenants and maintenance technicians never list or create tenancy records.
if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$method = $_SERVER['REQUEST_METHOD'];
$usersCol = getCollection('users');
$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$leasesCol = getCollection('leases');
$rentCol = getCollection('rent_records');

if ($method === 'GET') {
    permission_require($actor, 'tenants.view');

    // Pagination
    $page = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1;
    $limit = filter_var($_GET['limit'] ?? 20, FILTER_VALIDATE_INT) ?: 20;
    $limit = min($limit, 100); // max page size
    $skip = ($page - 1) * $limit;

    // Single-company portfolio: authorised staff see every company tenant.
    $cursor = $tenantsCol->find([], ['sort' => ['legacy_id' => -1], 'skip' => $skip, 'limit' => $limit]);

    $tenants = [];
    foreach ($cursor as $t) {
        $t = docToArray($t);

        // Get unit and property info
        $unit = null;
        $propertyName = '';
        if (isset($t['unit_id'])) {
            $unit = $unitsCol->findOne(['legacy_id' => $t['unit_id']]);
            if ($unit) {
                $unit = docToArray($unit);
                $t['unit_number'] = $unit['unit_number'] ?? '';

                $prop = $propertiesCol->findOne(['legacy_id' => $unit['property_id']]);
                if ($prop) {
                    $prop = docToArray($prop);
                    $propertyName = $prop['name'] ?? '';
                }
            }
        }

        $t['property_name'] = $propertyName;
        $tenants[] = $t;
    }

    // Count total for pagination metadata
    $total = $tenantsCol->countDocuments([]);

    json_out([
        'page' => $page,
        'limit' => $limit,
        'total' => $total,
        'tenants' => $tenants,
    ]);
    exit();
}

if ($method === 'PATCH') {
    permission_require($actor, 'tenants.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $tenantId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    $rentDueDay = filter_var($data->rent_due_day ?? 0, FILTER_VALIDATE_INT);
    if ($tenantId === false || $tenantId < 1 || $rentDueDay === false || $rentDueDay < 1 || $rentDueDay > 31) {
        security_json_response(400, ["message" => "A valid tenant and rent due day (1-31) are required."]);
    }

    $existing = $tenantsCol->findOne(['legacy_id' => $tenantId]);
    if (!$existing) {
        security_json_response(404, ["message" => "Tenant not found."]);
    }

    $previous = $existing['rent_due_day'] ?? null;

    $tenantsCol->updateOne(
        ['legacy_id' => $tenantId],
        ['$set' => ['rent_due_day' => $rentDueDay, 'updated_at' => new DateTime()]]
    );

    audit_log((int) $user->user_id, 'tenant.rent_due_day_changed', [
        'entity_type' => 'tenant',
        'entity_id' => $tenantId,
        'meta' => ['from' => $previous === null ? null : (int) $previous, 'to' => $rentDueDay],
    ]);

    security_json_response(200, ["message" => "Rent due day updated.", "rent_due_day" => $rentDueDay]);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'tenants.manage');

    $data = json_decode(file_get_contents("php://input"));

    if (!is_object($data) || empty($data->name) || empty($data->email) || empty($data->password) || empty($data->unit_id)) {
        http_response_code(400);
        json_out(["message" => "Name, email, password and unit are required."]);
        exit();
    }

    $name = security_clean_text($data->name, 100);
    $email = strtolower(trim((string) $data->email));
    $phone = security_clean_text($data->phone ?? '', 20);

    if ($name === '' || !security_is_email($email)) {
        http_response_code(400);
        json_out(["message" => "A valid name and email are required."]);
        exit();
    }

    // Enforce the same password policy as register/reset.
    $policyError = security_validate_password((string) $data->password);
    if ($policyError !== null) {
        security_json_response(400, ["message" => $policyError]);
    }

    $unitId = strToObjectId($data->unit_id ?? '');
    $leaseStart = trim((string) ($data->lease_start ?? ''));
    $leaseEnd = trim((string) ($data->lease_end ?? ''));
    $deposit = filter_var($data->deposit ?? 0, FILTER_VALIDATE_FLOAT);
    $monthlyRent = filter_var($data->monthly_rent ?? 0, FILTER_VALIDATE_FLOAT);
    $rentDueDay = filter_var($data->rent_due_day ?? 1, FILTER_VALIDATE_INT);
    $datePattern = '/^\d{4}-\d{2}-\d{2}$/';

    if (!$unitId || !preg_match($datePattern, $leaseStart)
        || !preg_match($datePattern, $leaseEnd)
        || $leaseEnd < $leaseStart
        || $deposit === false || $deposit < 0
        || $monthlyRent === false || $monthlyRent < 0
        || $rentDueDay === false || $rentDueDay < 1 || $rentDueDay > 31) {
        security_json_response(400, [
            "message" => "A valid unit, lease period, rent due day (1-31) and non-negative deposit/rent are required."
        ]);
    }

    // Verify unit exists
    $unit = $unitsCol->findOne(['_id' => $unitId]);
    if (!$unit) {
        security_json_response(404, ["message" => "Unit not found."]);
    }
    $unit = docToArray($unit);

    // Get property info for owner_id
    $prop = $propertiesCol->findOne(['_id' => $unit['property_id']]);
    $ownerId = $prop ? ($prop['legacy_id'] ?? (int) $user->user_id) : (int) $user->user_id;

    if ($ownerId === null || (int) $ownerId < 1) {
        $ownerId = (int) $user->user_id;
    }

    // Check if email already exists
    $existingUser = $usersCol->findOne(['email' => $email]);
    if ($existingUser) {
        http_response_code(400);
        json_out(["message" => "This email is already registered to a user. Please use a different email."]);
        exit();
    }

    // Create a User Account for the Tenant
    $hashedPassword = security_hash_password((string) $data->password);
    $userDoc = [
        'full_name' => $name,
        'email' => $email,
        'password_hash' => $hashedPassword,
        'phone' => $phone,
        'role' => 'tenant',
        'staff_role' => null,
        'account_type' => 'tenant',
        'is_active' => 1,
        'token_version' => 0,
        'mfa_enabled' => 0,
        'permissions' => [],
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];
    $userResult = $usersCol->insertOne($userDoc);
    $newUserId = (string) $userResult->getInsertedId();

    // Create the Tenant Record
    $tenantDoc = [
        'legacy_id' => null, // will be set after insert
        'user_id' => $newUserId,
        'unit_id' => $unitId,
        'status' => 'active',
        'name' => $name,
        'phone' => $phone,
        'email' => $email,
        'lease_start' => $leaseStart,
        'lease_end' => $leaseEnd,
        'deposit' => $deposit,
        'monthly_rent' => $monthlyRent,
        'rent_due_day' => $rentDueDay,
        'id_number' => null,
        'occupants' => 1,
        'notes' => null,
        'emergency_contact_name' => null,
        'emergency_contact_phone' => null,
        'emergency_contact_email' => null,
        'emergency_relationship' => null,
        'vehicle_type' => null,
        'vehicle_details' => null,
        'id_document' => null,
        'move_in_date' => null,
        'move_out_date' => null,
        'terminated_at' => null,
        'termination_reason' => null,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];
    $tenantResult = $tenantsCol->insertOne($tenantDoc);
    $tenantId = (string) $tenantResult->getInsertedId();

    // Update legacy_id
    $tenantsCol->updateOne(
        ['_id' => $tenantResult->getInsertedId()],
        ['$set' => ['legacy_id' => (int) $tenantResult->getInsertedId()]]
    );

    // Create the first lease version as a draft
    $leaseId = lease_create_draft_mongo(
        (int) $tenantId,
        (int) $unitId,
        $leaseStart,
        $leaseEnd,
        (float) $monthlyRent,
        (float) $deposit,
        (int) $user->user_id,
        null,
        null,
        'Created by staff when the tenant was onboarded.'
    );

    // Update Unit status to Occupied
    $unitsCol->updateOne(
        ['_id' => $unitId],
        ['$set' => ['status' => 'Occupied', 'updated_at' => new DateTime()]]
    );

    // Create the first Pending rent obligation with its contractual due date.
    $rentDueDate = rent_due_date_for(date('Y-m-01'), (int) $rentDueDay);
    $rentDoc = [
        'legacy_id' => null,
        'tenant_id' => (int) $tenantId,
        'unit_id' => $unitId,
        'lease_id' => $leaseId,
        'month_for' => date('Y-m-01'),
        'due_date' => $rentDueDate,
        'amount' => $monthlyRent,
        'status' => 'Pending',
        'effective_status' => 'Pending',
        'payment_method' => null,
        'paid_date' => null,
        'receipt_number' => null,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];
    $rentResult = $rentCol->insertOne($rentDoc);
    $rentCol->updateOne(
        ['_id' => $rentResult->getInsertedId()],
        ['$set' => ['legacy_id' => (int) $rentResult->getInsertedId()]]
    );

    audit_log((int) $user->user_id, 'tenant.created', [
        'entity_type' => 'tenant',
        'entity_id' => (int) $tenantId,
        'meta' => ['unit_id' => (string) $unitId, 'owner_id' => (int) $ownerId],
    ]);

    json_out(["message" => "Tenant and User Account created successfully."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
