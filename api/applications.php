<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$applicationsCol = getCollection('tenant_applications');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$usersCol = getCollection('users');
$tenantsCol = getCollection('tenants');
$leasesCol = getCollection('leases');
$rentCol = getCollection('rent_records');
$applicationDocumentsCol = getCollection('application_documents');

if ($method === 'GET') {
    permission_require($actor, 'applications.view');
    $canReviewApplications = permission_can($actor, 'applications.review');

    $cursor = $applicationsCol->find([], ['sort' => ['created_at' => -1]]);
    $applications = [];

    foreach ($cursor as $a) {
        $a = docToArray($a);
        unset($a['password_hash']);

        $unitNumber = '';
        $propertyName = '';
        if (isset($a['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['legacy_id' => (int) $a['unit_id']]);
            if ($unitDoc) {
                $unitDoc = docToArray($unitDoc);
                $unitNumber = $unitDoc['unit_number'] ?? '';
                $propDoc = $propertiesCol->findOne(['legacy_id' => $unitDoc['property_id']]);
                if ($propDoc) {
                    $propDoc = docToArray($propDoc);
                    $propertyName = $propDoc['name'] ?? '';
                }
            }
        }

        $a['unit_number'] = $unitNumber;
        $a['property_name'] = $propertyName;
        if ($canReviewApplications) {
            $a['documents'] = [];
            foreach ($applicationDocumentsCol->find(
                ['application_id' => (int) ($a['legacy_id'] ?? 0)],
                ['sort' => ['created_at' => 1, 'legacy_id' => 1]]
            ) as $document) {
                $document = docToArray($document);
                $a['documents'][] = [
                    'id' => (int) ($document['legacy_id'] ?? 0),
                    'type' => $document['document_type'] ?? '',
                    'url' => $document['file_url'] ?? '',
                    'created_at' => normalize_bson($document['created_at'] ?? null),
                ];
            }
        }
        $applications[] = $a;
    }

    json_out($applications);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'applications.review');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $action = isset($data->action) ? (string) $data->action : '';
    $allowedActions = ['review', 'reject', 'approve', 'request_corrections'];
    if (!in_array($action, $allowedActions, true)) {
        security_json_response(400, ["message" => "Invalid application action."]);
    }

    $applicationId = to_legacy_id($data->id ?? null);
    if (!$applicationId) {
        security_json_response(400, ["message" => "A valid application id is required."]);
    }

    $applicationsCol = getCollection('tenant_applications');
    $application = $applicationsCol->findOne(['legacy_id' => $applicationId]);
    if (!$application) {
        security_json_response(404, ["message" => "Application not found."]);
    }

    $applicationStatus = (string) ($application['status'] ?? '');
    $nextStatus = [
        'review' => 'reviewing',
        'reject' => 'rejected',
        'approve' => 'approved',
        'request_corrections' => 'corrections_requested',
    ][$action];
    $updateSet = [];
    $updateSet['status'] = $nextStatus;
    $updateSet['reviewed_by'] = (int) $user->user_id;
    $updateSet['reviewed_at'] = new DateTime();

    if ($action === 'reject') {
        $reason = security_clean_text($data->rejection_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => "A rejection reason is required."]);
        }
        $updateSet['rejection_reason'] = $reason;
    }

    if ($action === 'request_corrections') {
        $reason = security_clean_text($data->corrections_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => "A corrections reason is required."]);
        }
        $updateSet['corrections_reason'] = $reason;
    }

    if ($action === 'approve') {
        $leaseStart = trim((string) ($data->lease_start ?? ''));
        $leaseEnd = trim((string) ($data->lease_end ?? ''));
        $deposit = filter_var($data->deposit ?? null, FILTER_VALIDATE_FLOAT);
        $monthlyRent = filter_var($data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);

        $startParts = explode('-', $leaseStart);
        $endParts = explode('-', $leaseEnd);
        if ($leaseStart === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $leaseStart)
            || count($startParts) !== 3 || !checkdate((int) $startParts[1], (int) $startParts[2], (int) $startParts[0])) {
            security_json_response(400, ["message" => "A valid lease start date is required."]);
        }
        if ($leaseEnd === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $leaseEnd)
            || count($endParts) !== 3 || !checkdate((int) $endParts[1], (int) $endParts[2], (int) $endParts[0])
            || $leaseEnd < $leaseStart) {
            security_json_response(400, ["message" => "A valid lease end date is required."]);
        }
        if ($deposit === false || $deposit < 0) {
            security_json_response(400, ["message" => "A valid deposit amount is required."]);
        }
        if ($monthlyRent === false || $monthlyRent < 0) {
            security_json_response(400, ["message" => "A valid monthly rent is required."]);
        }

        $updateSet['lease_start'] = $leaseStart;
        $updateSet['lease_end'] = $leaseEnd;
        $updateSet['deposit'] = $deposit;
        $updateSet['monthly_rent'] = $monthlyRent;

        if (($application['status'] ?? '') === 'approved') {
            security_json_response(409, ['message' => 'This application has already been approved.']);
        }

        $unitId = to_legacy_id($application['unit_id'] ?? null);
        $unit = $unitId ? $unitsCol->findOne(['legacy_id' => $unitId]) : null;
        if (!$unit) {
            security_json_response(409, ['message' => 'The application unit is no longer available.']);
        }
        $unit = docToArray($unit);
        if (strtolower((string) ($unit['status'] ?? '')) !== 'vacant'
            || $tenantsCol->findOne(['unit_id' => $unitId])) {
            security_json_response(409, ['message' => 'The application unit is no longer available.']);
        }

        $email = strtolower(trim((string) ($application['email'] ?? '')));
        if ($email === '' || $usersCol->findOne(['email' => $email])) {
            security_json_response(409, ['message' => 'The applicant account already exists or is invalid.']);
        }
        $passwordHash = (string) ($application['password_hash'] ?? '');
        if ($passwordHash === '') {
            security_json_response(409, ['message' => 'The application is missing account credentials.']);
        }

        $property = $propertiesCol->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]);
        if (!$property) {
            security_json_response(409, ['message' => 'The application property is no longer available.']);
        }
        $property = docToArray($property);
        $ownerId = (int) ($property['landlord_id'] ?? $property['owner_id'] ?? 0);
        if ($ownerId < 1) {
            $ownerId = (int) $user->user_id;
        }

        $claim = $applicationsCol->updateOne(
            ['legacy_id' => $applicationId, 'status' => $applicationStatus],
            ['$set' => ['status' => 'approval_pending', 'updated_at' => new DateTime()]]
        );
        if ($claim->getMatchedCount() !== 1) {
            security_json_response(409, ['message' => 'The application status changed. Refresh and try again.']);
        }

        $tenantId = 0;
        $userId = 0;
        $leaseId = 0;
        $rentId = 0;
        $previousUnitStatus = (string) ($unit['status'] ?? 'Vacant');
        $unitUpdated = false;
        try {
            $userInsert = db_insert('users', [
                'full_name' => security_clean_text($application['full_name'] ?? '', 100),
                'email' => $email,
                'password_hash' => $passwordHash,
                'phone' => security_clean_text($application['phone'] ?? '', 20),
                'role' => 'tenant',
                'subscription_status' => 'active',
                'staff_role' => null,
                'account_type' => 'tenant',
                'is_active' => 1,
                'token_version' => 0,
                'mfa_enabled' => 0,
                'permissions' => [],
                'created_at' => new DateTime(),
                'updated_at' => new DateTime(),
            ]);
            $userId = (int) $userInsert['id'];

            $tenantInsert = db_insert('tenants', [
                'owner_id' => $ownerId,
                'user_id' => $userId,
                'unit_id' => $unitId,
                'status' => 'active',
                'name' => security_clean_text($application['full_name'] ?? '', 100),
                'phone' => security_clean_text($application['phone'] ?? '', 20),
                'email' => $email,
                'lease_start' => $leaseStart,
                'lease_end' => $leaseEnd,
                'deposit' => (float) $deposit,
                'monthly_rent' => (float) $monthlyRent,
                'rent_due_day' => 1,
                'id_number' => $application['id_number'] ?? null,
                'occupants' => (int) ($application['occupants'] ?? 1),
                'notes' => $application['notes'] ?? null,
                'emergency_contact_name' => $application['emergency_contact_name'] ?? null,
                'emergency_contact_phone' => $application['emergency_contact_phone'] ?? null,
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
            ]);
            $tenantId = (int) $tenantInsert['id'];

            $leaseId = lease_create_draft_mongo(
                $tenantId,
                $unitId,
                $leaseStart,
                $leaseEnd,
                (float) $monthlyRent,
                (float) $deposit,
                (int) $user->user_id,
                null,
                null,
                'Created from an approved QR application.'
            );

            $dueDate = rent_due_date_for(date('Y-m-01'), 1);
            $rentInsert = db_insert('rent_records', [
                'tenant_id' => $tenantId,
                'unit_id' => $unitId,
                'lease_id' => $leaseId,
                'month_for' => date('Y-m-01'),
                'due_date' => $dueDate,
                'amount' => (float) $monthlyRent,
                'status' => 'Pending',
                'effective_status' => 'Pending',
                'payment_method' => null,
                'paid_date' => null,
                'receipt_number' => null,
                'created_at' => new DateTime(),
                'updated_at' => new DateTime(),
            ]);
            $rentId = (int) $rentInsert['id'];

            $unitResult = $unitsCol->updateOne(
                ['legacy_id' => $unitId, 'status' => $previousUnitStatus],
                ['$set' => ['status' => 'Occupied', 'updated_at' => new DateTime()]]
            );
            if ($unitResult->getMatchedCount() !== 1) {
                throw new RuntimeException('The application unit status changed during approval.');
            }
            $unitUpdated = true;

            $updateSet['tenant_id'] = $tenantId;
            $applicationUpdate = $applicationsCol->updateOne(
                ['legacy_id' => $applicationId, 'status' => 'approval_pending'],
                ['$set' => $updateSet + ['status' => 'approved']]
            );
            if ($applicationUpdate->getMatchedCount() !== 1) {
                throw new RuntimeException('The application status changed during approval.');
            }
        } catch (Throwable $e) {
            if ($unitUpdated) {
                $unitsCol->updateOne(
                    ['legacy_id' => $unitId],
                    ['$set' => ['status' => $previousUnitStatus, 'updated_at' => new DateTime()]]
                );
            }
            if ($rentId > 0) {
                $rentCol->deleteOne(['legacy_id' => $rentId]);
            }
            if ($leaseId > 0) {
                $leasesCol->deleteOne(['legacy_id' => $leaseId]);
            }
            if ($tenantId > 0) {
                $tenantsCol->deleteOne(['legacy_id' => $tenantId]);
            }
            if ($userId > 0) {
                $usersCol->deleteOne(['legacy_id' => $userId]);
            }
            $applicationsCol->updateOne(
                ['legacy_id' => $applicationId, 'status' => 'approval_pending'],
                ['$set' => ['status' => $applicationStatus, 'updated_at' => new DateTime()]]
            );
            error_log('Application approval failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The application could not be approved. Please try again.']);
        }
    }

    if ($action !== 'approve') {
        $applicationUpdate = $applicationsCol->updateOne(
            ['legacy_id' => $applicationId, 'status' => $applicationStatus],
            ['$set' => $updateSet]
        );
        if ($applicationUpdate->getMatchedCount() !== 1) {
            security_json_response(409, ['message' => 'The application status changed. Refresh and try again.']);
        }
    }

    audit_log((int) $user->user_id, 'application.' . $action, [
        'entity_type' => 'tenant_application',
        'entity_id' => $applicationId,
        'meta' => ['action' => $action],
    ]);

    if ($action === 'approve') {
        audit_log((int) $user->user_id, 'tenant.created', [
            'entity_type' => 'tenant',
            'entity_id' => $tenantId,
            'meta' => ['unit_id' => $unitId, 'source' => 'application_approval'],
        ]);
        security_json_response(200, ['message' => 'Application approved.', 'tenant_id' => $tenantId]);
    }

    security_json_response(200, ["message" => "Application " . $action . "d."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
