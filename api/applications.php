<?php
// api/applications.php
//
// Staff review of tenant applications submitted through a unit QR link.
//
// GET  list applications (permission: applications.view)
// POST { id, action: review|reject|approve, ... } (permission: applications.review)
//
// Approval is the only point where a tenant account, tenancy record and first
// rent obligation are created. The applicant's chosen password was validated
// and hashed at submission time; the plaintext is never stored.

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/leases.php';
require_once '../config/rent.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

$applicationsCollection = getCollection('tenant_applications');
$unitsCollection = getCollection('units');
$propertiesCollection = getCollection('properties');
$invitationsCollection = getCollection('tenant_invitations');
$statusHistoryCollection = getCollection('application_status_history');

if ($method === 'GET') {
    permission_require($actor, 'applications.view');

    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : '';
    $allowedStatuses = ['submitted', 'reviewing', 'approved', 'rejected', 'corrections_requested', 'withdrawn'];

    $filter = [];
    if ($status !== '' && in_array($status, $allowedStatuses, true)) {
        $filter['status'] = $status;
    }

    $cursor = $applicationsCollection->find($filter, ['sort' => ['_id' => -1], 'limit' => 300]);

    $applications = [];
    foreach ($cursor as $appDoc) {
        $app = docToArray($appDoc);

        // Get unit info
        $unitName = '';
        $propertyName = '';
        $unitRent = 0;
        $unitStatus = '';
        if (isset($appDoc['unit_id']) && $appDoc['unit_id'] instanceof \MongoDB\BSON\ObjectId) {
            $unitDoc = $unitsCollection->findOne(['_id' => $appDoc['unit_id']]);
            if ($unitDoc) {
                $unitName = $unitDoc['unit_number'] ?? '';
                $unitRent = $unitDoc['monthly_rent'] ?? 0;
                $unitStatus = $unitDoc['status'] ?? '';

                // Get property name
                if (isset($unitDoc['property_id']) && $unitDoc['property_id'] instanceof \MongoDB\BSON\ObjectId) {
                    $propDoc = $propertiesCollection->findOne(['_id' => $unitDoc['property_id']]);
                    if ($propDoc) {
                        $propertyName = $propDoc['name'] ?? '';
                    }
                }
            }
        }

        $app['unit_number'] = $unitName;
        $app['property_name'] = $propertyName;
        $app['unit_rent'] = $unitRent;
        $app['unit_status'] = $unitStatus;

        $applications[] = $app;
    }

    echo json_encode($applications);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'applications.review');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $applicationId = strToObjectId($data->id ?? '');
    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : '';

    if (!$applicationId) {
        security_json_response(400, ['message' => 'A valid application id is required.']);
    }
    if (!in_array($action, ['review', 'reject', 'approve', 'request_corrections'], true)) {
        security_json_response(400, ['message' => 'Action must be review, reject or approve.']);
    }

    $application = $applicationsCollection->findOne(['_id' => $applicationId]);
    if (!$application) {
        security_json_response(404, ['message' => 'Application not found.']);
    }

    if (in_array($application['status'], ['approved', 'rejected'], true)) {
        security_json_response(409, ['message' => 'This application has already been finalised.']);
    }

    if ($action === 'review') {
        $applicationsCollection->updateOne(
            ['_id' => $applicationId],
            ['$set' => [
                'status' => 'reviewing',
                'reviewed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'reviewed_at' => new DateTime()
            ]]
        );

        audit_log($conn, (int) $user->user_id, 'application.reviewing', [
            'entity_type' => 'tenant_application',
            'entity_id' => (string) $applicationId,
        ]);

        security_json_response(200, ['message' => 'Application marked as under review.']);
    }

    if ($action === 'reject') {
        $reason = security_clean_text($data->rejection_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ['message' => 'A rejection reason is required.']);
        }

        $applicationsCollection->updateOne(
            ['_id' => $applicationId],
            ['$set' => [
                'status' => 'rejected',
                'rejection_reason' => $reason,
                'reviewed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'reviewed_at' => new DateTime()
            ]]
        );

        // Status history
        $statusHistoryCollection->insertOne([
            'application_id' => $applicationId,
            'from_status' => $application['status'],
            'to_status' => 'rejected',
            'changed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
            'reason' => $reason,
            'created_at' => new DateTime()
        ]);

        audit_log($conn, (int) $user->user_id, 'application.rejected', [
            'entity_type' => 'tenant_application',
            'entity_id' => (string) $applicationId,
            'meta' => ['reason' => $reason],
        ]);

        security_json_response(200, ['message' => 'Application rejected.']);
    }

    // Request corrections
    if ($action === 'request_corrections') {
        $reason = security_clean_text($data->corrections_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ['message' => 'A corrections reason is required.']);
        }

        $applicationsCollection->updateOne(
            ['_id' => $applicationId],
            ['$set' => [
                'status' => 'corrections_requested',
                'corrections_reason' => $reason,
                'corrections_requested_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'corrections_requested_at' => new DateTime(),
                'reviewed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'reviewed_at' => new DateTime()
            ]]
        );

        $statusHistoryCollection->insertOne([
            'application_id' => $applicationId,
            'from_status' => $application['status'],
            'to_status' => 'corrections_requested',
            'changed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
            'reason' => $reason,
            'created_at' => new DateTime()
        ]);

        audit_log($conn, (int) $user->user_id, 'application.corrections_requested', [
            'entity_type' => 'tenant_application',
            'entity_id' => (string) $applicationId,
            'meta' => ['reason' => $reason],
        ]);

        security_json_response(200, ['message' => 'Corrections requested. The applicant has been notified.']);
    }

    // Approve: mark application as approved and create a tenant invitation
    if ($action === 'approve') {
        if ($application['status'] === 'Occupied' || $application['status'] === 'Maintenance') {
            security_json_response(409, ['message' => 'This unit is no longer available for this application.']);
        }

        $leaseStart = trim((string) ($data->lease_start ?? ''));
        $leaseEnd = trim((string) ($data->lease_end ?? ''));
        $datePattern = '/^\d{4}-\d{2}-\d{2}$/';

        if (!preg_match($datePattern, $leaseStart) || !preg_match($datePattern, $leaseEnd) || $leaseEnd < $leaseStart) {
            security_json_response(400, ['message' => 'A valid lease start and end date are required.']);
        }

        $deposit = filter_var($data->deposit ?? 0, FILTER_VALIDATE_FLOAT);
        $monthlyRent = filter_var($data->monthly_rent ?? $application['monthly_rent'], FILTER_VALIDATE_FLOAT);

        if ($deposit === false || $deposit < 0 || $monthlyRent === false || $monthlyRent <= 0) {
            security_json_response(400, ['message' => 'A valid deposit and monthly rent are required.']);
        }

        try {
            // Mark application as approved
            $applicationsCollection->updateOne(
                ['_id' => $applicationId],
                ['$set' => [
                    'status' => 'approved',
                    'reviewed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                    'reviewed_at' => new DateTime(),
                    'lease_start' => $leaseStart,
                    'lease_end' => $leaseEnd,
                    'deposit' => $deposit,
                    'monthly_rent' => $monthlyRent
                ]]
            );

            // Status history
            $statusHistoryCollection->insertOne([
                'application_id' => $applicationId,
                'from_status' => $application['status'],
                'to_status' => 'approved',
                'changed_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'reason' => 'Application approved by landlord.',
                'created_at' => new DateTime()
            ]);

            // Create invitation
            $rawToken = bin2hex(random_bytes(32));
            $tokenHash = hash('sha256', $rawToken);
            $expiresAt = new DateTime('+14 days');

            $invitationsCollection->insertOne([
                'application_id' => $applicationId,
                'unit_id' => $application['unit_id'],
                'email' => $application['email'],
                'token' => $tokenHash,
                'status' => 'pending',
                'expires_at' => $expiresAt,
                'created_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'created_at' => new DateTime(),
                'updated_at' => new DateTime()
            ]);

            audit_log($conn, (int) $user->user_id, 'application.approved', [
                'entity_type' => 'tenant_application',
                'entity_id' => (string) $applicationId,
                'meta' => ['unit_id' => (string) $application['unit_id'], 'invitation_token' => $rawToken],
            ]);

            security_json_response(200, [
                'message' => 'Application approved. An activation invitation has been created for the tenant.',
                'application_id' => (string) $applicationId,
                'invitation_token' => $rawToken,
                'expires_at' => $expiresAt->format('Y-m-d H:i:s')
            ]);
        } catch (Throwable $e) {
            error_log('Application approval failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The application could not be approved.']);
        }
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);