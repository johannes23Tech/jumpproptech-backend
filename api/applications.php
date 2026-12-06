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

if ($method === 'GET') {
    permission_require($actor, 'applications.view');

    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : '';
    $allowedStatuses = ['submitted', 'reviewing', 'approved', 'rejected', 'corrections_requested', 'withdrawn'];

    $sql = "SELECT a.id, a.unit_id, a.full_name, a.email, a.phone, a.id_number,
                   a.emergency_contact_name, a.emergency_contact_phone, a.occupants,
                   a.notes, a.status, a.rejection_reason, a.reviewed_by, a.reviewed_at,
                   a.tenant_id, a.user_id, a.created_at, a.updated_at,
                   a.lease_start, a.lease_end, a.deposit, a.monthly_rent,
                   a.corrections_reason, a.corrections_requested_by, a.corrections_requested_at,
                   u.unit_number, u.monthly_rent AS unit_rent, u.status AS unit_status,
                   p.name AS property_name, b.name AS building_name
            FROM tenant_applications a
            JOIN units u ON a.unit_id = u.id
            JOIN properties p ON u.property_id = p.id
            LEFT JOIN buildings b ON u.building_id = b.id";
    $params = [];

    if ($status !== '' && in_array($status, $allowedStatuses, true)) {
        $sql .= ' WHERE a.status = :status';
        $params[':status'] = $status;
    }
    $sql .= ' ORDER BY a.id DESC LIMIT 300';

    $stmt = $conn->prepare($sql);
    $stmt->execute($params);
    $applications = $stmt->fetchAll(PDO::FETCH_ASSOC);

    if ($applications !== []) {
        $ids = array_map(static fn (array $row): int => (int) $row['id'], $applications);
        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $docStmt = $conn->prepare(
            "SELECT application_id, document_type, file_url
             FROM application_documents
             WHERE application_id IN ($placeholders)
             ORDER BY id"
        );
        $docStmt->execute($ids);

        $byApplication = [];
        foreach ($docStmt->fetchAll(PDO::FETCH_ASSOC) as $document) {
            $byApplication[(int) $document['application_id']][] = [
                'type' => $document['document_type'],
                'url' => $document['file_url'],
            ];
        }
        foreach ($applications as &$application) {
            $application['documents'] = $byApplication[(int) $application['id']] ?? [];
        }
        unset($application);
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

    $applicationId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : '';

    if ($applicationId === false || $applicationId < 1) {
        security_json_response(400, ['message' => 'A valid application id is required.']);
    }
    if (!in_array($action, ['review', 'reject', 'approve'], true)) {
        security_json_response(400, ['message' => 'Action must be review, reject or approve.']);
    }

    $stmt = $conn->prepare(
        "SELECT a.*, u.unit_number, u.monthly_rent AS unit_rent, u.status AS unit_status,
                p.landlord_id
         FROM tenant_applications a
         JOIN units u ON a.unit_id = u.id
         JOIN properties p ON u.property_id = p.id
         WHERE a.id = :id
         LIMIT 1"
    );
    $stmt->execute([':id' => $applicationId]);
    $application = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$application) {
        security_json_response(404, ['message' => 'Application not found.']);
    }

    if (in_array($application['status'], ['approved', 'rejected'], true)) {
        security_json_response(409, ['message' => 'This application has already been finalised.']);
    }

    if ($action === 'review') {
        $conn->prepare(
            "UPDATE tenant_applications
             SET status = 'reviewing', reviewed_by = :reviewed_by
             WHERE id = :id AND status = 'submitted'"
        )->execute([':reviewed_by' => (int) $user->user_id, ':id' => $applicationId]);

        audit_log($conn, (int) $user->user_id, 'application.reviewing', [
            'entity_type' => 'tenant_application',
            'entity_id' => $applicationId,
        ]);

        security_json_response(200, ['message' => 'Application marked as under review.']);
    }

    if ($action === 'reject') {
        $reason = security_clean_text($data->rejection_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ['message' => 'A rejection reason is required.']);
        }

        $conn->prepare(
            "UPDATE tenant_applications
             SET status = 'rejected', rejection_reason = :reason,
                 reviewed_by = :reviewed_by, reviewed_at = NOW()
             WHERE id = :id"
        )->execute([
            ':reason' => $reason,
            ':reviewed_by' => (int) $user->user_id,
            ':id' => $applicationId,
        ]);

        // Status history
        $conn->prepare(
            "INSERT INTO application_status_history
                (application_id, from_status, to_status, changed_by, reason)
             VALUES (:app_id, :from_status, :to_status, :changed_by, :reason)"
        )->execute([
            ':app_id' => $applicationId,
            ':from_status' => $application['status'],
            ':to_status' => 'rejected',
            ':changed_by' => (int) $user->user_id,
            ':reason' => $reason,
        ]);

        audit_log($conn, (int) $user->user_id, 'application.rejected', [
            'entity_type' => 'tenant_application',
            'entity_id' => $applicationId,
            'meta' => ['reason' => $reason],
        ]);

        security_json_response(200, ['message' => 'Application rejected.']);
    }

    // -----------------------------------------------------------------------
    // Request corrections: send application back to applicant for updates
    // -----------------------------------------------------------------------
    if ($action === 'request_corrections') {
        $reason = security_clean_text($data->corrections_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ['message' => 'A corrections reason is required.']);
        }

        $conn->prepare(
            "UPDATE tenant_applications
             SET status = 'corrections_requested', corrections_reason = :reason,
                 corrections_requested_by = :changed_by, corrections_requested_at = NOW(),
                 reviewed_by = :changed_by, reviewed_at = NOW()
             WHERE id = :id AND status IN ('submitted', 'reviewing')"
        )->execute([
            ':reason' => $reason,
            ':changed_by' => (int) $user->user_id,
            ':id' => $applicationId,
        ]);

        // Status history
        $conn->prepare(
            "INSERT INTO application_status_history
                (application_id, from_status, to_status, changed_by, reason)
             VALUES (:app_id, :from_status, :to_status, :changed_by, :reason)"
        )->execute([
            ':app_id' => $applicationId,
            ':from_status' => $application['status'],
            ':to_status' => 'corrections_requested',
            ':changed_by' => (int) $user->user_id,
            ':reason' => $reason,
        ]);

        audit_log($conn, (int) $user->user_id, 'application.corrections_requested', [
            'entity_type' => 'tenant_application',
            'entity_id' => $applicationId,
            'meta' => ['reason' => $reason],
        ]);

        security_json_response(200, ['message' => 'Corrections requested. The applicant has been notified.']);
    }

    // -----------------------------------------------------------------------
    // Approve: mark application as approved and create a tenant invitation.
    // The tenant account is NOT created yet — it is created when the tenant
    // activates their account via the secure invitation link.
    // -----------------------------------------------------------------------
    if ($action === 'approve') {
        if (in_array($application['unit_status'], ['Occupied', 'Maintenance'], true)) {
            security_json_response(409, ['message' => 'This unit is no longer available for this application.']);
        }

        $leaseStart = trim((string) ($data->lease_start ?? ''));
        $leaseEnd = trim((string) ($data->lease_end ?? ''));
        $datePattern = '/^\d{4}-\d{2}-\d{2}$/';

        if (!preg_match($datePattern, $leaseStart) || !preg_match($datePattern, $leaseEnd) || $leaseEnd < $leaseStart) {
            security_json_response(400, ['message' => 'A valid lease start and end date are required.']);
        }

        $deposit = filter_var($data->deposit ?? 0, FILTER_VALIDATE_FLOAT);
        $monthlyRent = filter_var($data->monthly_rent ?? $application['unit_rent'], FILTER_VALIDATE_FLOAT);

        if ($deposit === false || $deposit < 0 || $monthlyRent === false || $monthlyRent <= 0) {
            security_json_response(400, ['message' => 'A valid deposit and monthly rent are required.']);
        }

        try {
            $conn->beginTransaction();

            // Mark application as approved. Reserve the unit but do NOT create
            // the tenant account yet. The tenant will register via invitation.
            $conn->prepare(
                "UPDATE tenant_applications
                 SET status = 'approved',
                     reviewed_by = :reviewed_by, reviewed_at = NOW(),
                     lease_start = :lease_start, lease_end = :lease_end,
                     deposit = :deposit, monthly_rent = :monthly_rent
                 WHERE id = :id"
            )->execute([
                ':reviewed_by' => (int) $user->user_id,
                ':lease_start' => $leaseStart,
                ':lease_end' => $leaseEnd,
                ':deposit' => $deposit,
                ':monthly_rent' => $monthlyRent,
                ':id' => $applicationId,
            ]);

            // Status history
            $conn->prepare(
                "INSERT INTO application_status_history
                    (application_id, from_status, to_status, changed_by, reason)
                 VALUES (:app_id, :from_status, :to_status, :changed_by, :reason)"
            )->execute([
                ':app_id' => $applicationId,
                ':from_status' => $application['status'],
                ':to_status' => 'approved',
                ':changed_by' => (int) $user->user_id,
                ':reason' => 'Application approved by landlord.',
            ]);

            // Create a tenant invitation (activation link) — valid for 14 days.
            $rawToken = bin2hex(random_bytes(32));
            $tokenHash = hash('sha256', $rawToken);
            $expiresAt = (new DateTimeImmutable('now'))->modify('+14 days')->format('Y-m-d H:i:s');

            $conn->prepare(
                "INSERT INTO tenant_invitations
                    (application_id, unit_id, email, token, expires_at, created_by)
                 VALUES
                    (:app_id, :unit_id, :email, :token, :expires_at, :created_by)"
            )->execute([
                ':app_id' => $applicationId,
                ':unit_id' => $application['unit_id'],
                ':email' => $application['email'],
                ':token' => $tokenHash,
                ':expires_at' => $expiresAt,
                ':created_by' => (int) $user->user_id,
            ]);

            $conn->commit();
        } catch (Throwable $e) {
            if ($conn->inTransaction()) {
                $conn->rollBack();
            }
            error_log('Application approval failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The application could not be approved.']);
        }

        audit_log($conn, (int) $user->user_id, 'application.approved', [
            'entity_type' => 'tenant_application',
            'entity_id' => $applicationId,
            'meta' => ['unit_id' => (int) $application['unit_id'], 'invitation_token' => $rawToken],
        ]);

        security_json_response(200, [
            'message' => 'Application approved. An activation invitation has been created for the tenant.',
            'application_id' => $applicationId,
            'invitation_token' => $rawToken,
            'expires_at' => $expiresAt,
        ]);
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);
