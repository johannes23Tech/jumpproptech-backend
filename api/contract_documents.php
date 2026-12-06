<?php
// api/contract_documents.php
//
// Staff management of generated lease contract documents.
//
// GET   list contract documents (permission: contracts.view)
// POST  create a contract document record (permission: contracts.manage)
// POST  { action: 'update_status', id, status } update contract status
// POST  { action: 'upload_signed', id, signed_document_url } upload signed copy

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

// ---------------------------------------------------------------------------
// GET: list contract documents
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
    $status = isset($_GET['status']) && is_string($_GET['status']) ? trim($_GET['status']) : '';

    $sql = "SELECT cd.id, cd.application_id, cd.lease_contract_id, cd.unit_id,
                   cd.tenant_id, cd.title, cd.google_form_url, cd.contract_reference,
                   cd.status, cd.document_url, cd.signed_by_tenant_at,
                   cd.signed_by_landlord_at, cd.created_by, cd.created_at, cd.updated_at,
                   u.unit_number, p.name AS property_name,
                   t.name AS tenant_name
            FROM contract_documents cd
            JOIN units u ON cd.unit_id = u.id
            JOIN properties p ON u.property_id = p.id
            LEFT JOIN tenants t ON cd.tenant_id = t.id";
    $params = [];
    $conditions = [];

    if ($unitId !== false && $unitId > 0) {
        $conditions[] = 'cd.unit_id = :unit_id';
        $params[':unit_id'] = $unitId;
    }
    if ($status !== '') {
        $conditions[] = 'cd.status = :status';
        $params[':status'] = $status;
    }
    if ($conditions) {
        $sql .= ' WHERE ' . implode(' AND ', $conditions);
    }
    $sql .= ' ORDER BY cd.created_at DESC LIMIT 200';

    $stmt = $conn->prepare($sql);
    $stmt->execute($params);
    echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
    exit();
}

// ---------------------------------------------------------------------------
// POST: create, update status, or upload signed copy
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim($data->action))
        : 'create';

    if ($action === 'update_status') {
        permission_require($actor, 'contracts.manage');

        $docId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        $newStatus = isset($data->status) && is_string($data->status)
            ? trim($data->status)
            : '';

        $allowedStatuses = ['draft', 'generated', 'sent', 'viewed', 'signed', 'active', 'expired', 'terminated'];
        if ($docId === false || $docId < 1) {
            security_json_response(400, ['message' => 'A valid document id is required.']);
        }
        if (!in_array($newStatus, $allowedStatuses, true)) {
            security_json_response(400, ['message' => 'Invalid status.']);
        }

        $conn->prepare(
            "UPDATE contract_documents SET status = :status WHERE id = :id"
        )->execute([':status' => $newStatus, ':id' => $docId]);

        audit_log($conn, (int) $user->user_id, 'contract_document.status_changed', [
            'entity_type' => 'contract_document',
            'entity_id' => $docId,
            'meta' => ['new_status' => $newStatus],
        ]);

        security_json_response(200, ['message' => 'Contract document status updated.']);
    }

    if ($action === 'upload_signed') {
        permission_require($actor, 'contracts.manage');

        $docId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        $signedUrl = isset($data->signed_document_url) && is_string($data->signed_document_url)
            ? trim($data->signed_document_url)
            : '';
        $signedBy = isset($data->signed_by) && is_string($data->signed_by)
            ? trim($data->signed_by)
            : '';

        if ($docId === false || $docId < 1) {
            security_json_response(400, ['message' => 'A valid document id is required.']);
        }
        if ($signedUrl === '' || strpos($signedUrl, 'https://res.cloudinary.com/') !== 0) {
            security_json_response(400, ['message' => 'A valid signed document URL is required.']);
        }

        $updateFields = ['document_url = :document_url'];
        $params = [':document_url' => $signedUrl, ':id' => $docId];

        if ($signedBy === 'tenant') {
            $updateFields[] = 'signed_by_tenant_at = NOW()';
            $updateFields[] = 'signed_by_tenant_ip = :ip';
            $params[':ip'] = security_client_ip();
        } elseif ($signedBy === 'landlord') {
            $updateFields[] = 'signed_by_landlord_at = NOW()';
            $updateFields[] = 'signed_by_landlord_ip = :ip';
            $params[':ip'] = security_client_ip();
        }

        $sql = "UPDATE contract_documents SET " . implode(', ', $updateFields) . " WHERE id = :id";
        $conn->prepare($sql)->execute($params);

        audit_log($conn, (int) $user->user_id, 'contract_document.signed', [
            'entity_type' => 'contract_document',
            'entity_id' => $docId,
            'meta' => ['signed_by' => $signedBy],
        ]);

        security_json_response(200, ['message' => 'Signed document uploaded.']);
    }

    if ($action !== 'create') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    permission_require($actor, 'contracts.manage');

    $unitId = filter_var($data->unit_id ?? 0, FILTER_VALIDATE_INT);
    $applicationId = isset($data->application_id) && is_numeric($data->application_id)
        ? (int) $data->application_id
        : null;
    $leaseContractId = isset($data->lease_contract_id) && is_numeric($data->lease_contract_id)
        ? (int) $data->lease_contract_id
        : null;
    $tenantId = isset($data->tenant_id) && is_numeric($data->tenant_id)
        ? (int) $data->tenant_id
        : null;
    $title = isset($data->title) && is_string($data->title)
        ? security_clean_text(trim($data->title), 200)
        : 'Residential Lease Agreement';
    $googleFormUrl = isset($data->google_form_url) && is_string($data->google_form_url)
        ? trim($data->google_form_url)
        : null;
    $contractReference = isset($data->contract_reference) && is_string($data->contract_reference)
        ? security_clean_text(trim($data->contract_reference), 40)
        : null;
    $status = isset($data->status) && is_string($data->status)
        ? trim($data->status)
        : 'draft';

    if ($unitId === false || $unitId < 1) {
        security_json_response(400, ['message' => 'A valid unit is required.']);
    }

    $allowedStatuses = ['draft', 'generated', 'sent', 'viewed', 'signed', 'active', 'expired', 'terminated'];
    if (!in_array($status, $allowedStatuses, true)) {
        security_json_response(400, ['message' => 'Invalid status.']);
    }

    try {
        $conn->beginTransaction();

        $insert = $conn->prepare(
            "INSERT INTO contract_documents
                (application_id, lease_contract_id, unit_id, tenant_id, title,
                 google_form_url, contract_reference, status, created_by)
             VALUES
                (:application_id, :lease_contract_id, :unit_id, :tenant_id, :title,
                 :google_form_url, :contract_reference, :status, :created_by)"
        );
        $insert->execute([
            ':application_id' => $applicationId,
            ':lease_contract_id' => $leaseContractId,
            ':unit_id' => $unitId,
            ':tenant_id' => $tenantId,
            ':title' => $title,
            ':google_form_url' => $googleFormUrl,
            ':contract_reference' => $contractReference,
            ':status' => $status,
            ':created_by' => (int) $user->user_id,
        ]);
        $docId = (int) $conn->lastInsertId();

        $conn->commit();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->rollBack();
        }
        error_log('Contract document creation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The contract document could not be created.']);
    }

    audit_log($conn, (int) $user->user_id, 'contract_document.created', [
        'entity_type' => 'contract_document',
        'entity_id' => $docId,
        'meta' => ['unit_id' => $unitId, 'status' => $status],
    ]);

    security_json_response(201, [
        'message' => 'Contract document created.',
        'id' => $docId,
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
