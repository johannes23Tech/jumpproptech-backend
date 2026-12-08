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

$contractDocumentsCollection = getCollection('contract_documents');

// ---------------------------------------------------------------------------
// GET: list contract documents
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);

    $filter = [];
    if ($unitId !== false && $unitId > 0) {
        $filter['unit_id'] = new \MongoDB\BSON\ObjectId((string) $unitId);
    }

    $cursor = $contractDocumentsCollection->find($filter, ['sort' => ['created_at' => -1], 'limit' => 200]);

    $documents = [];
    foreach ($cursor as $doc) {
        $doc = docToArray($doc);
        $documents[] = $doc;
    }

    echo json_encode($documents);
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

        $docId = strToObjectId($data->id ?? '');
        $newStatus = isset($data->status) && is_string($data->status)
            ? trim($data->status)
            : '';

        $allowedStatuses = ['draft', 'generated', 'sent', 'viewed', 'signed', 'active', 'expired', 'terminated'];
        if (!$docId) {
            security_json_response(400, ['message' => 'A valid document id is required.']);
        }
        if (!in_array($newStatus, $allowedStatuses, true)) {
            security_json_response(400, ['message' => 'Invalid status.']);
        }

        $contractDocumentsCollection->updateOne(
            ['_id' => $docId],
            ['$set' => ['status' => $newStatus]]
        );

        audit_log($conn, (int) $user->user_id, 'contract_document.status_changed', [
            'entity_type' => 'contract_document',
            'entity_id' => (string) $docId,
            'meta' => ['new_status' => $newStatus],
        ]);

        security_json_response(200, ['message' => 'Contract document status updated.']);
    }

    if ($action === 'upload_signed') {
        permission_require($actor, 'contracts.manage');

        $docId = strToObjectId($data->id ?? '');
        $signedUrl = isset($data->signed_document_url) && is_string($data->signed_document_url)
            ? trim($data->signed_document_url)
            : '';
        $signedBy = isset($data->signed_by) && is_string($data->signed_by)
            ? trim($data->signed_by)
            : '';

        if (!$docId) {
            security_json_response(400, ['message' => 'A valid document id is required.']);
        }
        if ($signedUrl === '' || strpos($signedUrl, 'https://res.cloudinary.com/') !== 0) {
            security_json_response(400, ['message' => 'A valid signed document URL is required.']);
        }

        $updateFields = ['document_url' => $signedUrl];
        if ($signedBy === 'tenant') {
            $updateFields['signed_by_tenant_at'] = new DateTime();
            $updateFields['signed_by_tenant_ip'] = security_client_ip();
        } elseif ($signedBy === 'landlord') {
            $updateFields['signed_by_landlord_at'] = new DateTime();
            $updateFields['signed_by_landlord_ip'] = security_client_ip();
        }

        $contractDocumentsCollection->updateOne(['_id' => $docId], ['$set' => $updateFields]);

        audit_log($conn, (int) $user->user_id, 'contract_document.signed', [
            'entity_type' => 'contract_document',
            'entity_id' => (string) $docId,
            'meta' => ['signed_by' => $signedBy],
        ]);

        security_json_response(200, ['message' => 'Signed document uploaded.']);
    }

    if ($action !== 'create') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    permission_require($actor, 'contracts.manage');

    $unitId = strToObjectId($data->unit_id ?? '');
    $applicationId = isset($data->application_id) && is_numeric($data->application_id)
        ? new \MongoDB\BSON\ObjectId((string) $data->application_id)
        : null;
    $leaseContractId = isset($data->lease_contract_id) && is_numeric($data->lease_contract_id)
        ? new \MongoDB\BSON\ObjectId((string) $data->lease_contract_id)
        : null;
    $tenantId = isset($data->tenant_id) && is_numeric($data->tenant_id)
        ? new \MongoDB\BSON\ObjectId((string) $data->tenant_id)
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

    if (!$unitId) {
        security_json_response(400, ['message' => 'A valid unit is required.']);
    }

    $allowedStatuses = ['draft', 'generated', 'sent', 'viewed', 'signed', 'active', 'expired', 'terminated'];
    if (!in_array($status, $allowedStatuses, true)) {
        security_json_response(400, ['message' => 'Invalid status.']);
    }

    try {
        $result = $contractDocumentsCollection->insertOne([
            'application_id' => $applicationId,
            'lease_contract_id' => $leaseContractId,
            'unit_id' => $unitId,
            'tenant_id' => $tenantId,
            'title' => $title,
            'google_form_url' => $googleFormUrl,
            'contract_reference' => $contractReference,
            'status' => $status,
            'created_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
            'created_at' => new DateTime(),
            'updated_at' => new DateTime()
        ]);

        $docId = $result->getInsertedId();

        audit_log($conn, (int) $user->user_id, 'contract_document.created', [
            'entity_type' => 'contract_document',
            'entity_id' => (string) $docId,
            'meta' => ['unit_id' => (string) $unitId, 'status' => $status],
        ]);

        security_json_response(201, [
            'message' => 'Contract document created.',
            'id' => (string) $docId
        ]);
    } catch (Throwable $e) {
        error_log('Contract document creation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The contract document could not be created.']);
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);