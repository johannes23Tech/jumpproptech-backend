<?php
// api/contract_forms.php
//
// Staff management of digital contract forms (Google Forms) linked to units.
//
// GET   list contract forms (permission: contracts.view)
// POST  create or update a contract form (permission: contracts.manage)
// POST  { action: 'revoke', id } deactivate a contract form (permission: contracts.manage)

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

$contractFormsCollection = getCollection('contract_forms');
$unitsCollection = getCollection('units');

// ---------------------------------------------------------------------------
// GET: list contract forms
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);

    $filter = [];
    if ($unitId !== false && $unitId !== null && $unitId > 0) {
        $filter['unit_id'] = new \MongoDB\BSON\ObjectId((string) $unitId);
    }

    $cursor = $contractFormsCollection->find($filter, ['sort' => ['_id' => -1], 'limit' => 200]);

    $qrs = [];
    foreach ($cursor as $row) {
        $row = docToArray($row);
        $qrs[] = $row;
    }

    echo json_encode($qrs);
    exit();
}

// ---------------------------------------------------------------------------
// POST: create, update, or revoke
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim($data->action))
        : 'upsert';

    if ($action === 'revoke') {
        permission_require($actor, 'contracts.manage');

        $formId = strToObjectId($data->id ?? '');
        if (!$formId) {
            security_json_response(400, ['message' => 'A valid contract form id is required.']);
        }

        $result = $contractFormsCollection->updateOne(
            ['_id' => $formId, 'is_active' => true],
            ['$set' => ['is_active' => false]]
        );

        if ($result->getModifiedCount() === 0) {
            security_json_response(404, ['message' => 'This contract form is not active.']);
        }

        audit_log($conn, (int) $user->user_id, 'contract_form.revoked', [
            'entity_type' => 'contract_form',
            'entity_id' => $formId,
        ]);

        security_json_response(200, ['message' => 'Contract form deactivated.']);
    }

    if ($action !== 'upsert') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    permission_require($actor, 'contracts.manage');

    $unitId = strToObjectId($data->unit_id ?? '');
    if (!$unitId) {
        security_json_response(400, ['message' => 'A valid unit is required.']);
    }

    $googleFormUrl = isset($data->google_form_url) && is_string($data->google_form_url)
        ? trim($data->google_form_url)
        : '';
    if ($googleFormUrl === '' || strpos($googleFormUrl, 'https://') !== 0) {
        security_json_response(400, ['message' => 'A valid Google Form URL is required.']);
    }

    $title = isset($data->title) && is_string($data->title) && trim($data->title) !== ''
        ? security_clean_text(trim($data->title), 200)
        : 'Residential Lease Agreement';
    $description = isset($data->description) && is_string($data->description)
        ? security_clean_text(trim($data->description), 500)
        : null;
    $contractReference = isset($data->contract_reference) && is_string($data->contract_reference)
        ? security_clean_text(trim($data->contract_reference), 40)
        : null;
    $isActive = isset($data->is_active) ? (bool) $data->is_active : true;

    // Verify the unit exists.
    $unitStmt = $unitsCollection->findOne(['_id' => $unitId, 'archived_at' => null]);
    if (!$unitStmt) {
        security_json_response(404, ['message' => 'Unit not found or archived.']);
    }

    try {
        $conn->startSession();
        $conn->startTransaction();

        // Deactivate any existing active form for this unit if we're activating a new one.
        if ($isActive) {
            $contractFormsCollection->updateMany(
                ['unit_id' => $unitId, 'is_active' => true],
                ['$set' => ['is_active' => false]]
            );
        }

        // Check if a form already exists for this unit.
        $existingStmt = $contractFormsCollection->findOne(['unit_id' => $unitId]);
        $existingId = $existingStmt ? $existingStmt['_id'] : null;

        if ($existingStmt) {
            $contractFormsCollection->updateOne(
                ['_id' => $existingStmt['_id']],
                ['$set' => [
                    'google_form_url' => $googleFormUrl,
                    'title' => $title,
                    'description' => $description,
                    'contract_reference' => $contractReference,
                    'is_active' => $isActive ? true : false,
                    'updated_at' => new DateTime()
                ]]
            );
            $formId = $existingStmt['_id'];
        } else {
            $insert = $contractFormsCollection->insertOne([
                'unit_id' => $unitId,
                'google_form_url' => $googleFormUrl,
                'title' => $title,
                'description' => $description,
                'contract_reference' => $contractReference,
                'is_active' => $isActive,
                'created_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
                'created_at' => new DateTime(),
                'updated_at' => new DateTime()
            ]);
            $formId = $insert->getInsertedId();
        }

        $conn->commitTransaction();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->abortTransaction();
        }
        error_log('Contract form upsert failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The contract form could not be saved.']);
    }

    audit_log($conn, (int) $user->user_id, 'contract_form.upserted', [
        'entity_type' => 'contract_form',
        'entity_id' => (string) $formId,
        'meta' => ['unit_id' => (string) $unitId, 'is_active' => $isActive],
    ]);

    security_json_response(200, [
        'message' => 'Contract form saved.',
        'id' => (string) $formId,
        'unit_id' => (string) $unitId,
        'is_active' => $isActive
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);