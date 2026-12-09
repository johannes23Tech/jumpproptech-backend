<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    $contractDocsCol = getCollection('contract_documents');
    $unitsCol = getCollection('units');

    $unitId = strToObjectId($_GET['unit_id'] ?? null);

    $filter = [];
    if ($unitId) {
        $filter['unit_id'] = $unitId;
    }

    $cursor = $contractDocsCol->find($filter, ['sort' => ['created_at' => -1]]);
    $documents = [];

    foreach ($cursor as $doc) {
        $doc = docToArray($doc);

        $unitNumber = '';
        if (isset($doc['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['_id' => $doc['unit_id']]);
            if ($unitDoc) {
                $unitDoc = docToArray($unitDoc);
                $unitNumber = $unitDoc['unit_number'] ?? '';
            }
        }
        $doc['unit_number'] = $unitNumber;

        $documents[] = $doc;
    }

    json_out($documents);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'contracts.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $unitId = strToObjectId($data->unit_id ?? '');
    $applicationId = strToObjectId($data->application_id ?? null);
    $leaseContractId = strToObjectId($data->lease_contract_id ?? null);
    $title = security_clean_text($data->title ?? '', 200);
    $documentUrl = security_clean_text($data->document_url ?? '', 500);
    $contractReference = security_clean_text($data->contract_reference ?? '', 40);
    $status = isset($data->status) ? (string) $data->status : 'draft';
    $documentType = isset($data->document_type) ? (string) $data->document_type : 'lease';

    if (!$unitId) {
        security_json_response(400, ["message" => "A valid unit is required."]);
    }
    if ($title === '') {
        security_json_response(400, ["message" => "A document title is required."]);
    }

    $unitsCol = getCollection('units');
    if (!$unitsCol->findOne(['_id' => $unitId])) {
        security_json_response(404, ["message" => "Unit not found."]);
    }

    $contractDocsCol = getCollection('contract_documents');
    $result = $contractDocsCol->insertOne([
        'legacy_id' => null,
        'unit_id' => $unitId,
        'application_id' => $applicationId,
        'lease_contract_id' => $leaseContractId,
        'title' => $title,
        'document_url' => $documentUrl !== '' ? $documentUrl : null,
        'contract_reference' => $contractReference !== '' ? $contractReference : null,
        'status' => $status,
        'document_type' => $documentType,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $docId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'contract_document.created', [
        'entity_type' => 'contract_document',
        'entity_id' => (string) $docId,
        'meta' => ['unit_id' => (string) $unitId, 'title' => $title],
    ]);

    security_json_response(201, ["message" => "Contract document created.", "id" => (int) $result->getInsertedId()]);
}

security_json_response(405, ["message" => "Method not allowed."]);
