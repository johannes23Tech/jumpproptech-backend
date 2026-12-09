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

    $contractFormsCol = getCollection('contract_forms');
    $unitsCol = getCollection('units');

    $unitId = strToObjectId($_GET['unit_id'] ?? null);

    $filter = [];
    if ($unitId) {
        $filter['unit_id'] = $unitId;
    }

    $cursor = $contractFormsCol->find($filter, ['sort' => ['created_at' => -1]]);
    $forms = [];

    foreach ($cursor as $f) {
        $f = docToArray($f);
        $unitName = '';
        if (isset($f['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['_id' => $f['unit_id']]);
            if ($unitDoc) {
                $unitDoc = docToArray($unitDoc);
                $unitName = $unitDoc['unit_number'] ?? '';
            }
        }
        $f['unit_number'] = $unitName;
        $forms[] = $f;
    }

    json_out($forms);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'contracts.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    // Support delete action
    if (isset($data->action) && $data->action === 'delete') {
        $id = strToObjectId($data->id ?? '');
        if (!$id) {
            security_json_response(400, ["message" => "A valid contract form id is required."]);
        }

        $contractFormsCol = getCollection('contract_forms');
        $contractFormsCol->deleteOne(['_id' => $id]);

        audit_log((int) $user->user_id, 'contract_form.deleted', [
            'entity_type' => 'contract_form',
            'entity_id' => (string) $id,
        ]);
        json_out(["message" => "Contract form deleted."]);
        exit();
    }

    $unitId = strToObjectId($data->unit_id ?? '');
    $googleFormUrl = security_clean_text($data->google_form_url ?? '', 500);
    $title = security_clean_text($data->title ?? '', 200);
    $description = security_clean_text($data->description ?? '', 500);
    $contractReference = security_clean_text($data->contract_reference ?? '', 40);
    $isActive = isset($data->is_active) ? (bool) $data->is_active : true;

    if (!$unitId) {
        security_json_response(400, ["message" => "A valid unit is required."]);
    }
    if ($googleFormUrl === '') {
        security_json_response(400, ["message" => "A Google Form URL is required."]);
    }
    if (strpos($googleFormUrl, 'https://docs.google.com/forms/') === false && strpos($googleFormUrl, 'https://forms.gle/') === false) {
        security_json_response(400, ["message" => "The URL must be a valid Google Form link."]);
    }

    $unitsCol = getCollection('units');
    if (!$unitsCol->findOne(['_id' => $unitId])) {
        security_json_response(404, ["message" => "Unit not found."]);
    }

    $contractFormsCol = getCollection('contract_forms');
    $result = $contractFormsCol->insertOne([
        'legacy_id' => null,
        'unit_id' => $unitId,
        'lease_contract_id' => null,
        'google_form_url' => $googleFormUrl,
        'title' => $title !== '' ? $title : 'Residential Lease Agreement',
        'description' => $description !== '' ? $description : null,
        'contract_reference' => $contractReference !== '' ? $contractReference : null,
        'is_active' => (bool) $isActive,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $formId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'contract_form.created', [
        'entity_type' => 'contract_form',
        'entity_id' => (string) $formId,
        'meta' => ['unit_id' => (string) $unitId, 'title' => $title],
    ]);

    security_json_response(201, ["message" => "Contract form created.", "id" => (int) $result->getInsertedId()]);
}

security_json_response(405, ["message" => "Method not allowed."]);
