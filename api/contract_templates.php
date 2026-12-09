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

    $contractsCol = getCollection('lease_contract_templates');
    $cursor = $contractsCol->find([], ['sort' => ['name' => 1, 'template_type' => 1]]);
    $templates = [];

    foreach ($cursor as $t) {
        $templates[] = docToArray($t);
    }

    json_out($templates);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'templates.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $name = security_clean_text($data->name ?? '', 150);
    $templateType = isset($data->template_type) ? (string) $data->template_type : '';
    $content = isset($data->content) ? (string) $data->content : '';
    $approvalStatus = isset($data->approval_status) ? (string) $data->approval_status : 'pending';
    $isDefault = isset($data->is_default) ? (bool) $data->is_default : false;

    if ($name === '') {
        security_json_response(400, ["message" => "Template name is required."]);
    }
    if (!in_array($templateType, ['new_lease', 'renewal'], true)) {
        security_json_response(400, ["message" => "Invalid template type."]);
    }
    if ($content === '') {
        security_json_response(400, ["message" => "Template content is required."]);
    }
    if (!in_array($approvalStatus, ['approved', 'pending'], true)) {
        security_json_response(400, ["message" => "Invalid approval status."]);
    }

    $contractsCol = getCollection('lease_contract_templates');
    $result = $contractsCol->insertOne([
        'legacy_id' => null,
        'name' => $name,
        'template_type' => $templateType,
        'content' => $content,
        'approval_status' => $approvalStatus,
        'is_default' => $isDefault,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $templateId = (string) $result->getInsertedId();

    audit_log((int) $user->user_id, 'contract_template.created', [
        'entity_type' => 'lease_contract_template',
        'entity_id' => (string) $templateId,
        'meta' => ['name' => $name, 'template_type' => $templateType],
    ]);

    security_json_response(201, ["message" => "Contract template created.", "id" => (int) $templateId]);
}

security_json_response(405, ["message" => "Method not allowed."]);
