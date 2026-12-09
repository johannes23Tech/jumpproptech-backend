<?php
require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

if ($method === 'GET') {
    permission_require($actor, 'suppliers.view');

    $suppliersCol = getCollection('suppliers');
    $cursor = $suppliersCol->find([], ['sort' => ['name' => 1]]);
    $suppliers = [];

    foreach ($cursor as $s) {
        $suppliers[] = docToArray($s);
    }

    echo json_encode($suppliers);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'suppliers.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    // Support delete action
    if (isset($data->action) && $data->action === 'delete') {
        $id = strToObjectId($data->id ?? '');
        if (!$id) {
            security_json_response(400, ["message" => "A valid supplier id is required."]);
        }

        $suppliersCol = getCollection('suppliers');
        $suppliersCol->deleteOne(['_id' => $id]);

        audit_log((int) $user->user_id, 'supplier.deleted', [
            'entity_type' => 'supplier',
            'entity_id' => (string) $id,
        ]);
        echo json_encode(["message" => "Supplier deleted."]);
        exit();
    }

    $name = security_clean_text($data->name ?? '', 100);
    $trade = security_clean_text($data->trade ?? '', 50);
    $contactName = security_clean_text($data->contact_name ?? '', 100);
    $phone = security_clean_text($data->phone ?? '', 20);
    $email = strtolower(trim((string) ($data->email ?? '')));
    $isActive = isset($data->is_active) ? (int) $data->is_active : 1;

    if ($name === '') {
        security_json_response(400, ["message" => "Supplier name is required."]);
    }
    if ($email !== '' && !security_is_email($email)) {
        security_json_response(400, ["message" => "A valid email is required."]);
    }

    $suppliersCol = getCollection('suppliers');
    $suppliersCol->insertOne([
        'legacy_id' => null,
        'name' => $name,
        'trade' => $trade !== '' ? $trade : null,
        'contact_name' => $contactName !== '' ? $contactName : null,
        'phone' => $phone !== '' ? $phone : null,
        'email' => $email !== '' ? $email : null,
        'is_active' => (int) $isActive,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $supplierId = (string) $suppliersCol->getInsertedId();

    audit_log((int) $user->user_id, 'supplier.created', [
        'entity_type' => 'supplier',
        'entity_id' => (string) $supplierId,
    ]);

    echo json_encode(["message" => "Supplier created."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
