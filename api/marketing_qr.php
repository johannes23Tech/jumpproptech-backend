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
    permission_require($actor, 'qr.manage');

    $marketingQrCol = getCollection('marketing_qr_codes');
    $propertiesCol = getCollection('properties');

    $cursor = $marketingQrCol->find([], ['sort' => ['created_at' => -1]]);
    $qrCodes = [];

    foreach ($cursor as $q) {
        $q = docToArray($q);

        $propName = '';
        if (isset($q['property_id'])) {
            $prop = $propertiesCol->findOne(['legacy_id' => $q['property_id']]);
            if ($prop) {
                $prop = docToArray($prop);
                $propName = $prop['name'] ?? '';
            }
        }

        $q['property_name'] = $propName;
        $qrCodes[] = $q;
    }

    json_out($qrCodes);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'qr.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    // Support revoke action
    if (isset($data->action) && $data->action === 'revoke') {
        $id = to_legacy_id($data->id ?? null);
        if (!$id) {
            security_json_response(400, ["message" => "A valid QR code id is required."]);
        }

        $marketingQrCol = getCollection('marketing_qr_codes');
        $marketingQrCol->updateOne(
            ['legacy_id' => $id],
            ['$set' => ['is_active' => false, 'revoked_at' => new DateTime()]]
        );

        audit_log((int) $user->user_id, 'marketing_qr.revoked', [
            'entity_type' => 'marketing_qr',
            'entity_id' => (string) $id,
        ]);
        json_out(["message" => "Marketing QR revoked."]);
        exit();
    }

    $propertyId = to_legacy_id($data->property_id ?? null);
    $label = security_clean_text($data->label ?? '', 150);
    $expiresInDays = isset($data->expires_in_days) ? filter_var($data->expires_in_days, FILTER_VALIDATE_INT) : null;

    if (!$propertyId) {
        security_json_response(400, ["message" => "A valid property is required."]);
    }
    if ($label === '') {
        security_json_response(400, ["message" => "A label is required."]);
    }

    $propertiesCol = getCollection('properties');
    if (!$propertiesCol->findOne(['legacy_id' => $propertyId])) {
        security_json_response(404, ["message" => "Property not found."]);
    }

    $token = bin2hex(random_bytes(32));
    $expiresAt = null;
    if ($expiresInDays !== false && $expiresInDays > 0) {
        $expiresAt = (new DateTime())->modify('+' . $expiresInDays . ' days');
    }

    $marketingQrCol = getCollection('marketing_qr_codes');
    $frontendUrl = getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app';
    $url = $frontendUrl . '/apply-units?token=' . $token;

    $insert = db_insert('marketing_qr_codes', [
        'property_id' => $propertyId,
        'token' => $token,
        'url' => $url,
        'label' => $label,
        'expires_at' => $expiresAt,
        'is_active' => true,
        'created_by' => (int) $user->user_id,
    ]);

    $qrId = (int) $insert['id'];

    audit_log((int) $user->user_id, 'marketing_qr.created', [
        'entity_type' => 'marketing_qr',
        'entity_id' => $qrId,
        'meta' => ['property_id' => $propertyId, 'label' => $label],
    ]);

    security_json_response(201, ["message" => "Marketing QR created.", "id" => $qrId, "url" => $url, "token" => $token]);
}

security_json_response(405, ["message" => "Method not allowed."]);
