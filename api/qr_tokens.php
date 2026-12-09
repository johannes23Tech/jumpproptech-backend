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

    $qrTokensCol = getCollection('qr_tokens');
    $unitsCol = getCollection('units');

    $unitId = strToObjectId($_GET['unit_id'] ?? null);

    $filter = [];
    if ($unitId) {
        $filter['unit_id'] = $unitId;
    }

    $cursor = $qrTokensCol->find($filter, ['sort' => ['created_at' => -1]]);
    $tokens = [];

    foreach ($cursor as $t) {
        $t = docToArray($t);

        $unitNumber = '';
        if (isset($t['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['_id' => $t['unit_id']]);
            if ($unitDoc) {
                $unitDoc = docToArray($unitDoc);
                $unitNumber = $unitDoc['unit_number'] ?? '';
            }
        }
        $t['unit_number'] = $unitNumber;

        $tokens[] = $t;
    }

    json_out($tokens);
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
        $id = strToObjectId($data->id ?? '');
        if (!$id) {
            security_json_response(400, ["message" => "A valid QR token id is required."]);
        }

        $qrTokensCol = getCollection('qr_tokens');
        $qrTokensCol->updateOne(
            ['_id' => $id],
            ['$set' => ['revoked_at' => new DateTime(), 'revoked_by' => (int) $user->user_id]]
        );

        audit_log((int) $user->user_id, 'qr_token.revoked', [
            'entity_type' => 'qr_token',
            'entity_id' => (string) $id,
        ]);
        json_out(["message" => "QR token revoked."]);
        exit();
    }

    $unitId = strToObjectId($data->unit_id ?? '');
    $expiresInDays = isset($data->expires_in_days) ? filter_var($data->expires_in_days, FILTER_VALIDATE_INT) : null;
    $route = security_clean_text($data->route ?? '', 100);

    if (!$unitId) {
        security_json_response(400, ["message" => "A valid unit is required."]);
    }

    $unitsCol = getCollection('units');
    if (!$unitsCol->findOne(['_id' => $unitId])) {
        security_json_response(404, ["message" => "Unit not found."]);
    }

    $token = bin2hex(random_bytes(32));
    $expiresAt = null;
    if ($expiresInDays !== false && $expiresInDays > 0) {
        $expiresAt = (new DateTime())->modify('+' . $expiresInDays . ' days');
    }

    $qrTokensCol = getCollection('qr_tokens');
    $result = $qrTokensCol->insertOne([
        'legacy_id' => null,
        'unit_id' => $unitId,
        'token_hash' => hash('sha256', $token),
        'expires_at' => $expiresAt,
        'revoked_at' => null,
        'used_at' => null,
        'route' => $route !== '' ? $route : null,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $qrId = (string) $result->getInsertedId();

    // Generate the public URL
    $frontendUrl = getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app';
    $qrUrl = $frontendUrl . '/apply-unit/' . $token;

    $qrTokensCol->updateOne(
        ['_id' => $result->getInsertedId()],
        ['$set' => ['legacy_id' => (int) $result->getInsertedId(), 'route' => $route, 'url' => $qrUrl]]
    );

    audit_log((int) $user->user_id, 'qr_token.created', [
        'entity_type' => 'qr_token',
        'entity_id' => (string) $result->getInsertedId(),
        'meta' => ['unit_id' => (string) $unitId, 'route' => $route],
    ]);

    security_json_response(201, ["message" => "QR token created.", "id" => (int) $result->getInsertedId(), "url" => $qrUrl, "token" => $token]);
}

security_json_response(405, ["message" => "Method not allowed."]);
