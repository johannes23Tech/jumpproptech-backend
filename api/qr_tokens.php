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

    $unitId = to_legacy_id($_GET['unit_id'] ?? null);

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
            $unitDoc = $unitsCol->findOne(['legacy_id' => (int) $t['unit_id']]);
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
        $id = to_legacy_id($data->id ?? null);
        if (!$id) {
            security_json_response(400, ["message" => "A valid QR token id is required."]);
        }

        $qrTokensCol = getCollection('qr_tokens');
        $qrTokensCol->updateOne(
            ['legacy_id' => $id],
            ['$set' => ['revoked_at' => new DateTime(), 'revoked_by' => (int) $user->user_id]]
        );

        audit_log((int) $user->user_id, 'qr_token.revoked', [
            'entity_type' => 'qr_token',
            'entity_id' => $id,
        ]);
        json_out(["message" => "QR token revoked."]);
        exit();
    }

    $unitId = to_legacy_id($data->unit_id ?? null);
    $expiresInDays = isset($data->expires_in_days) ? filter_var($data->expires_in_days, FILTER_VALIDATE_INT) : null;
    $route = security_clean_text($data->route ?? '', 100);

    if (!$unitId) {
        security_json_response(400, ["message" => "A valid unit is required."]);
    }

    $unitsCol = getCollection('units');
    if (!$unitsCol->findOne(['legacy_id' => $unitId])) {
        security_json_response(404, ["message" => "Unit not found."]);
    }

    $token = bin2hex(random_bytes(32));
    $expiresAt = null;
    if ($expiresInDays !== false && $expiresInDays > 0) {
        $expiresAt = (new DateTime())->modify('+' . $expiresInDays . ' days');
    }

    $frontendUrl = getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app';
    $qrUrl = $frontendUrl . '/apply/' . $token;

    $insert = db_insert('qr_tokens', [
        'unit_id' => $unitId,
        'token_hash' => hash('sha256', $token),
        'expires_at' => $expiresAt,
        'revoked_at' => null,
        'used_at' => null,
        'route' => $route !== '' ? $route : null,
        'url' => $qrUrl,
        'created_by' => (int) $user->user_id,
    ]);
    db_insert('onboarding_tokens', [
        'unit_id' => $unitId,
        'token_hash' => hash('sha256', $token),
        'expires_at' => $expiresAt,
        'revoked_at' => null,
        'used_at' => null,
        'route' => $route !== '' ? $route : null,
        'url' => $qrUrl,
    ]);

    $qrId = (int) $insert['id'];
    audit_log((int) $user->user_id, 'qr_token.created', [
        'entity_type' => 'qr_token',
        'entity_id' => $qrId,
        'meta' => ['unit_id' => $unitId, 'route' => $route],
    ]);

    security_json_response(201, ["message" => "QR token created.", "id" => $qrId, "url" => $qrUrl, "token" => $token]);
}

security_json_response(405, ["message" => "Method not allowed."]);
