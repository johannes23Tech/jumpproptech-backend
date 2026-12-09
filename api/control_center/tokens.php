<?php
// api/control_center/tokens.php
//
// Super Admin Control Center: QR/onboarding token oversight across units.
// GET  ?status=active|expired|used|revoked|all&unit_id=&limit=&offset=
// POST { action: revoke, id }

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
permission_require_super_admin($actor);

$method = $_SERVER['REQUEST_METHOD'];

function cc_qr_status(array $row): string
{
    if (!empty($row['revoked_at'])) return 'revoked';
    if (!empty($row['used_at'])) return 'used';
    $expires = $row['expires_at'] ?? null;
    $expiresTs = $expires instanceof DateTimeInterface ? $expires->getTimestamp() : strtotime((string) $expires);
    if ($expiresTs !== false && $expiresTs <= time()) return 'expired';
    return 'active';
}

if ($method === 'GET') {
    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : 'all';
    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
    $limit = filter_var($_GET['limit'] ?? 100, FILTER_VALIDATE_INT);
    $offset = filter_var($_GET['offset'] ?? 0, FILTER_VALIDATE_INT);

    if (!in_array($status, ['active', 'expired', 'used', 'revoked', 'all'], true)) $status = 'all';
    if ($limit === false || $limit < 1) $limit = 100;
    if ($limit > 300) $limit = 300;
    if ($offset === false || $offset < 0) $offset = 0;

    $tokensCol = getCollection('onboarding_tokens');
    $unitsCol = getCollection('units');
    $propertiesCol = getCollection('properties');
    $buildingsCol = getCollection('buildings');
    $usersCol = getCollection('users');

    $filter = [];
    if ($unitId !== false && $unitId !== null && $unitId > 0) {
        $filter['unit_id'] = $unitId;
    }

    $all = [];
    foreach ($tokensCol->find($filter, ['sort' => ['legacy_id' => -1], 'limit' => 1000]) as $row) {
        $row = docToArray($row);
        $row['status'] = cc_qr_status($row);
        if ($status !== 'all' && $row['status'] !== $status) {
            continue;
        }

        $unit = $unitsCol->findOne(['legacy_id' => (int) ($row['unit_id'] ?? 0)]);
        $property = $unit ? $propertiesCol->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]) : null;
        $building = $unit && !empty($unit['building_id']) ? $buildingsCol->findOne(['legacy_id' => (int) $unit['building_id']]) : null;
        $creator = !empty($row['created_by']) ? $usersCol->findOne(['legacy_id' => (int) $row['created_by']]) : null;

        $all[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'unit_id' => (int) ($row['unit_id'] ?? 0),
            'expires_at' => normalize_bson($row['expires_at'] ?? null),
            'revoked_at' => normalize_bson($row['revoked_at'] ?? null),
            'used_at' => normalize_bson($row['used_at'] ?? null),
            'created_at' => normalize_bson($row['created_at'] ?? null),
            'created_by' => isset($row['created_by']) ? (int) $row['created_by'] : null,
            'unit_number' => $unit['unit_number'] ?? null,
            'unit_status' => $unit['status'] ?? null,
            'property_id' => $unit ? (int) ($unit['property_id'] ?? 0) : null,
            'property_name' => $property['name'] ?? null,
            'building_name' => $building['name'] ?? null,
            'created_by_name' => $creator['full_name'] ?? null,
            'status' => $row['status'],
        ];
    }

    $total = count($all);
    $paged = array_slice($all, $offset, $limit);

    security_json_response(200, [
        'tokens' => $paged,
        'total' => $total,
        'limit' => $limit,
        'offset' => $offset,
    ]);
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }
    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : '';
    if ($action !== 'revoke') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }
    $tokenId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($tokenId === false || $tokenId < 1) {
        security_json_response(400, ['message' => 'A valid token id is required.']);
    }

    $result = getCollection('onboarding_tokens')->updateOne(
        ['legacy_id' => $tokenId, 'revoked_at' => null, 'used_at' => null],
        ['$set' => ['revoked_at' => new DateTime()]]
    );
    if ($result->getModifiedCount() === 0) {
        security_json_response(404, ['message' => 'This QR token is not active.']);
    }

    audit_log((int) $user->user_id, 'admin.qr.token_revoked', [
        'entity_type' => 'onboarding_token',
        'entity_id' => $tokenId,
    ]);

    security_json_response(200, ['message' => 'QR token revoked.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
