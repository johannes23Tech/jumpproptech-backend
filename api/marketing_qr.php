<?php
// api/marketing_qr.php
//
// Staff management of the main marketing / billboard QR code. One active QR
// per property; it points at the public available-units page so prospects can
// browse vacant units, book a viewing and move to a digital contract.
//
// GET   list marketing QR codes (permission: qr.manage)
// POST  generate (qr.manage)   -> creates a new active QR, revoking prior active ones
// POST  revoke   (qr.manage)   -> deactivates a QR code

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/onboarding.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

permission_require($actor, 'qr.manage');

$marketingQrCollection = getCollection('marketing_qr_codes');
$propertiesCollection = getCollection('properties');

function marketing_qr_status(array $row): string
{
    if ((int) $row['is_active'] === 0) {
        return 'inactive';
    }
    if (!empty($row['expires_at']) && $row['expires_at'] <= new DateTime()) {
        return 'expired';
    }
    return 'active';
}

// GET: list marketing QR codes
if ($method === 'GET') {
    $propertyId = filter_var($_GET['property_id'] ?? null, FILTER_VALIDATE_INT);

    $filter = [];
    if ($propertyId !== false && $propertyId !== null && $propertyId > 0) {
        $filter['property_id'] = new \MongoDB\BSON\ObjectId((string) $propertyId);
    }

    $cursor = $marketingQrCollection->find($filter, ['sort' => ['_id' => -1], 'limit' => 200]);

    $qrs = [];
    foreach ($cursor as $row) {
        $row = docToArray($row);
        $row['status'] = marketing_qr_status($row);
        $qrs[] = $row;
    }

    echo json_encode($qrs);
    exit();
}

// POST: generate or revoke
if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim($data->action))
        : 'generate';

    if ($action === 'revoke') {
        $qrId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        if ($qrId === false || $qrId < 1) {
            security_json_response(400, ['message' => 'A valid QR code id is required.']);
        }

        $result = $marketingQrCollection->updateOne(
            ['_id' => new \MongoDB\BSON\ObjectId((string) $qrId), 'is_active' => true],
            ['$set' => ['is_active' => false]]
        );

        if ($result->getModifiedCount() === 0) {
            security_json_response(404, ['message' => 'This QR code is not active.']);
        }

        audit_log($conn, (int) $user->user_id, 'marketing_qr.revoked', [
            'entity_type' => 'marketing_qr_code',
            'entity_id' => $qrId,
        ]);

        security_json_response(200, ['message' => 'Marketing QR code revoked.']);
    }

    if ($action !== 'generate') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    $propertyId = strToObjectId($data->property_id ?? '');
    if (!$propertyId) {
        security_json_response(400, ['message' => 'A valid property is required.']);
    }

    // Verify the property exists and is not archived
    $propStmt = $propertiesCollection->findOne(['_id' => $propertyId, 'archived_at' => null]);
    if (!$propStmt) {
        security_json_response(404, ['message' => 'Property not found or archived.']);
    }

    $label = isset($data->label) && is_string($data->label) && trim($data->label) !== ''
        ? security_clean_text(trim($data->label), 150)
        : 'Main marketing poster';

    $days = filter_var($data->expires_in_days ?? 30, FILTER_VALIDATE_INT);
    if ($days === false || $days < 1 || $days > 365) {
        security_json_response(400, ['message' => 'Expiry must be between 1 and 365 days.']);
    }

    $rawToken = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $rawToken);
    $expiresAt = new DateTime('+' . $days . ' days');
    $qrUrl = rtrim((string) getenv('FRONTEND_URL') ?? 'https://jumpproptech-frontend.vercel.app', '/')
        . '/apply-units?token=' . rawurlencode($rawToken);

    try {
        $result = $marketingQrCollection->insertOne([
            'property_id' => $propertyId,
            'token' => $tokenHash,
            'url' => $qrUrl,
            'label' => $label,
            'expires_at' => $expiresAt,
            'is_active' => true,
            'created_by' => new \MongoDB\BSON\ObjectId((string) $user->user_id),
            'created_at' => new DateTime(),
            'updated_at' => new DateTime()
        ]);

        $qrId = $result->getInsertedId();

        audit_log($conn, (int) $user->user_id, 'marketing_qr.generated', [
            'entity_type' => 'marketing_qr_code',
            'entity_id' => (string) $qrId,
            'meta' => ['property_id' => (string) $propertyId, 'expires_at' => $expiresAt->format('Y-m-d H:i:s')],
        ]);

        security_json_response(201, [
            'message' => 'Marketing QR code generated.',
            'id' => (string) $qrId,
            'token' => $rawToken,
            'url' => $qrUrl,
            'label' => $label,
            'expires_at' => $expiresAt->format('Y-m-d H:i:s'),
            'property_name' => $propStmt['name']
        ]);
    } catch (Throwable $e) {
        error_log('Marketing QR generation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The marketing QR code could not be generated.']);
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);