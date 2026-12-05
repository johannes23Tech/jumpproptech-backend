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

function marketing_qr_status(array $row): string
{
    if ((int) $row['is_active'] === 0) {
        return 'inactive';
    }
    if (!empty($row['expires_at']) && strtotime((string) $row['expires_at']) <= time()) {
        return 'expired';
    }

    return 'active';
}

// ---------------------------------------------------------------------------
// GET: list marketing QR codes
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    $propertyId = filter_var($_GET['property_id'] ?? null, FILTER_VALIDATE_INT);

    $sql = "SELECT mqc.id, mqc.property_id, mqc.token, mqc.url, mqc.label,
                   mqc.expires_at, mqc.is_active, mqc.created_by, mqc.created_at,
                   mqc.updated_at, p.name AS property_name
            FROM marketing_qr_codes mqc
            JOIN properties p ON mqc.property_id = p.id";
    $params = [];

    if ($propertyId !== false && $propertyId !== null && $propertyId > 0) {
        $sql .= ' WHERE mqc.property_id = :property_id';
        $params[':property_id'] = $propertyId;
    }
    $sql .= ' ORDER BY mqc.id DESC LIMIT 200';

    $stmt = $conn->prepare($sql);
    $stmt->execute($params);

    $qrs = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $row['status'] = marketing_qr_status($row);
        $qrs[] = $row;
    }

    echo json_encode($qrs);
    exit();
}

// ---------------------------------------------------------------------------
// POST: generate or revoke
// ---------------------------------------------------------------------------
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

        $stmt = $conn->prepare(
            "UPDATE marketing_qr_codes SET is_active = 0
             WHERE id = :id AND is_active = 1"
        );
        $stmt->execute([':id' => $qrId]);

        if ($stmt->rowCount() === 0) {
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

    $propertyId = filter_var($data->property_id ?? 0, FILTER_VALIDATE_INT);
    if ($propertyId === false || $propertyId < 1) {
        security_json_response(400, ['message' => 'A valid property is required.']);
    }

    // Verify the property exists and is not archived.
    $propStmt = $conn->prepare(
        "SELECT id, name FROM properties WHERE id = :property_id AND archived_at IS NULL LIMIT 1"
    );
    $propStmt->execute([':property_id' => $propertyId]);
    $property = $propStmt->fetch(PDO::FETCH_ASSOC);

    if (!$property) {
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
    $expiresAt = (new DateTimeImmutable('now'))->modify('+' . $days . ' days')->format('Y-m-d H:i:s');
    $qrUrl = rtrim((string) getenv('FRONTEND_URL') ?? 'https://jumpproptech-frontend.vercel.app', '/')
        . '/apply-units?token=' . rawurlencode($rawToken);

    try {
        $conn->beginTransaction();

        // One active marketing QR per property: deactivate any existing active ones.
        $conn->prepare(
            "UPDATE marketing_qr_codes SET is_active = 0
             WHERE property_id = :property_id AND is_active = 1"
        )->execute([':property_id' => $propertyId]);

        $insert = $conn->prepare(
            "INSERT INTO marketing_qr_codes
                (property_id, token, url, label, expires_at, created_by)
             VALUES
                (:property_id, :token, :url, :label, :expires_at, :created_by)"
        );
        $insert->execute([
            ':property_id' => $propertyId,
            ':token' => $tokenHash,
            ':url' => $qrUrl,
            ':label' => $label,
            ':expires_at' => $expiresAt,
            ':created_by' => (int) $user->user_id,
        ]);
        $qrId = (int) $conn->lastInsertId();

        $conn->commit();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->rollBack();
        }
        error_log('Marketing QR generation failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The marketing QR code could not be generated.']);
    }

    audit_log($conn, (int) $user->user_id, 'marketing_qr.generated', [
        'entity_type' => 'marketing_qr_code',
        'entity_id' => $qrId,
        'meta' => ['property_id' => $propertyId, 'expires_at' => $expiresAt],
    ]);

    security_json_response(201, [
        'message' => 'Marketing QR code generated.',
        'id' => $qrId,
        'token' => $rawToken,
        'url' => $qrUrl,
        'label' => $label,
        'expires_at' => $expiresAt,
        'property_name' => $property['name'],
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
