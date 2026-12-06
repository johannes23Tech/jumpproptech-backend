<?php
// api/contract_forms.php
//
// Staff management of digital contract forms (Google Forms) linked to units.
//
// GET   list contract forms (permission: contracts.view)
// POST  create or update a contract form (permission: contracts.manage)
// POST  { action: 'revoke', id } deactivate a contract form (permission: contracts.manage)

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

// ---------------------------------------------------------------------------
// GET: list contract forms
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);

    $sql = "SELECT cf.id, cf.unit_id, cf.lease_contract_id, cf.google_form_url,
                   cf.title, cf.description, cf.contract_reference,
                   cf.is_active, cf.created_by, cf.created_at, cf.updated_at,
                   u.unit_number, p.name AS property_name
            FROM contract_forms cf
            JOIN units u ON cf.unit_id = u.id
            JOIN properties p ON u.property_id = p.id";
    $params = [];

    if ($unitId !== false && $unitId !== null && $unitId > 0) {
        $sql .= ' WHERE cf.unit_id = :unit_id';
        $params[':unit_id'] = $unitId;
    }
    $sql .= ' ORDER BY cf.id DESC LIMIT 200';

    $stmt = $conn->prepare($sql);
    $stmt->execute($params);

    echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
    exit();
}

// ---------------------------------------------------------------------------
// POST: create, update, or revoke
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim($data->action))
        : 'upsert';

    if ($action === 'revoke') {
        permission_require($actor, 'contracts.manage');

        $formId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        if ($formId === false || $formId < 1) {
            security_json_response(400, ['message' => 'A valid contract form id is required.']);
        }

        $stmt = $conn->prepare(
            "UPDATE contract_forms SET is_active = 0 WHERE id = :id AND is_active = 1"
        );
        $stmt->execute([':id' => $formId]);

        if ($stmt->rowCount() === 0) {
            security_json_response(404, ['message' => 'This contract form is not active.']);
        }

        audit_log($conn, (int) $user->user_id, 'contract_form.revoked', [
            'entity_type' => 'contract_form',
            'entity_id' => $formId,
        ]);

        security_json_response(200, ['message' => 'Contract form deactivated.']);
    }

    if ($action !== 'upsert') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    permission_require($actor, 'contracts.manage');

    $unitId = filter_var($data->unit_id ?? 0, FILTER_VALIDATE_INT);
    if ($unitId === false || $unitId < 1) {
        security_json_response(400, ['message' => 'A valid unit is required.']);
    }

    $googleFormUrl = isset($data->google_form_url) && is_string($data->google_form_url)
        ? trim($data->google_form_url)
        : '';
    if ($googleFormUrl === '' || strpos($googleFormUrl, 'https://') !== 0) {
        security_json_response(400, ['message' => 'A valid Google Form URL is required.']);
    }

    $title = isset($data->title) && is_string($data->title) && trim($data->title) !== ''
        ? security_clean_text(trim($data->title), 200)
        : 'Residential Lease Agreement';
    $description = isset($data->description) && is_string($data->description)
        ? security_clean_text($data->description, 500)
        : null;
    $contractReference = isset($data->contract_reference) && is_string($data->contract_reference)
        ? security_clean_text($data->contract_reference, 40)
        : null;
    $isActive = isset($data->is_active) ? (bool) $data->is_active : true;
    $unitStmt = $conn->prepare(
        "SELECT id, unit_number FROM units WHERE id = :unit_id AND archived_at IS NULL LIMIT 1"
    );
    $unitStmt->execute([':unit_id' => $unitId]);
    $unit = $unitStmt->fetch(PDO::FETCH_ASSOC);

    if (!$unit) {
        security_json_response(404, ['message' => 'Unit not found or archived.']);
    }

    try {
        $conn->beginTransaction();

        // Deactivate any existing active form for this unit if we're activating a new one.
        if ($isActive) {
            $conn->prepare(
                "UPDATE contract_forms SET is_active = 0 WHERE unit_id = :unit_id AND is_active = 1"
            )->execute([':unit_id' => $unitId]);
        }

        // Check if a form already exists for this unit.
        $existingStmt = $conn->prepare(
            "SELECT id FROM contract_forms WHERE unit_id = :unit_id LIMIT 1"
        );
        $existingStmt->execute([':unit_id' => $unitId]);
        $existingId = $existingStmt->fetchColumn();

        if ($existingId !== false) {
            $conn->prepare(
                "UPDATE contract_forms
                 SET google_form_url = :google_form_url,
                     title = :title,
                     description = :description,
                     contract_reference = :contract_reference,
                     is_active = :is_active,
                     updated_at = NOW()
                 WHERE id = :id"
            )->execute([
                ':google_form_url' => $googleFormUrl,
                ':title' => $title,
                ':description' => $description,
                ':contract_reference' => $contractReference,
                ':is_active' => $isActive ? 1 : 0,
                ':id' => (int) $existingId,
            ]);
            $formId = (int) $existingId;
        } else {
            $insert = $conn->prepare(
                "INSERT INTO contract_forms
                    (unit_id, google_form_url, title, description, contract_reference, is_active, created_by)
                 VALUES
                    (:unit_id, :google_form_url, :title, :description, :contract_reference, :is_active, :created_by)"
            );
            $insert->execute([
                ':unit_id' => $unitId,
                ':google_form_url' => $googleFormUrl,
                ':title' => $title,
                ':description' => $description,
                ':contract_reference' => $contractReference,
                ':is_active' => $isActive ? 1 : 0,
                ':created_by' => (int) $user->user_id,
            ]);
            $formId = (int) $conn->lastInsertId();
        }

        $conn->commit();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->rollBack();
        }
        error_log('Contract form upsert failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The contract form could not be saved.']);
    }

    audit_log($conn, (int) $user->user_id, 'contract_form.upserted', [
        'entity_type' => 'contract_form',
        'entity_id' => $formId,
        'meta' => ['unit_id' => $unitId, 'is_active' => $isActive],
    ]);

    security_json_response(200, [
        'message' => 'Contract form saved.',
        'id' => $formId,
        'unit_id' => $unitId,
        'unit_number' => $unit['unit_number'],
        'is_active' => $isActive,
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
