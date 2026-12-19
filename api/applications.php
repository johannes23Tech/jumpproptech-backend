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

$applicationsCol = getCollection('tenant_applications');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$usersCol = getCollection('users');
$applicationDocumentsCol = getCollection('application_documents');

if ($method === 'GET') {
    permission_require($actor, 'applications.view');
    $canReviewApplications = permission_can($actor, 'applications.review');

    $cursor = $applicationsCol->find([], ['sort' => ['created_at' => -1]]);
    $applications = [];

    foreach ($cursor as $a) {
        $a = docToArray($a);

        $unitNumber = '';
        $propertyName = '';
        if (isset($a['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['legacy_id' => (int) $a['unit_id']]);
            if ($unitDoc) {
                $unitDoc = docToArray($unitDoc);
                $unitNumber = $unitDoc['unit_number'] ?? '';
                $propDoc = $propertiesCol->findOne(['legacy_id' => $unitDoc['property_id']]);
                if ($propDoc) {
                    $propDoc = docToArray($propDoc);
                    $propertyName = $propDoc['name'] ?? '';
                }
            }
        }

        $a['unit_number'] = $unitNumber;
        $a['property_name'] = $propertyName;
        if ($canReviewApplications) {
            $a['documents'] = [];
            foreach ($applicationDocumentsCol->find(
                ['application_id' => (int) ($a['legacy_id'] ?? 0)],
                ['sort' => ['created_at' => 1, 'legacy_id' => 1]]
            ) as $document) {
                $document = docToArray($document);
                $a['documents'][] = [
                    'id' => (int) ($document['legacy_id'] ?? 0),
                    'type' => $document['document_type'] ?? '',
                    'url' => $document['file_url'] ?? '',
                    'created_at' => normalize_bson($document['created_at'] ?? null),
                ];
            }
        }
        $applications[] = $a;
    }

    json_out($applications);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'applications.review');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $action = isset($data->action) ? (string) $data->action : '';
    $allowedActions = ['review', 'reject', 'approve', 'request_corrections'];
    if (!in_array($action, $allowedActions, true)) {
        security_json_response(400, ["message" => "Invalid application action."]);
    }

    $applicationId = to_legacy_id($data->id ?? null);
    if (!$applicationId) {
        security_json_response(400, ["message" => "A valid application id is required."]);
    }

    $applicationsCol = getCollection('tenant_applications');
    $application = $applicationsCol->findOne(['legacy_id' => $applicationId]);
    if (!$application) {
        security_json_response(404, ["message" => "Application not found."]);
    }

    $updateSet = [];
    $updateSet['status'] = $action;
    $updateSet['reviewed_by'] = (int) $user->user_id;
    $updateSet['reviewed_at'] = new DateTime();

    if ($action === 'reject') {
        $reason = security_clean_text($data->rejection_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => "A rejection reason is required."]);
        }
        $updateSet['rejection_reason'] = $reason;
    }

    if ($action === 'request_corrections') {
        $reason = security_clean_text($data->corrections_reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => "A corrections reason is required."]);
        }
        $updateSet['corrections_reason'] = $reason;
    }

    if ($action === 'approve') {
        $leaseStart = trim((string) ($data->lease_start ?? ''));
        $leaseEnd = trim((string) ($data->lease_end ?? ''));
        $deposit = filter_var($data->deposit ?? null, FILTER_VALIDATE_FLOAT);
        $monthlyRent = filter_var($data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);

        if ($leaseStart === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $leaseStart)) {
            security_json_response(400, ["message" => "A valid lease start date is required."]);
        }
        if ($leaseEnd === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $leaseEnd)) {
            security_json_response(400, ["message" => "A valid lease end date is required."]);
        }
        if ($deposit === false || $deposit < 0) {
            security_json_response(400, ["message" => "A valid deposit amount is required."]);
        }
        if ($monthlyRent === false || $monthlyRent < 0) {
            security_json_response(400, ["message" => "A valid monthly rent is required."]);
        }

        $updateSet['lease_start'] = $leaseStart;
        $updateSet['lease_end'] = $leaseEnd;
        $updateSet['deposit'] = $deposit;
        $updateSet['monthly_rent'] = $monthlyRent;
    }

    $applicationsCol->updateOne(
        ['legacy_id' => $applicationId],
        ['$set' => $updateSet]
    );

    audit_log((int) $user->user_id, 'application.' . $action, [
        'entity_type' => 'tenant_application',
        'entity_id' => $applicationId,
        'meta' => ['action' => $action],
    ]);

    security_json_response(200, ["message" => "Application " . $action . "d."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
