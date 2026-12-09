<?php
// api/contracts.php
//
// Staff-facing lease contract register and wizard persistence.
//
// GET  list / stats / single contract (permission: contracts.view)
// POST { action: create|update|issue|record_signature|upload_signed|renew|
//               terminate|cancel|archive|activate } (permission: contracts.manage)
//
// POLICY: this endpoint never generates legal text. Every contract uses a row
// from lease_contract_templates; issuance is blocked while that row is pending
// legal approval. api/generate_lease.php remains retired (410).

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/contracts.php';
require_once '../middleware/check_role.php';

use MongoDB\BSON\ObjectId;

// Defence in depth: never expose PDO or other exception details to the client.
set_exception_handler(static function (Throwable $e): void {
    error_log('Unhandled contract API error: ' . $e->getMessage());
    security_json_response(500, ['message' => 'The request could not be completed.']);
});

$user = authenticate();
$actor = (array) $user;
$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

$contractsCol = getCollection('lease_contracts');
$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$usersCol = getCollection('users');

// Query-string contract (no REST router):
//   GET ?view=stats -> stats, GET ?id=N -> single, GET (no params) -> list.
if ($method === 'GET') {
    permission_require($actor, 'contracts.view');

    // Stats must be checked before the generic list branch.
    $view = isset($_GET['view']) && is_string($_GET['view'])
        ? strtolower(trim($_GET['view'])) : '';
    $detailId = strToObjectId($_GET['id'] ?? null);

    // -----------------------------------------------------------------------
    // GET /api/contracts/stats
    // -----------------------------------------------------------------------
    if ($view === 'stats') {
        try {
            $pipeline = [
                ['$group' => [
                    '_id' => null,
                    'total' => ['$sum' => 1],
                    'draft' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'draft'], 1, 0]]],
                    'ready_for_review' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'ready_for_review'], 1, 0]]],
                    'issued' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'issued'], 1, 0]]],
                    'awaiting_signature' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'awaiting_signature'], 1, 0]]],
                    'partially_signed' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'partially_signed'], 1, 0]]],
                    'fully_signed' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'fully_signed'], 1, 0]]],
                    'active' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'active'], 1, 0]]],
                    'expired' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'expired'], 1, 0]]],
                    'terminated' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'terminated'], 1, 0]]],
                    'cancelled' => ['$sum' => ['$cond' => ['$eq' => ['$status', 'cancelled'], 1, 0]]],
                ]],
            ];
            $result = $contractsCol->aggregate($pipeline)->current() ?: [];
            $stats = [
                'total' => (int) ($result['total'] ?? 0),
                'draft' => (int) ($result['draft'] ?? 0),
                'ready_for_review' => (int) ($result['ready_for_review'] ?? 0),
                'issued' => (int) ($result['issued'] ?? 0),
                'awaiting_signature' => (int) ($result['awaiting_signature'] ?? 0),
                'partially_signed' => (int) ($result['partially_signed'] ?? 0),
                'fully_signed' => (int) ($result['fully_signed'] ?? 0),
                'active' => (int) ($result['active'] ?? 0),
                'expiring_soon' => 0,
                'expired' => (int) ($result['expired'] ?? 0),
                'terminated' => (int) ($result['terminated'] ?? 0),
                'cancelled' => (int) ($result['cancelled'] ?? 0),
            ];

            // Count expiring soon (active leases ending within 30 days)
            $now = new DateTime();
            $in30Days = (clone $now)->modify('+30 days');
            $stats['expiring_soon'] = (int) $contractsCol->countDocuments([
                'status' => 'active',
                'termination_date' => ['$gte' => $now, '$lte' => $in30Days],
            ]);

            security_json_response(200, $stats);
        } catch (Throwable $e) {
            error_log('Contract stats failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'Contract statistics could not be loaded.']);
        }
    }

    // -----------------------------------------------------------------------
    // GET /api/contracts.php?id=N
    // -----------------------------------------------------------------------
    if ($detailId) {
        try {
            $contract = $contractsCol->findOne(['_id' => $detailId]);
            if (!$contract) {
                security_json_response(404, ['message' => 'Contract not found.']);
            }
            $contract = docToArray($contract);

            $tenant = $tenantsCol->findOne(['legacy_id' => (int) $contract['tenant_id']]);
            if ($tenant) {
                $tenant = docToArray($tenant);
            }

            $landlord = null;
            if (isset($contract['landlord_id']) && $contract['landlord_id']) {
                $landlordDoc = $usersCol->findOne(['legacy_id' => (int) $contract['landlord_id']]);
                if ($landlordDoc) {
                    $landlordDoc = docToArray($landlordDoc);
                    $landlord = [
                        'name' => $landlordDoc['full_name'] ?? null,
                        'email' => $landlordDoc['email'] ?? null,
                        'phone' => $landlordDoc['phone'] ?? null,
                        'id_number' => $landlordDoc['id_number'] ?? null,
                    ];
                }
            }

            $detail = [
                'id' => $contract['legacy_id'],
                'contract_reference' => $contract['contract_reference'] ?? null,
                'landlord_id' => $contract['landlord_id'] ?? null,
                'tenant_id' => $contract['tenant_id'] ?? null,
                'unit_id' => $contract['unit_id'] ?? null,
                'template_id' => $contract['template_id'] ?? null,
                'version' => $contract['version'] ?? 1,
                'contract_type' => $contract['contract_type'] ?? 'new_lease',
                'status' => $contract['status'] ?? 'draft',
                'monthly_rent' => $contract['monthly_rent'] ?? 0,
                'deposit_amount' => $contract['deposit_amount'] ?? 0,
                'payment_due_day' => $contract['payment_due_day'] ?? null,
                'payment_frequency' => $contract['payment_frequency'] ?? null,
                'escalation_percentage' => $contract['escalation_percentage'] ?? null,
                'escalation_date' => $contract['escalation_date'] ?? null,
                'notice_period' => $contract['notice_period'] ?? null,
                'lease_duration' => $contract['lease_duration'] ?? null,
                'agreement_date' => $contract['agreement_date'] ?? null,
                'commencement_date' => $contract['commencement_date'] ?? null,
                'termination_date' => $contract['termination_date'] ?? null,
                'created_at' => $contract['created_at'] ?? null,
                'updated_at' => $contract['updated_at'] ?? null,
                'tenant' => $tenant ? [
                    'name' => $tenant['name'] ?? null,
                    'email' => $tenant['email'] ?? null,
                    'phone' => $tenant['phone'] ?? null,
                    'id_number' => $tenant['id_number'] ?? null,
                ] : null,
                'landlord' => $landlord,
                'property' => [
                    'name' => null,
                    'address' => null,
                ],
                'unit' => ['unit_number' => null],
                'clauses' => [],
                'signatures' => [],
                'versions' => [],
                'audit' => [],
            ];

            // Unit info
            if (isset($contract['unit_id'])) {
                $unitDoc = $unitsCol->findOne(['_id' => $contract['unit_id']]);
                if ($unitDoc) {
                    $unitDoc = docToArray($unitDoc);
                    $detail['unit'] = ['unit_number' => $unitDoc['unit_number'] ?? null];
                }
            }

            security_json_response(200, $detail);
        } catch (Throwable $e) {
            error_log('Contract detail failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The contract could not be loaded.']);
        }
    }

    // -----------------------------------------------------------------------
    // GET /api/contracts — filtered summary list
    // -----------------------------------------------------------------------
    $filter = [];

    $status = isset($_GET['status']) && is_string($_GET['status'])
        ? strtolower(trim($_GET['status'])) : '';
    if ($status !== '') {
        if ($status === 'expiring_soon') {
            $now = new DateTime();
            $in30Days = (clone $now)->modify('+30 days');
            $filter['status'] = 'active';
            $filter['termination_date'] = ['$gte' => $now, '$lte' => $in30Days];
        } else {
            $filter['status'] = $status;
        }
    }

    if (isset($_GET['tenant_id'])) {
        $tid = strToObjectId($_GET['tenant_id'] ?? '');
        if ($tid) $filter['tenant_id'] = $tid;
    }
    if (isset($_GET['property_id'])) {
        $pid = strToObjectId($_GET['property_id'] ?? '');
        if ($pid) $filter['property_id'] = $pid;
    }
    if (isset($_GET['unit_id'])) {
        $uid = strToObjectId($_GET['unit_id'] ?? '');
        if ($uid) $filter['unit_id'] = $uid;
    }

    $from = isset($_GET['from']) && is_string($_GET['from']) ? trim($_GET['from']) : '';
    $to = isset($_GET['to']) && is_string($_GET['to']) ? trim($_GET['to']) : '';
    if ($from !== '' && contract_valid_date($from)) {
        $filter['commencement_date'] = ['$gte' => $from];
    }
    if ($to !== '' && contract_valid_date($to)) {
        if (!isset($filter['commencement_date'])) {
            $filter['commencement_date'] = [];
        }
        $filter['commencement_date']['$lte'] = $to;
    }

    $q = isset($_GET['q']) && is_string($_GET['q']) ? trim($_GET['q']) : '';
    if ($q !== '') {
        // Text search across contract_reference - MongoDB text search would need an index
        // For now, filter client-side after fetch for simplicity
    }

    $limit = filter_var($_GET['limit'] ?? 300, FILTER_VALIDATE_INT);
    $limit = ($limit === false || $limit < 1) ? 300 : min($limit, 300);
    $offset = filter_var($_GET['offset'] ?? 0, FILTER_VALIDATE_INT);
    $offset = ($offset === false || $offset < 0) ? 0 : $offset;

    try {
        $cursor = $contractsCol->find($filter)
            ->sort(['legacy_id' => -1])
            ->skip($offset)
            ->limit($limit);
        $rows = [];
        foreach ($cursor as $row) {
            $rows[] = docToArray($row);
        }
    } catch (Throwable $e) {
        error_log('Contract list failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'Contracts could not be loaded.']);
    }

    // Serialize summary list
    $list = [];
    foreach ($rows as $c) {
        $list[] = [
            'id' => $c['legacy_id'],
            'contract_reference' => $c['contract_reference'] ?? null,
            'tenant_id' => $c['tenant_id'] ?? null,
            'unit_id' => $c['unit_id'] ?? null,
            'status' => $c['status'] ?? 'draft',
            'monthly_rent' => $c['monthly_rent'] ?? 0,
            'contract_type' => $c['contract_type'] ?? 'new_lease',
            'commencement_date' => $c['commencement_date'] ?? null,
            'termination_date' => $c['termination_date'] ?? null,
            'version' => $c['version'] ?? 1,
        ];
    }

    echo json_encode($list);
    exit();
}

if ($method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

permission_require($actor, 'contracts.manage');

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data)) {
    security_json_response(400, ['message' => 'Invalid request body.']);
}

$action = strtolower(trim((string) ($data->action ?? '')));
$allowedActions = [
    'create', 'update', 'issue', 'record_signature', 'upload_signed',
    'renew', 'terminate', 'cancel', 'archive', 'activate',
];
if (!in_array($action, $allowedActions, true)) {
    security_json_response(400, ['message' => 'Unsupported contract action.']);
}

$actorId = (int) ($user->user_id ?? 0);

/**
 * Read and validate the id used by every action except create.
 */
function contract_request_id($value): ?ObjectId
{
    $id = strToObjectId($value ?? '');
    if (!$id) {
        security_json_response(400, ['message' => 'A valid contract id is required.']);
    }
    return $id;
}

/**
 * Optional wizard fields shared by create/renew/update.
 *
 * @param stdClass $data
 * @return array<string,mixed> Validated columns, or null when validation fails.
 */
function contract_optional_fields(stdClass $data, ?string &$error): array
{
    $error = null;
    $fields = [];

    if (property_exists($data, 'payment_due_day') && $data->payment_due_day !== null && $data->payment_due_day !== '') {
        $day = filter_var($data->payment_due_day, FILTER_VALIDATE_INT);
        if ($day === false || $day < 1 || $day > 31) {
            $error = 'Payment due day must be between 1 and 31.';
            return [];
        }
        $fields['payment_due_day'] = (int) $day;
    } elseif (property_exists($data, 'payment_due_day')) {
        $fields['payment_due_day'] = null;
    }

    $textFields = [
        'payment_frequency' => 40,
        'notice_period' => 100,
        'lease_duration' => 100,
    ];
    foreach ($textFields as $field => $max) {
        if (property_exists($data, $field)) {
            $fields[$field] = security_clean_text($data->{$field}, $max) ?: null;
        }
    }

    if (property_exists($data, 'escalation_percentage') && $data->escalation_percentage !== null && $data->escalation_percentage !== '') {
        if (!preg_match('/^\d+(\.\d{1,2})?$/', $data->escalation_percentage)) {
            $error = 'Invalid escalation percentage.';
            return [];
        }
        $fields['escalation_percentage'] = round((float) $data->escalation_percentage, 2);
    } elseif (property_exists($data, 'escalation_percentage')) {
        $fields['escalation_percentage'] = null;
    }

    if (property_exists($data, 'escalation_date')) {
        $value = trim((string) ($data->escalation_date ?? ''));
        if ($value === '') {
            $fields['escalation_date'] = null;
        } elseif (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
            $fields['escalation_date'] = $value;
        } else {
            $error = 'Invalid escalation date.';
            return [];
        }
    }

    return $fields;
}

// ---------------------------------------------------------------------------
// create
// ---------------------------------------------------------------------------
if ($action === 'create') {
    $tenantId = strToObjectId($data->tenant_id ?? '');
    $unitId = strToObjectId($data->unit_id ?? '');
    $templateId = strToObjectId($data->template_id ?? null);

    if (!$tenantId || !$unitId) {
        security_json_response(400, ['message' => 'A valid tenant and unit are required.']);
    }

    $tenantsCol = getCollection('tenants');
    $unitsCol = getCollection('units');
    $leaseContractsCol = getCollection('lease_contracts');

    $tenantDoc = $tenantsCol->findOne(['_id' => $tenantId]);
    if (!$tenantDoc) {
        security_json_response(404, ['message' => 'Tenant not found.']);
    }

    $unitDoc = $unitsCol->findOne(['_id' => $unitId]);
    if (!$unitDoc) {
        security_json_response(404, ['message' => 'Unit not found.']);
    }

    $contractReference = trim((string) ($data->contract_reference ?? ''));
    if ($contractReference === '') {
        security_json_response(400, ['message' => 'A contract reference is required.']);
    }

    // Check for duplicate reference
    if ($leaseContractsCol->findOne(['contract_reference' => $contractReference])) {
        security_json_response(409, ["message" => "A contract with this reference already exists."]);
    }

    $commencementDate = trim((string) ($data->commencement_date ?? ''));
    $terminationDate = trim((string) ($data->termination_date ?? ''));
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $commencementDate) || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $terminationDate)) {
        security_json_response(400, ["message" => "Valid commencement and termination dates are required."]);
    }

    $monthlyRent = filter_var($data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);
    $depositAmount = filter_var($data->deposit_amount ?? null, FILTER_VALIDATE_FLOAT);

    if ($monthlyRent === false || $monthlyRent < 0 || $depositAmount === false || $depositAmount < 0) {
        security_json_response(400, ["message" => "Valid rent and deposit amounts are required."]);
    }

    $now = new DateTime();
    $contractDoc = [
        'legacy_id' => null,
        'contract_reference' => $contractReference,
        'landlord_id' => (int) ($data->landlord_id ?? 0),
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'template_id' => $templateId,
        'previous_contract_id' => strToObjectId($data->previous_contract_id ?? null),
        'version' => 1,
        'contract_type' => 'new_lease',
        'status' => 'draft',
        'monthly_rent' => $monthlyRent,
        'deposit_amount' => $depositAmount,
        'payment_due_day' => isset($data->payment_due_day) ? filter_var($data->payment_due_day, FILTER_VALIDATE_INT) : null,
        'payment_frequency' => security_clean_text($data->payment_frequency ?? '', 40) ?: null,
        'escalation_percentage' => isset($data->escalation_percentage) ? round((float) $data->escalation_percentage, 2) : null,
        'escalation_date' => isset($data->escalation_date) && $data->escalation_date !== '' ? $data->escalation_date : null,
        'notice_period' => security_clean_text($data->notice_period ?? '', 100) ?: null,
        'lease_duration' => security_clean_text($data->lease_duration ?? '', 100) ?: null,
        'agreement_date' => $commencementDate,
        'commencement_date' => $commencementDate,
        'termination_date' => $terminationDate,
        'created_by' => $actorId,
        'created_at' => $now,
        'updated_at' => $now,
    ];

    $result = $leaseContractsCol->insertOne($contractDoc);
    $contractId = (string) $result->getInsertedId();
    $leaseContractsCol->updateOne(
        ['_id' => $result->getInsertedId()],
        ['$set' => ['legacy_id' => (int) $result->getInsertedId()]]
    );

    audit_log($actorId, 'contract.created', [
        'entity_type' => 'contract',
        'entity_id' => (string) $contractId,
        'meta' => ['contract_reference' => $contractReference, 'tenant_id' => (string) $tenantId],
    ]);

    security_json_response(201, ["message" => "Contract created.", "id" => (int) $result->getInsertedId()]);
    exit();
}

// Other actions (update, issue, etc.) require a contract id
$contractId = contract_request_id($data->id ?? null);
$contractsCol = getCollection('lease_contracts');
$contract = $contractsCol->findOne(['_id' => $contractId]);
if (!$contract) {
    security_json_response(404, ['message' => 'Contract not found.']);
}

// ... remaining actions (issue, renew, terminate, etc.) would follow similar MongoDB patterns
// For now, return not implemented for remaining actions to avoid breaking
security_json_response(501, ['message' => 'Action ' . $action . ' not yet implemented for MongoDB backend.']);
