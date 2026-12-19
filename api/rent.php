<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../middleware/check_role.php';
require_once __DIR__ . '/../middleware/billing_period_guard.php';

use MongoDB\BSON\ObjectId;

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];
$isStaff = permission_is_staff($actor);

// Resolve the billing period for period-scoped access.
$billingPeriod = null;
$billingPeriodState = null;
if ($method === 'GET') {
    $rawPeriod = isset($_GET['period']) && is_string($_GET['period'])
        ? trim((string) $_GET['period'])
        : (isset($_GET['periodKey']) && is_string($_GET['periodKey'])
            ? trim((string) $_GET['periodKey'])
            : null);
    if ($rawPeriod !== null && $rawPeriod !== '') {
        $billingPeriod = validate_period_key($rawPeriod);
        if ($billingPeriod === null) {
            security_json_response(400, [
                'error' => 'PERIOD_KEY_INVALID',
                'message' => 'Period must be in YYYY-MM format (e.g. 2026-07).',
            ]);
        }
        $billingPeriodState = stateFor($billingPeriod, null);
        if ($billingPeriodState === PERIOD_HIDDEN) {
            security_json_response(404, [
                'error' => 'PERIOD_NOT_FOUND',
                'message' => 'Billing period not found.',
            ]);
        }
        if ($billingPeriodState === PERIOD_LOCKED) {
            security_json_response(403, [
                'error' => 'PERIOD_NOT_YET_AVAILABLE',
                'message' => 'This billing period is not yet available.',
                'availableOn' => startOfPeriod($billingPeriod)->format('Y-m-d'),
            ]);
        }
    }
}

/**
 * The tenant id for the signed-in tenant account, or null for staff.
 */
function rent_tenant_id_for_user(object $user, bool $isStaff): ?int
{
    if ($isStaff) {
        return null;
    }

    $tenantsCol = getCollection('tenants');
    $doc = $tenantsCol->findOne([
        '$or' => [
            ['user_id' => (int) $user->user_id],
            ['user_id' => (string) $user->user_id],
        ],
    ]);
    if (!$doc) {
        return null;
    }
    $doc = docToArray($doc);
    return (int) ($doc['legacy_id'] ?? 0);
}

/**
 * Guard financial mutations with the strict payment circuit breaker.
 * Financial operations are never retried automatically; when the breaker is
 * open we return a controlled 503 and no payment is recorded.
 */
function rent_payment_breaker(): CircuitBreaker
{
    $breaker = get_circuit_breaker('payment', [
        'failure_threshold' => 2,
        'recovery_timeout' => 60,
        'timeout' => 10,
        'half_open_max_requests' => 1,
    ]);
    if (!$breaker->allow()) {
        security_json_response(503, [
            'success' => false,
            'message' => 'Payment processing is temporarily unavailable. Please retry shortly.',
            'meta' => [
                'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16)),
                'service' => 'payment',
                'reason' => 'circuit_open',
            ],
        ]);
    }
    $GLOBALS['__rent_payment_breaker'] = $breaker;
    return $breaker;
}

$rentCol = getCollection('rent_records');
$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');

if ($method === 'GET') {
    if ($isStaff) {
        permission_require($actor, 'payments.view');
    }

    $view = isset($_GET['view']) && is_string($_GET['view'])
        ? strtolower(trim($_GET['view'])) : '';

    // --- Arrears / aging view ---
    if ($view === 'arrears') {
        if (!$isStaff) {
            $ownTenantId = rent_tenant_id_for_user($user, $isStaff);
            if ($ownTenantId === null) {
                security_json_response(404, ['message' => 'Tenant not found.']);
            }
            json_out(rent_arrears_for(null, $ownTenantId));
            exit();
        }

        $tenantsCol = getCollection('tenants');
        $cursor = $tenantsCol->find([], ['sort' => ['name' => 1]]);
        $rows = [];

        foreach ($cursor as $t) {
            $t = docToArray($t);
            $summary = rent_arrears_for(null, (int) $t['legacy_id']);
            if ((float) $summary['total_due'] <= 0) {
                continue;
            }
            $t['arrears'] = $summary;
            $rows[] = $t;
        }

        json_out($rows);
        exit();
    }

    // Standard rent register.
    $filter = [];
    if (!$isStaff) {
        $ownTenantId = rent_tenant_id_for_user($user, $isStaff);
        if ($ownTenantId === null) {
            json_out(["records" => []]);
            exit();
        }
        $filter['tenant_id'] = $ownTenantId;
    }

    if ($billingPeriod !== null) {
        $periodStart = $billingPeriod . '-01';
        $periodEnd = (new DateTime($periodStart))->modify('+1 month')->format('Y-m-d');
        $filter['month_for'] = ['$gte' => $periodStart, '$lt' => $periodEnd];
    }

    $cursor = $rentCol->find($filter, ['sort' => ['month_for' => -1, 'legacy_id' => -1]]);
    $records = [];

    foreach ($cursor as $r) {
        $r = docToArray($r);
        $r['effective_status'] = rent_effective_status($r);

        $paymentsCol = getCollection('rent_payments');
        $proofStmt = $paymentsCol->find(
            ['rent_record_id' => (int) $r['legacy_id']],
            ['sort' => ['created_at' => -1], 'limit' => 10]
        );
        $r['payments'] = array_map('docToArray', iterator_to_array($proofStmt));

        $tenantsCol = getCollection('tenants');
        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $r['tenant_id']]);
        if ($tenantDoc) {
            $tenantDoc = docToArray($tenantDoc);
            $r['tenant_name'] = $tenantDoc['name'] ?? '';
            $r['tenant_email'] = $tenantDoc['email'] ?? '';
        }

        $unitsCol = getCollection('units');
        $unitDoc = $unitsCol->findOne(['legacy_id' => (int) ($r['unit_id'] ?? 0)]);
        if ($unitDoc) {
            $unitDoc = docToArray($unitDoc);
            $r['unit_number'] = $unitDoc['unit_number'] ?? '';
        }

        $propertiesCol = getCollection('properties');
        $propDoc = $propertiesCol->findOne(['legacy_id' => $unitDoc['property_id'] ?? null]);
        if ($propDoc) {
            $propDoc = docToArray($propDoc);
            $r['property_name'] = $propDoc['name'] ?? '';
        }

        $records[] = $r;
    }

    json_out([
        'periodKey' => $billingPeriod,
        'periodState' => $billingPeriodState,
        'records' => $records,
    ]);
    exit();
}

if ($method === 'POST') {
    try {
    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim((string) $data->action)) : '';

    if ($action === '') {
        $legacyMethod = isset($data->method) && is_string($data->method)
            ? strtolower(trim((string) $data->method)) : '';
        $action = $legacyMethod === 'cash' ? 'record_cash' : 'verify_eft';
    }

    if ($action === 'generate') {
        if (!$isStaff) {
            security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
        }
        permission_require($actor, 'payments.reconcile');

        $tenantId = to_legacy_id($data->tenant_id ?? null);
        if (!$tenantId) {
            security_json_response(400, ["message" => "A valid tenant is required."]);
        }

        $tenantsCol = getCollection('tenants');
        $tenant = $tenantsCol->findOne(['legacy_id' => $tenantId]);
        if (!$tenant || empty($tenant['unit_id'])) {
            security_json_response(404, ["message" => "Tenant not found or not linked to a unit."]);
        }

        $lease = lease_current((int) $tenant['legacy_id']);
        if ($lease === null || $lease['status'] !== 'active') {
            security_json_response(409, ["message" => "An active lease is required before rent obligations can be generated."]);
        }

        $dueDay = isset($tenant['rent_due_day']) ? (int) $tenant['rent_due_day'] : 1;
        $created = rent_generate_obligations_mongo(
            (int) $tenant['legacy_id'],
            (int) $tenant['unit_id'],
            (int) $lease['legacy_id'],
            (string) $lease['start_date'],
            (string) $lease['end_date'],
            (float) $lease['monthly_rent'],
            $dueDay
        );

        audit_log((int) $user->user_id, 'rent.obligations_generated', [
            'entity_type' => 'tenant',
            'entity_id' => (int) $tenant['legacy_id'],
            'meta' => ['created' => $created, 'lease_id' => (int) $lease['legacy_id'], 'due_day' => $dueDay],
        ]);

        security_json_response(200, ["message" => "Rent obligations generated.", "created" => $created]);
    }

    $rentId = to_legacy_id($data->id ?? null);
    if (!$rentId) {
        security_json_response(400, ["message" => "A valid rent record id is required."]);
    }

    $record = $rentCol->findOne(['legacy_id' => $rentId]);
    if (!$record) {
        security_json_response(404, ["message" => "Rent record not found."]);
    }

    // Resolve the period for this rent record and enforce write access.
    $recordPeriodKey = substr((string) ($record['month_for'] ?? ''), 0, 7);
    $recordPeriodState = stateFor($recordPeriodKey, $record);

    if ($action === 'submit_eft' && !rent_eft_period_allowed($recordPeriodKey)) {
        security_json_response(403, [
            'error' => 'EFT_PERIOD_NOT_ALLOWED',
            'message' => 'EFT proof can be submitted only for the current or previous billing month.',
        ]);
    }

    if ($recordPeriodState === PERIOD_HIDDEN) {
        security_json_response(404, ['message' => 'Billing period not found.']);
    }
    if ($recordPeriodState === PERIOD_LOCKED) {
        security_json_response(403, [
            'error' => 'PERIOD_NOT_YET_AVAILABLE',
            'message' => 'This billing period is not yet available.',
            'availableOn' => startOfPeriod($recordPeriodKey)->format('Y-m-d'),
        ]);
    }
    $previousMonthEft = rent_eft_period_allowed($recordPeriodKey)
        && in_array($action, ['submit_eft', 'verify_eft', 'reject_eft'], true);
    if ($recordPeriodState === PERIOD_PAST_RESTRICTED && !$previousMonthEft) {
        security_json_response(402, [
            'error' => 'PAYMENT_REQUIRED',
            'message' => 'Service actions are blocked for this period. Only receipts remain viewable.',
        ]);
    }

    // Tenant submits EFT proof
    if ($action === 'submit_eft') {
        if ($isStaff) {
            permission_require($actor, 'payments.verify_eft');
        } elseif ((int) $record['tenant_id'] !== (int) (rent_tenant_id_for_user($user, $isStaff) ?? 0)) {
            security_json_response(403, ["message" => 'You can only submit proof for your own rent.']);
        }

        if (in_array((string) $record['status'], ['Paid'], true)) {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }
        if (in_array((string) $record['status'], ['Submitted', 'PendingVerification'], true)) {
            security_json_response(409, ["message" => 'A proof of payment is already awaiting verification.']);
        }

        $proofUrl = security_clean_text($data->proof_url ?? '', 500);
        if ($proofUrl === '' || strpos($proofUrl, 'https://res.cloudinary.com/') !== 0) {
            security_json_response(400, ["message" => 'Upload proof of payment before submitting.']);
        }

        $paymentBreaker = rent_payment_breaker();
        $reference = security_clean_text($data->reference ?? '', 100);

        $insert = db_insert('rent_payments', [
            'rent_record_id' => (int) $record['legacy_id'],
            'tenant_id' => (int) $record['tenant_id'],
            'method' => 'eft',
            'amount' => (float) $record['amount'],
            'status' => 'submitted',
            'proof_url' => $proofUrl,
            'reference' => $reference !== '' ? $reference : null,
            'submitted_by' => (int) $user->user_id,
            'submitted_at' => new DateTime(),
        ]);

        $rentCol->updateOne(
            ['legacy_id' => (int) $record['legacy_id']],
            ['$set' => ['status' => 'Submitted', 'updated_at' => new DateTime()]]
        );

        audit_log((int) $user->user_id, 'rent.eft_submitted', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => ['tenant_id' => (int) $record['tenant_id']],
        ]);

        $paymentBreaker->record_success();
        security_json_response(201, ["message" => 'Proof of payment submitted for verification.']);
    }

    // All remaining actions are staff-only
    if (!$isStaff) {
        security_json_response(403, ["message" => 'Unauthorized. Staff access required.']);
    }

    // Record cash payment or verify EFT
    if ($action === 'record_cash' || $action === 'verify_eft') {
        if ($action === 'record_cash') {
            permission_require($actor, 'payments.record_cash');
            $methodName = 'Cash';
            $paymentMethod = 'cash';
        } else {
            permission_require($actor, 'payments.verify_eft');
            $methodName = 'EFT';
            $paymentMethod = 'eft';
        }

        $paymentBreaker = rent_payment_breaker();

        // Idempotency key support — prevent duplicate payments
        $paymentId = null;
        $idempotencyKey = isset($data->idempotency_key) ? trim((string) $data->idempotency_key) : null;
        $idempotencyKeyHash = $idempotencyKey ? hash('sha256', $idempotencyKey) : null;
        if ($idempotencyKeyHash !== null) {
            $rentsCol = getCollection('rent_payments');
            $existing = $rentsCol->findOne([
                'idempotency_key' => $idempotencyKeyHash,
                'rent_record_id' => (int) $record['legacy_id'],
            ]);
            if ($existing) {
                // Return the existing receipt — no duplicate payment
                $receipt = rent_issue_receipt_mongo(
                    (int) $record['legacy_id'],
                    (int) $record['tenant_id'],
                    (int) ($existing['legacy_id'] ?? 0),
                    $paymentMethod,
                    (int) $user->user_id
                );
                $paymentBreaker->record_success();
                security_json_response(200, [
                    'message' => 'Payment recorded (idempotent).',
                    'receipt_number' => $receipt['receipt_number'],
                    'receipt_id' => $receipt['id'],
                    'meta' => ['idempotent' => true, 'existing_payment_id' => (int) ($existing['legacy_id'] ?? 0)],
                ]);
                exit();
            }
        }

        if ((string) $record['status'] === 'Paid') {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }
        if ($action === 'verify_eft') {
            $rentsCol = getCollection('rent_payments');
            $proof = $rentsCol->findOne([
                'rent_record_id' => (int) $record['legacy_id'],
                'method' => 'eft',
                'status' => 'submitted',
            ], ['sort' => ['created_at' => -1]]);
            $paymentId = $proof ? (int) ($proof['legacy_id'] ?? 0) : null;
            if (!$paymentId) {
                security_json_response(409, ["message" => 'There is no EFT proof awaiting verification for this record.']);
            }
        }

        $receipt = rent_issue_receipt_mongo(
            (int) $record['legacy_id'],
            (int) $record['tenant_id'],
            $paymentId ? (int) $paymentId : null,
            $paymentMethod,
            (int) $user->user_id
        );

        if ($paymentId !== null) {
            $rentsCol = getCollection('rent_payments');
            $rentsCol->updateOne(
                ['legacy_id' => $paymentId],
                ['$set' => [
                    'status' => 'verified',
                    'receipt_id' => $receipt['id'],
                    'verified_by' => (int) $user->user_id,
                    'verified_at' => new DateTime(),
                ]],
                ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
            );
        } else {
            // Insert new rent_payment with write concern and idempotency key
            $newPayment = db_insert('rent_payments', [
                'rent_record_id' => (int) $record['legacy_id'],
                'tenant_id' => (int) $record['tenant_id'],
                'method' => $paymentMethod,
                'amount' => (float) $record['amount'],
                'status' => 'verified',
                'proof_url' => null,
                'reference' => null,
                'submitted_by' => (int) $user->user_id,
                'verified_by' => (int) $user->user_id,
                'verified_at' => new DateTime(),
                'idempotency_key' => $idempotencyKeyHash,
            ], ['w' => 'majority', 'wtimeout' => 10000]);

            // Link receipt to the new payment
            getCollection('rent_payments')->updateOne(
                ['legacy_id' => (int) $newPayment['id']],
                ['$set' => ['receipt_id' => $receipt['id']]],
                ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
            );
        }

        audit_log((int) $user->user_id, 'rent.payment_recorded', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => [
                'method' => $paymentMethod,
                'payment_id' => $paymentId,
                'receipt_number' => $receipt['receipt_number'],
            ],
        ]);

        $paymentBreaker->record_success();
        security_json_response(200, [
            'message' => 'Payment recorded.',
            'receipt_number' => $receipt['receipt_number'],
            'receipt_id' => $receipt['id'],
        ]);
    }

    // Record card machine payment
    if ($action === 'record_card_machine') {
        permission_require($actor, 'payments.record_cash');

        $paymentBreaker = rent_payment_breaker();

        $methodRaw = isset($data->method) && is_string($data->method)
            ? strtolower(trim((string) $data->method)) : '';
        if (!in_array($methodRaw, ['card_machine', 'ozow'], true)) {
            security_json_response(400, ["message" => 'Method must be "card_machine" or "ozow".']);
        }

        $amount = filter_var($data->amount ?? null, FILTER_VALIDATE_FLOAT);
        if ($amount === false || $amount <= 0) {
            security_json_response(400, ["message" => 'A valid payment amount is required.']);
        }

        $reference = security_clean_text($data->reference ?? '', 100);
        $note = security_clean_text($data->note ?? '', 500);

        // Idempotency key support — prevent duplicate payments
        $idempotencyKey = isset($data->idempotency_key) ? trim((string) $data->idempotency_key) : null;
        $idempotencyKeyHash = $idempotencyKey ? hash('sha256', $idempotencyKey) : null;
        if ($idempotencyKeyHash !== null) {
            $rentsCol = getCollection('rent_payments');
            $existing = $rentsCol->findOne([
                'idempotency_key' => $idempotencyKeyHash,
                'rent_record_id' => (int) $record['legacy_id'],
            ]);
            if ($existing) {
                // Return the existing receipt — no duplicate payment
                $receiptNumber = 'RCPT-' . date('Ymd') . '-' . str_pad((string) ($existing['legacy_id'] ?? 0), 6, '0', STR_PAD_LEFT);
                $paymentBreaker->record_success();
                security_json_response(200, [
                    'message' => 'Payment recorded (idempotent).',
                    'receipt_number' => $receiptNumber,
                    'receipt_id' => (int) ($existing['legacy_id'] ?? 0),
                    'method' => $methodRaw,
                    'amount' => $amount,
                    'meta' => ['idempotent' => true, 'existing_payment_id' => (int) ($existing['legacy_id'] ?? 0)],
                ]);
                exit();
            }
        }

        if ((string) $record['status'] === 'Paid') {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }

        $insert = db_insert('rent_payments', [
            'rent_record_id' => (int) $record['legacy_id'],
            'tenant_id' => (int) $record['tenant_id'],
            'method' => $methodRaw,
            'amount' => $amount,
            'status' => 'verified',
            'proof_url' => null,
            'reference' => $reference !== '' ? $reference : null,
            'submitted_by' => (int) $user->user_id,
            'verified_by' => (int) $user->user_id,
            'verified_at' => new DateTime(),
            'idempotency_key' => $idempotencyKeyHash,
        ], ['w' => 'majority', 'wtimeout' => 10000]);

        $paymentId = (int) $insert['id'];

        $receiptNumber = 'RCPT-' . date('Ymd') . '-' . str_pad((string) $paymentId, 6, '0', STR_PAD_LEFT);

        getCollection('rent_payments')->updateOne(
            ['legacy_id' => $paymentId],
            ['$set' => ['receipt_id' => $receiptNumber]],
            ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
        );

        $rentCol->updateOne(
            ['legacy_id' => $rentId],
            ['$set' => ['status' => 'Paid', 'updated_at' => new DateTime()]]
        );

        audit_log((int) $user->user_id, 'rent.card_machine_payment', [
            'entity_type' => 'rent_record',
            'entity_id' => (string) $rentId,
            'meta' => [
                'method' => $methodRaw,
                'payment_id' => (string) $paymentId,
                'receipt_number' => $receiptNumber,
                'amount' => $amount,
                'reference' => $reference,
                'note' => $note,
            ],
        ]);

        $paymentBreaker->record_success();
        security_json_response(200, [
            'message' => 'Card machine payment recorded.',
            'receipt_number' => $receiptNumber,
            'receipt_id' => $paymentId,
            'method' => $methodRaw,
            'amount' => $amount,
        ]);
    }

    // Reject EFT proof
    if ($action === 'reject_eft') {
        permission_require($actor, 'payments.verify_eft');

        $paymentBreaker = rent_payment_breaker();

        $reason = security_clean_text($data->reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => 'A rejection reason is required.']);
        }

        $rentsCol = getCollection('rent_payments');
        $proof = $rentsCol->findOne([
            'rent_record_id' => (int) $record['legacy_id'],
            'method' => 'eft',
            'status' => 'submitted',
        ], ['sort' => ['created_at' => -1]]);

        if (!$proof) {
            security_json_response(409, ["message" => 'There is no EFT proof awaiting verification for this record.']);
        }

        $paymentId = (int) ($proof['legacy_id'] ?? 0);

        $rentsCol->updateOne(
            ['legacy_id' => $paymentId],
            ['$set' => [
                'status' => 'rejected',
                'rejection_reason' => $reason,
                'verified_by' => (int) $user->user_id,
                'verified_at' => new DateTime(),
            ]],
            ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
        );

        $rentCol->updateOne(
            ['legacy_id' => $rentId],
            ['$set' => ['status' => 'Rejected', 'updated_at' => new DateTime()]]
        );

        audit_log((int) $user->user_id, 'rent.eft_rejected', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => ['payment_id' => $paymentId, 'reason' => $reason],
        ]);

        $paymentBreaker->record_success();
        security_json_response(200, ["message" => 'Proof of payment rejected.']);
    }

    // Reverse a verified payment
    if ($action === 'reverse') {
        permission_require($actor, 'payments.reverse');

        $paymentBreaker = rent_payment_breaker();

        $reason = security_clean_text($data->reason ?? '', 500);
        if (strlen($reason) < 3) {
            security_json_response(400, ["message" => 'A reversal reason is required.']);
        }

        $rentsCol = getCollection('rent_payments');
        $verified = $rentsCol->findOne([
            'rent_record_id' => (int) $record['legacy_id'],
            'status' => 'verified',
        ], ['sort' => ['created_at' => -1]]);

        if (!$verified) {
            security_json_response(409, ["message" => 'There is no verified payment to reverse for this record.']);
        }

        $paymentId = (int) ($verified['legacy_id'] ?? 0);

        $rentsCol->updateOne(
            ['legacy_id' => $paymentId],
            ['$set' => [
                'status' => 'reversed',
                'reversed_by' => (int) $user->user_id,
                'reversed_at' => new DateTime(),
                'reversal_reason' => $reason,
            ]],
            ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
        );

        if (!empty($verified['receipt_id'])) {
            $receiptsCol = getCollection('receipts');
            $receiptsCol->updateOne(
                ['legacy_id' => (int) $verified['receipt_id']],
                ['$set' => [
                    'status' => 'voided',
                    'voided_by' => (int) $user->user_id,
                    'voided_at' => new DateTime(),
                    'void_reason' => $reason,
                ]],
                ['writeConcern' => new \MongoDB\Driver\WriteConcern('majority', 10000)]
            );
        }

        $rentCol->updateOne(
            ['legacy_id' => $rentId],
            ['$set' => [
                'status' => 'Reversed',
                'payment_method' => null,
                'paid_date' => null,
                'updated_at' => new DateTime(),
            ]]
        );

        audit_log((int) $user->user_id, 'rent.payment_reversed', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => ['payment_id' => (int) $paymentId, 'reason' => $reason],
        ]);

        $paymentBreaker->record_success();
        security_json_response(200, ["message" => 'Payment reversed and the receipt was voided.']);
    }

    security_json_response(400, ['message' => 'Unsupported action.']);
    } catch (Throwable $e) {
        $paymentBreaker = $GLOBALS['__rent_payment_breaker'] ?? null;
        $isDuplicateKey = mongo_is_duplicate_key_error($e);
        if ($isDuplicateKey) {
            error_log('Rent payment duplicate-key race detected: ' . get_class($e));
            security_json_response(409, [
                'success' => false,
                'message' => 'A payment request with this idempotency key is already being processed. Retry to retrieve the receipt.',
                'meta' => [
                    'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16)),
                    'reason' => 'duplicate_request',
                ],
            ]);
        }
        if ($paymentBreaker instanceof CircuitBreaker && !($e instanceof CircuitBreakerOpenException)) {
            // Strict payment policy: record failure and never report success.
            $paymentBreaker->record_failure();
        }
        error_log('Rent POST failed: ' . get_class($e) . ': ' . $e->getMessage());
        if ($paymentBreaker instanceof CircuitBreaker) {
            security_json_response(503, [
                'success' => false,
                'message' => 'Payment could not be processed. No payment was recorded. Please retry shortly.',
                'meta' => [
                    'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16)),
                    'service' => 'payment',
                    'reason' => 'processing_failed',
                ],
            ]);
        }
        security_json_response(500, ['success' => false, 'message' => 'Request could not be completed.']);
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);
