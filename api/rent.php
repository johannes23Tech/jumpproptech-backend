<?php
require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/rent.php';
require_once '../config/leases.php';
require_once '../middleware/check_role.php';
require_once '../middleware/billing_period_guard.php';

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
    $doc = $tenantsCol->findOne(['user_id' => (string) $user->user_id]);
    if (!$doc) {
        return null;
    }
    $doc = docToArray($doc);
    return (int) ($doc['legacy_id'] ?? 0);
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
            $tenantsCol = getCollection('tenants');
            $tenant = $tenantsCol->findOne(['user_id' => (string) $user->user_id]);
            if (!$tenant) {
                security_json_response(404, ['message' => 'Tenant not found.']);
            }
            $tenant = docToArray($tenant);
            $summary = deposit_summary((int) $tenant['legacy_id']);
            echo json_encode($summary);
            exit();
        }

        $tenantsCol = getCollection('tenants');
        $cursor = $tenantsCol->find([], ['sort' => ['name' => 1]]);
        $rows = [];

        foreach ($cursor as $t) {
            $t = docToArray($t);
            $summary = deposit_summary((int) $t['legacy_id']);
            if ((float) $summary['total_due'] <= 0) {
                continue;
            }
            $t['arrears'] = $summary;
            $rows[] = $t;
        }

        echo json_encode($rows);
        exit();
    }

    // Standard rent register.
    $filter = [];
    if (!$isStaff) {
        $filter['tenant_id'] = strToObjectId($user->user_id ?? '');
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
        $unitDoc = $unitsCol->findOne(['_id' => $r['unit_id']]);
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

    echo json_encode([
        'periodKey' => $billingPeriod,
        'periodState' => $billingPeriodState,
        'records' => $records,
    ]);
    exit();
}

if ($method === 'POST') {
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

        $tenantId = strToObjectId($data->tenant_id ?? '');
        if (!$tenantId) {
            security_json_response(400, ["message" => "A valid tenant is required."]);
        }

        $tenantsCol = getCollection('tenants');
        $tenant = $tenantsCol->findOne(['_id' => $tenantId]);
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

    $rentId = strToObjectId($data->id ?? '');
    if (!$rentId) {
        security_json_response(400, ["message" => "A valid rent record id is required."]);
    }

    $record = $rentCol->findOne(['_id' => $rentId]);
    if (!$record) {
        security_json_response(404, ["message" => "Rent record not found."]);
    }

    // Resolve the period for this rent record and enforce write access.
    $recordPeriodKey = $record['month_for'] ?? '';
    $recordPeriodState = stateFor($recordPeriodKey, $record);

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
    if ($recordPeriodState === PERIOD_PAST_RESTRICTED) {
        security_json_response(402, [
            'error' => 'PAYMENT_REQUIRED',
            'message' => 'Service actions are blocked for this period. Only receipts remain viewable.',
        ]);
    }

    // Tenant submits EFT proof
    if ($action === 'submit_eft') {
        if ($isStaff) {
            permission_require($actor, 'payments.verify_eft');
        } elseif ((int) $record['tenant_id'] !== (int) $user->user_id) {
            security_json_response(403, ["message" => 'You can only submit proof for your own rent.']);
        }

        if (in_array((string) $record['status'], ['Paid'], true)) {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }
        if (in_array((string) $record['status'], ['Submitted', 'PendingVerification'], true)) {
            security_json_response(409, ["message" => 'A proof of payment is already awaiting verification.']);
        }

        $proofUrl = security_clean_text($data->proof_url ?? '', 500);
        if ($proofUrl === null) {
            security_json_response(400, ["message" => 'Upload proof of payment before submitting.']);
        }

        $reference = security_clean_text($data->reference ?? '', 100);

        $rentsCol = getCollection('rent_payments');
        $result = $rentsCol->insertOne([
            'legacy_id' => null,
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

        $rentsCol->updateOne(
            ['_id' => $result->getInsertedId()],
            ['$set' => ['legacy_id' => (int) $result->getInsertedId()]]
        ]);

        $rentCol->updateOne(
            ['_id' => $rentId],
            ['$set' => ['status' => 'Submitted', 'updated_at' => new DateTime()]]
        ]);

        audit_log((int) $user->user_id, 'rent.eft_submitted', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => ['tenant_id' => (int) $record['tenant_id']],
        ]);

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

            $rentsCol = getCollection('rent_payments');
            $proof = $rentsCol->findOne([
                'rent_record_id' => (int) $record['legacy_id'],
                'method' => 'eft',
                'status' => 'submitted',
            ], ['sort' => ['created_at' => -1]]);
            $paymentId = $proof ? (string) $proof->getInsertedId() : null;
        }

        if ((string) $record['status'] === 'Paid') {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }
        if ($action === 'verify_eft' && !$paymentId) {
            security_json_response(409, ["message" => 'There is no EFT proof awaiting verification for this record.']);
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
                ['_id' => new ObjectId($paymentId)],
                ['$set' => ['receipt_id' => $receipt['id']]]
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

        security_json_response(200, [
            'message' => 'Payment recorded.',
            'receipt_number' => $receipt['receipt_number'],
            'receipt_id' => $receipt['id'],
        ]);
    }

    // Record card machine payment
    if ($action === 'record_card_machine') {
        permission_require($actor, 'payments.record_cash');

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

        if ((string) $record['status'] === 'Paid') {
            security_json_response(409, ["message" => 'This rent record has already been paid.']);
        }

        $rentsCol = getCollection('rent_payments');
        $result = $rentsCol->insertOne([
            'legacy_id' => null,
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
        ]);

        $paymentId = (string) $result->getInsertedId();
        $rentsCol->updateOne(
            ['_id' => $result->getInsertedId()],
            ['$set' => ['legacy_id' => (int) $result->getInsertedId()]]
        ]);

        $receiptNumber = 'RCPT-' . date('Ymd') . '-' . str_pad((string) $paymentId, 6, '0', STR_PAD_LEFT);

        $rentsCol->updateOne(
            ['_id' => new ObjectId($paymentId)],
            ['$set' => ['receipt_id' => $receiptNumber]]
        );

        $rentCol->updateOne(
            ['_id' => $rentId],
            ['$set' => ['status' => 'Paid', 'updated_at' => new DateTime()]]
        ]);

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

        security_json_response(200, [
            'message' => 'Card machine payment recorded.',
            'receipt_number' => $receiptNumber,
            'receipt_id' => (string) $paymentId,
            'method' => $methodRaw,
            'amount' => $amount,
        ]);
    }

    // Reject EFT proof
    if ($action === 'reject_eft') {
        permission_require($actor, 'payments.verify_eft');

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

        $paymentId = (string) $proof->getInsertedId();

        $rentsCol->updateOne(
            ['_id' => new ObjectId($paymentId)],
            ['$set' => [
                'status' => 'rejected',
                'rejection_reason' => $reason,
                'verified_by' => (int) $user->user_id,
                'verified_at' => new DateTime(),
            ]]
        );

        $rentCol->updateOne(
            ['_id' => $rentId],
            ['$set' => ['status' => 'Rejected', 'updated_at' => new DateTime()]]
        ]);

        audit_log((int) $user->user_id, 'rent.eft_rejected', [
            'entity_type' => 'rent_record',
            'entity_id' => (int) $record['legacy_id'],
            'meta' => ['payment_id' => (string) $paymentId, 'reason' => $reason],
        ]);

        security_json_response(200, ["message" => 'Proof of payment rejected.']);
    }

    // Reverse a verified payment
    if ($action === 'reverse') {
        permission_require($actor, 'payments.reverse');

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

        $paymentId = (string) $verified->getInsertedId();

        $rentsCol->updateOne(
            ['_id' => new ObjectId($paymentId)],
            ['$set' => [
                'status' => 'reversed',
                'reversed_by' => (int) $user->user_id,
                'reversed_at' => new DateTime(),
                'reversal_reason' => $reason,
            ]]
        );

        if (!empty($verified['receipt_id'])) {
            $receiptsCol = getCollection('receipts');
            $receiptsCol->updateOne(
                ['_id' => new ObjectId($verified['receipt_id'])],
                ['$set' => [
                    'status' => 'voided',
                    'voided_by' => (int) $user->user_id,
                    'voided_at' => new DateTime(),
                    'void_reason' => $reason,
                ]]
            );
        }

        $rentCol->updateOne(
            ['_id' => $rentId],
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

        security_json_response(200, ["message" => 'Payment reversed and the receipt was voided.']);
    }

    security_json_response(400, ['message' => 'Unsupported action.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
