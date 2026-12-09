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
    permission_require($actor, 'expenses.view');

    $expensesCol = getCollection('expenses');
    $propertiesCol = getCollection('properties');
    $suppliersCol = getCollection('suppliers');
    $usersCol = getCollection('users');
    $rentCol = getCollection('rent_records');

    $cursor = $expensesCol->find([], ['sort' => ['expense_date' => -1, 'legacy_id' => -1]]);
    $expenses = [];

    foreach ($cursor as $e) {
        $e = docToArray($e);

        $prop = $propertiesCol->findOne(['legacy_id' => $e['property_id']]);
        if ($prop) {
            $prop = docToArray($prop);
            $e['property_name'] = $prop['name'] ?? '';
        } else {
            $e['property_name'] = '';
        }

        if (isset($e['supplier_id']) && $e['supplier_id']) {
            $sup = $suppliersCol->findOne(['_id' => $e['supplier_id']]);
            if ($sup) {
                $sup = docToArray($sup);
                $e['supplier_name'] = $sup['name'] ?? '';
                $e['supplier_trade'] = $sup['trade'] ?? '';
            } else {
                $e['supplier_name'] = '';
                $e['supplier_trade'] = '';
            }
        } else {
            $e['supplier_name'] = '';
            $e['supplier_trade'] = '';
        }

        if (isset($e['approved_by']) && $e['approved_by']) {
            $approver = $usersCol->findOne(['legacy_id' => $e['approved_by']]);
            if ($approver) {
                $approver = docToArray($approver);
                $e['approved_by_name'] = $approver['full_name'] ?? '';
            } else {
                $e['approved_by_name'] = '';
            }
        } else {
            $e['approved_by_name'] = '';
        }

        if (isset($e['reversed_by']) && $e['reversed_by']) {
            $reverser = $usersCol->findOne(['legacy_id' => $e['reversed_by']]);
            if ($reverser) {
                $reverser = docToArray($reverser);
                $e['reversed_by_name'] = $reverser['full_name'] ?? '';
            } else {
                $e['reversed_by_name'] = '';
            }
        } else {
            $e['reversed_by_name'] = '';
        }

        $expenses[] = $e;
    }

    // Company-wide rent collected to date (Paid rent records).
    $rentTotal = $rentCol->aggregate([
        ['$match' => ['status' => 'Paid']],
        ['$group' => ['_id' => null, 'total' => ['$sum' => '$amount']]],
    ]);
    $rentDoc = $rentTotal->current() ?: [];
    $totalRent = (float) ($rentDoc['total'] ?? 0);

    json_out([
        "expenses" => $expenses,
        "total_rent" => round($totalRent, 2)
    ]);
    exit();
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents("php://input"));

    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    // STAFF: Approve or reject a pending expense (one-manager approval).
    if (isset($data->action) && is_string($data->action) && in_array($data->action, ['approve', 'reject', 'reverse'], true)) {
        $expenseId = strToObjectId($data->expense_id ?? '');
        if (!$expenseId) {
            security_json_response(400, ["message" => "A valid expense id is required."]);
        }

        if ($data->action === 'reverse') {
            permission_require($actor, 'expenses.approve');

            $expensesCol = getCollection('expenses');
            $expense = $expensesCol->findOne(['_id' => $expenseId]);

            if (!$expense) {
                security_json_response(404, ["message" => "Expense not found."]);
            }
            if ($expense['approval_status'] !== 'approved') {
                security_json_response(409, ["message" => "Only an approved expense can be reversed."]);
            }
            if (!empty($expense['reversed_at'])) {
                security_json_response(409, ["message" => "This expense has already been reversed."]);
            }

            $reason = security_clean_text($data->reason ?? '', 500);
            if (strlen($reason) < 3) {
                security_json_response(400, ["message" => "A reversal reason is required."]);
            }

            $expensesCol->updateOne(
                ['_id' => $expenseId],
                ['$set' => [
                    'reversed_by' => (int) $user->user_id,
                    'reversed_at' => new DateTime(),
                    'reversal_reason' => $reason,
                ]]
            );

            audit_log((int) $user->user_id, 'expense.reversed', [
                'entity_type' => 'expense',
                'entity_id' => (string) $expenseId,
                'meta' => ['reason' => $reason],
            ]);

            json_out(["message" => "Expense reversed."]);
            exit();
        }

        $permission = $data->action === 'approve' ? 'expenses.approve' : 'expenses.submit';
        permission_require($actor, $permission);

        $expensesCol = getCollection('expenses');
        $expense = $expensesCol->findOne(['_id' => $expenseId]);

        if (!$expense) {
            security_json_response(404, ["message" => "Expense not found."]);
        }
        if (!empty($expense['reversed_at'])) {
            security_json_response(409, ["message" => "A reversed expense cannot be changed."]);
        }

        if ($expense['approval_status'] !== 'pending') {
            security_json_response(409, ["message" => "This expense has already been {$expense['approval_status']}."]);
        }

        $reason = $data->action === 'reject' ? security_clean_text($data->reason ?? '', 500) : null;
        if ($data->action === 'reject' && (strlen($reason) < 3)) {
            security_json_response(400, ["message" => "A rejection reason is required."]);
        }

        $expensesCol->updateOne(
            ['_id' => $expenseId],
            ['$set' => [
                'approval_status' => $data->action === 'approve' ? 'approved' : 'rejected',
                'approved_by' => (int) $user->user_id,
                'approved_at' => new DateTime(),
            ]]
        );

        audit_log((int) $user->user_id, 'expense.' . $data->action, [
            'entity_type' => 'expense',
            'entity_id' => (string) $expenseId,
            'meta' => ['reason' => $reason],
        ]);

        json_out(["message" => "Expense " . $data->action . "d."]);
        exit();
    }

    // STAFF: Submit a new expense (starts as pending, needs one-manager approval).
    permission_require($actor, 'expenses.submit');

    $propertyId = strToObjectId($data->property_id ?? '');
    $supplierId = empty($data->supplier_id) ? null : strToObjectId($data->supplier_id ?? '');
    $amount = filter_var($data->amount ?? null, FILTER_VALIDATE_FLOAT);
    $category = security_clean_text($data->category ?? '', 50);
    $description = security_clean_text($data->description ?? '', 2000);
    $expenseDate = trim((string) ($data->expense_date ?? ''));
    $attachmentUrl = null;
    if (isset($data->attachment_url) && $data->attachment_url !== '') {
        $attachmentUrl = security_clean_text($data->attachment_url, 500);
        if (strlen($attachmentUrl) > 0 && strpos($attachmentUrl, 'https://res.cloudinary.com/') !== 0) {
            security_json_response(400, ["message" => "The attachment must be an uploaded Cloudinary file."]);
        }
    }

    $date = DateTime::createFromFormat('Y-m-d', $expenseDate);

    if (!$propertyId || $category === ''
        || $amount === false || $amount < 0
        || !$date || $date->format('Y-m-d') !== $expenseDate) {
        security_json_response(400, ["message" => "A valid property, category, amount and date are required."]);
    }

    if ($supplierId !== null && !$supplierId) {
        security_json_response(400, ["message" => "A valid supplier is required."]);
    }

    // The property must exist in the company register.
    $propertiesCol = getCollection('properties');
    $property = $propertiesCol->findOne(['_id' => $propertyId]);
    if (!$property) {
        security_json_response(404, ["message" => "Property not found."]);
    }

    $ownerId = (int) ($prop['legacy_id'] ?? 0);
    if ($ownerId < 1) {
        $ownerId = (int) $user->user_id;
    }

    // Supplier must exist if provided.
    if ($supplierId !== null) {
        $suppliersCol = getCollection('suppliers');
        $supplierCheck = $suppliersCol->findOne(['_id' => $supplierId, 'is_active' => 1]);
        if (!$supplierCheck) {
            security_json_response(404, ["message" => "Supplier not found or inactive."]);
        }
    }

    $expensesCol = getCollection('expenses');
    $expensesCol->insertOne([
        'legacy_id' => null,
        'owner_id' => $ownerId,
        'property_id' => $propertyId,
        'supplier_id' => $supplierId,
        'category' => $category,
        'amount' => $amount,
        'expense_date' => $expenseDate,
        'description' => $description,
        'attachment_url' => $attachmentUrl,
        'approval_status' => 'pending',
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $expenseId = (string) $expensesCol->getInsertedId();

    audit_log((int) $user->user_id, 'expense.created', [
        'entity_type' => 'expense',
        'entity_id' => (string) $expenseId,
        'meta' => ['property_id' => (string) $propertyId, 'amount' => $amount, 'supplier_id' => $supplierId ? (string) $supplierId : null],
    ]);

    security_json_response(200, ["message" => "Expense submitted for approval."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
