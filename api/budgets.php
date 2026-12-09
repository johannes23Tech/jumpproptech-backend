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
    permission_require($actor, 'budgets.view');

    $budgetsCol = getCollection('budgets');
    $propertiesCol = getCollection('properties');
    $expensesCol = getCollection('expenses');

    $cursor = $budgetsCol->find([], ['sort' => ['period_start' => -1, 'legacy_id' => -1]]);
    $budgets = [];

    foreach ($cursor as $budgetDoc) {
        $budget = docToArray($budgetDoc);

        $prop = $propertiesCol->findOne(['legacy_id' => $budget['property_id']]);
        if ($prop) {
            $prop = docToArray($prop);
            $budget['property_name'] = $prop['name'] ?? '';
        } else {
            $budget['property_name'] = '';
        }

        // Calculate spend from approved, non-reversed expenses
        $spend = $expensesCol->aggregate([
            ['$match' => [
                'property_id' => $budget['property_id'],
                'category' => $budget['category'],
                'approval_status' => 'approved',
                'reversed_at' => null,
                'period_start' => ['$gte' => $budget['period_start']],
                'period_end' => ['$lte' => $budget['period_end']],
            ]],
            ['$group' => [
                '_id' => null,
                'total' => ['$sum' => '$amount'],
            ]],
        ]);
        $spendDoc = $spend->current() ?: [];
        $spent = (float) ($spendDoc['total'] ?? 0);

        $budget['spent'] = round($spent, 2);
        $budget['remaining'] = round((float) $budget['amount'] - $spent, 2);

        $budgets[] = $budget;
    }

    json_out($budgets);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'budgets.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    // Support delete action
    if (isset($data->action) && $data->action === 'delete') {
        $id = strToObjectId($data->id ?? '');
        if (!$id) {
            security_json_response(400, ["message" => "A valid budget id is required."]);
        }

        $budgetsCol = getCollection('budgets');
        $budgetsCol->deleteOne(['_id' => $id]);

        audit_log((int) $user->user_id, 'budget.deleted', [
            'entity_type' => 'budget',
            'entity_id' => (string) $id,
        ]);
        json_out(["message" => "Budget deleted."]);
        exit();
    }

    $propertyId = strToObjectId($data->property_id ?? '');
    $category = security_clean_text($data->category ?? '', 50);
    $amount = filter_var($data->amount ?? null, FILTER_VALIDATE_FLOAT);
    $periodStart = trim((string) ($data->period_start ?? ''));
    $periodEnd = trim((string) ($data->period_end ?? ''));

    $start = DateTime::createFromFormat('Y-m-d', $periodStart);
    $end = DateTime::createFromFormat('Y-m-d', $periodEnd);

    if (!$propertyId || $category === ''
        || $amount === false || $amount < 0
        || !$start || $start->format('Y-m-d') !== $periodStart
        || !$end || $end->format('Y-m-d') !== $periodEnd
        || $end < $start) {
        security_json_response(400, ["message" => "A valid property, category, amount and date range are required."]);
    }

    $propertiesCol = getCollection('properties');
    if (!$propertiesCol->findOne(['_id' => $propertyId])) {
        security_json_response(404, ["message" => "Property not found."]);
    }

    $budgetsCol = getCollection('budgets');
    $budgetsCol->insertOne([
        'legacy_id' => null,
        'property_id' => $propertyId,
        'category' => $category,
        'amount' => $amount,
        'period_start' => $periodStart,
        'period_end' => $periodEnd,
        'created_by' => (int) $user->user_id,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ]);

    $budgetId = (string) $budgetsCol->getInsertedId() ?? '0';

    audit_log((int) $user->user_id, 'budget.created', [
        'entity_type' => 'budget',
        'entity_id' => (int) $budgetId,
        'meta' => ['property_id' => (string) $propertyId, 'amount' => $amount],
    ]);

    security_json_response(200, ["message" => "Budget saved."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
