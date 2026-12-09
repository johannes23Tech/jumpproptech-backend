<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;

if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

permission_require($actor, 'properties.view');

$canViewPayments = permission_can($actor, 'payments.view');
$canViewExpenses = permission_can($actor, 'expenses.view');

// 1. Company-wide portfolio counts.
$propsCol = getCollection('properties');
$unitsCol = getCollection('units');

$totalProperties = (int) $propsCol->countDocuments([]);
$occupied = (int) $unitsCol->countDocuments(['status' => 'Occupied']);
$vacant = (int) $unitsCol->countDocuments(['status' => 'Vacant']);
$stats = [
    'total_properties' => $totalProperties,
    'total_units' => $totalProperties === 0 ? 0 : (int) $unitsCol->countDocuments([]),
    'occupied' => $occupied,
    'vacant' => $vacant,
    'collected' => 0.0,
    'pending' => 0.0,
];

// 2. Financial totals for staff who may see them.
if ($canViewPayments) {
    $rentCol = getCollection('rent_records');
    foreach ($rentCol->find(['status' => ['$in' => ['Paid', 'Pending']]]) as $row) {
        $amount = (float) ($row['amount'] ?? 0);
        if ($row['status'] === 'Paid') {
            $stats['collected'] += $amount;
        } else {
            $stats['pending'] += $amount;
        }
    }
    $stats['collected'] = round($stats['collected'], 2);
    $stats['pending'] = round($stats['pending'], 2);
}

// 3. Chart data (last 6 months) from paid rent and expenses.
$chartData = [];
$months = [];
for ($i = 5; $i >= 0; $i--) {
    $dt = new DateTime('-' . $i . ' months');
    $monthStr = $dt->format('Y-m');
    $months[$monthStr] = [
        'month' => $dt->format('M'),
        'income' => 0.0,
        'expense' => 0.0,
    ];
}

if ($canViewPayments) {
    $rentCol = getCollection('rent_records');
    foreach ($rentCol->find(['status' => 'Paid']) as $row) {
        $month = substr((string) ($row['month_for'] ?? ''), 0, 7);
        if (isset($months[$month])) {
            $months[$month]['income'] += (float) ($row['amount'] ?? 0);
        }
    }
}

if ($canViewExpenses) {
    $expensesCol = getCollection('expenses');
    foreach ($expensesCol->find([]) as $row) {
        $raw = $row['expense_date'] ?? null;
        $month = '';
        if ($raw instanceof DateTimeInterface) {
            $month = $raw->format('Y-m');
        } elseif (is_string($raw)) {
            $month = substr($raw, 0, 7);
        } elseif ($raw !== null) {
            $month = substr((string) normalize_bson($raw), 0, 7);
        }
        if ($month !== '' && isset($months[$month])) {
            $months[$month]['expense'] += (float) ($row['amount'] ?? 0);
        }
    }
}

foreach ($months as &$m) {
    $m['income'] = round($m['income'], 2);
    $m['expense'] = round($m['expense'], 2);
}
unset($m);

$stats['chart_data'] = array_values($months);

json_out($stats);
