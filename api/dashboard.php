<?php
// api/dashboard.php
//
// Dashboard statistics endpoint with Redis caching for performance.
// Cached data:
// - Company-wide portfolio counts (properties, units, occupancy)
// - Financial totals (collected/pending rent)
// - Chart data (last 6 months income/expenses)
//
// Cache TTL: 60 seconds for financial data, 300 seconds for counts.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../config/redis_cache.php';
require_once __DIR__ . '/../middleware/check_role.php';

// Bootstrap Redis cache if available
$cacheEnabled = redis_is_enabled();
$cacheTTLDashboardStats = 60; // 1 minute

$user = authenticate();
$actor = (array) $user;

// Check staff permissions
if (!permission_is_staff($actor)) {
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

permission_require($actor, 'properties.view');
$canViewPayments = permission_can($actor, 'payments.view');
$canViewExpenses = permission_can($actor, 'expenses.view');

// 1. Company-wide portfolio counts (cached)
$cacheKey = redis_key('dashboard', 'stats');
$cachedStats = redis_get($cacheKey);

if ($cachedStats !== null) {
    $stats = $cachedStats;
    $statsFromCache = true;
} else {
    $statsFromCache = false;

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

    // Cache the counts (they change less frequently than financial data)
    redis_set($cacheKey, $stats, 300); // 5 minutes
}

// 2. Financial totals (shorter TTL - changes more frequently)
if ($canViewPayments) {
    $rentCol = getCollection('rent_records');
    $financeCacheKey = redis_key('dashboard', 'finance');

    $cachedFinance = redis_get($financeCacheKey);
    if ($cachedFinance !== null) {
        $stats['collected'] = (float) ($cachedFinance['collected'] ?? 0.0);
        $stats['pending'] = (float) ($cachedFinance['pending'] ?? 0.0);
    } else {
        // Compute from DB
        $collected = 0.0;
        $pending = 0.0;
        foreach ($rentCol->find(['status' => ['$in' => ['Paid', 'Pending']]]) as $row) {
            $amount = (float) ($row['amount'] ?? 0);
            if ($row['status'] === 'Paid') {
                $collected += $amount;
            } else {
                $pending += $amount;
            }
        }
        $stats['collected'] = round($collected, 2);
        $stats['pending'] = round($pending, 2);

        // Cache with short TTL (1 minute)
        redis_set($financeCacheKey, [
            'collected' => $stats['collected'],
            'pending' => $stats['pending'],
        ], $cacheTTLDashboardStats);
    }
} else {
    $stats['collected'] = 0.0;
    $stats['pending'] = 0.0;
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

// Cache the full stats for next request
if ($cacheEnabled && !$statsFromCache) {
    redis_set($cacheKey, $stats, $cacheTTLDashboardStats);
}

json_out($stats);