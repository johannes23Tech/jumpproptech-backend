<?php
// config/rent.php — rent obligations, receipts and arrears (MongoDB)
//
// Business rules (approved):
// - Full rent only; no partial payments.
// - Each tenant has an individual contractual due day.
// - Cash and EFT only. Cash is recorded by staff; EFT is verified before paid.
// - Receipts are sequential and database-backed.

require_once __DIR__ . '/security.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/billing_period.php';

const RENT_UNPAID_STATUSES = ['Pending', 'Overdue', 'Submitted', 'PendingVerification', 'Rejected', 'Reversed'];

/**
 * EFT proof may be submitted only for the current or immediately previous month.
 */
function rent_eft_period_allowed(string $periodKey, ?DateTimeImmutable $now = null): bool
{
    $currentKey = currentPeriodKey($now);
    return $periodKey === $currentKey || $periodKey === addMonths($currentKey, -1);
}

/**
 * The due date for a rent obligation.
 */
function rent_due_date_for(string $month, int $dueDay): string
{
    $timestamp = strtotime($month);
    if ($timestamp === false) {
        $timestamp = time();
    }

    $year = (int) date('Y', $timestamp);
    $monthNumber = (int) date('n', $timestamp);
    $daysInMonth = (int) date('t', $timestamp);

    $day = max(1, min(31, $dueDay));
    if ($day > $daysInMonth) {
        $day = $daysInMonth;
    }

    return sprintf('%04d-%02d-%02d', $year, $monthNumber, $day);
}

/**
 * Generate monthly rent obligations from active lease terms.
 *
 * Safe to re-run: an existing record for a month is never overwritten.
 */
function rent_generate_obligations_mongo(
    int $tenantId,
    int $unitId,
    ?int $leaseId,
    string $startDate,
    string $endDate,
    float $monthlyRent,
    int $dueDay = 1
): int {
    if ($monthlyRent <= 0) {
        return 0;
    }

    $start = strtotime($startDate);
    $end = strtotime($endDate);
    if ($start === false || $end === false || $end < $start) {
        return 0;
    }

    $rentCol = getCollection('rent_records');
    $created = 0;
    $cursor = strtotime(date('Y-m-01', $start));
    $lastMonth = strtotime(date('Y-m-01', $end));

    while ($cursor !== false && $cursor <= $lastMonth) {
        $month = date('Y-m-01', $cursor);
        $dueDate = rent_due_date_for($month, $dueDay);

        $existing = $rentCol->findOne(['tenant_id' => $tenantId, 'month_for' => $month]);

        if ($existing === null) {
            db_insert('rent_records', [
                'tenant_id' => $tenantId,
                'unit_id' => $unitId,
                'lease_id' => $leaseId,
                'month_for' => $month,
                'due_date' => $dueDate,
                'amount' => $monthlyRent,
                'status' => 'Pending',
                'effective_status' => 'Pending',
                'payment_method' => null,
                'paid_date' => null,
                'receipt_number' => null,
                'payments' => [],
            ]);
            $created++;
        } elseif (empty($existing['due_date'])) {
            $rentCol->updateOne(
                ['_id' => $existing['_id']],
                ['$set' => ['due_date' => $dueDate]]
            );
        }

        $cursor = strtotime('+1 month', $cursor);
    }

    return $created;
}

/** Backwards-compatible wrapper (ignores the old PDO handle). */
function rent_generate_obligations($conn, int $tenantId, int $unitId, ?int $leaseId, string $startDate, string $endDate, float $monthlyRent, int $dueDay = 1): int
{
    return rent_generate_obligations_mongo($tenantId, $unitId, $leaseId, $startDate, $endDate, $monthlyRent, $dueDay);
}

/**
 * Return the next sequential receipt number for the current year.
 */
function rent_next_receipt_number($conn = null): string
{
    $year = (int) date('Y');
    $counters = getCollection('counters');

    $result = $counters->findOneAndUpdate(
        ['_id' => 'receipts-' . $year],
        ['$inc' => ['seq' => 1]],
        ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER, 'upsert' => true]
    );

    $last = (int) ($result['seq'] ?? 1);

    return sprintf('RCP-%04d-%06d', $year, $last);
}

/**
 * Issue a receipt for a verified payment and stamp the rent record.
 */
function rent_issue_receipt_mongo(
    int $rentRecordId,
    int $tenantId,
    ?int $paymentId,
    string $method,
    ?int $issuedBy
): array {
    $receiptNumber = rent_next_receipt_number();

    $record = db_find('rent_records', $rentRecordId);
    $amount = $record ? (float) ($record['amount'] ?? 0) : 0.0;

    $insert = db_insert('receipts', [
        'receipt_number' => $receiptNumber,
        'rent_record_id' => $rentRecordId,
        'payment_id' => $paymentId,
        'tenant_id' => $tenantId,
        'amount' => $amount,
        'method' => $method,
        'status' => 'issued',
        'issued_by' => $issuedBy,
        'issued_at' => new DateTime(),
    ]);

    getCollection('rent_records')->updateOne(
        ['legacy_id' => $rentRecordId],
        ['$set' => [
            'status' => 'Paid',
            'effective_status' => 'Paid',
            'payment_method' => $method === 'cash' ? 'Cash' : 'EFT',
            'paid_date' => date('Y-m-d'),
            'receipt_number' => $receiptNumber,
            'updated_at' => new DateTime(),
        ]]
    );

    return ['id' => (int) $insert['id'], 'receipt_number' => $receiptNumber];
}

/** Backwards-compatible wrapper. */
function rent_issue_receipt($conn, array $record, ?int $paymentId, string $method, ?int $issuedBy): array
{
    return rent_issue_receipt_mongo(
        (int) $record['legacy_id'],
        (int) $record['tenant_id'],
        $paymentId,
        $method,
        $issuedBy
    );
}

/**
 * Overdue is derived from the contractual due date.
 */
function rent_effective_status(array $record): string
{
    $status = (string) ($record['status'] ?? 'Pending');
    $dueDate = $record['due_date'] ?? '';

    if ($dueDate instanceof \DateTimeInterface || $dueDate instanceof \MongoDB\BSON\UTCDateTime) {
        $dueDate = normalize_bson($dueDate);
    }
    $dueDate = (string) $dueDate;

    if (in_array($status, ['Pending', 'Rejected', 'Reversed'], true)
        && $dueDate !== ''
        && substr($dueDate, 0, 10) < date('Y-m-d')) {
        return 'Overdue';
    }

    return $status;
}

/**
 * Arrears position with standard aging buckets.
 *
 * @return array{total_due:float,invoice_count:int,buckets:array<string,float>}
 */
function rent_arrears_for($conn, ?int $tenantId = null): array
{
    if ($tenantId === null) {
        $tenantId = (int) $conn;
    }

    $cursor = getCollection('rent_records')->find(['tenant_id' => $tenantId]);

    $today = new DateTimeImmutable('today');
    $buckets = ['current' => 0.0, '1_30' => 0.0, '31_60' => 0.0, '61_90' => 0.0, 'over_90' => 0.0];
    $total = 0.0;
    $count = 0;

    foreach ($cursor as $row) {
        $status = (string) ($row['status'] ?? 'Pending');
        if (!in_array($status, RENT_UNPAID_STATUSES, true)) {
            continue;
        }

        $dueRaw = $row['due_date'] ?? null;
        $dueStr = normalize_bson($dueRaw);
        $due = $dueStr ? new DateTimeImmutable(substr((string) $dueStr, 0, 10)) : $today;

        if ($due > $today) {
            continue;
        }

        $amount = (float) ($row['amount'] ?? 0);
        $total += $amount;
        $count++;

        $days = (int) $due->diff($today)->days;
        if ($days === 0) {
            $buckets['current'] += $amount;
        } elseif ($days <= 30) {
            $buckets['1_30'] += $amount;
        } elseif ($days <= 60) {
            $buckets['31_60'] += $amount;
        } elseif ($days <= 90) {
            $buckets['61_90'] += $amount;
        } else {
            $buckets['over_90'] += $amount;
        }
    }

    return [
        'total_due' => round($total, 2),
        'invoice_count' => $count,
        'buckets' => array_map(static fn ($value) => round($value, 2), $buckets),
    ];
}
