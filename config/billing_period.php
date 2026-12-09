<?php
// config/billing_period.php
//
// Single source of truth for billing-period state. Every period-scoped
// endpoint MUST use this module to decide what a user may see or do.
//
// Design:
//   - One canonical period key: "YYYY-MM" (zero-padded).
//   - One canonical billing timezone: Africa/Johannesburg.
//   - "Current month" is always computed in BILLING_TZ, never from the
//     client clock, never from the server's implicit local zone.
//   - Period math is done on keys / UTC, never on local Date objects.
//   - `now` is injectable everywhere so tests can freeze the clock.

declare(strict_types=1);

require_once __DIR__ . '/config.php';

// The file lives in the global namespace, so DateTimeZone/DateTimeImmutable
// resolve without `use` statements.

// ---------------------------------------------------------------------------
// Canonical configuration
// ---------------------------------------------------------------------------

/** Billing timezone used for ALL "current month" calculations. */
const BILLING_TZ = 'Africa/Johannesburg';

/**
 * How many months into the future are visible (but locked).
 * Default 1: only the immediate next month may be seen, and it is LOCKED.
 * Change this single constant to adjust the horizon.
 */
const VISIBLE_HORIZON_MONTHS = 1;

/**
 * Grace period in days after the current month's due day during which the
 * current period remains CURRENT_GRACE instead of sliding to PAST_RESTRICTED.
 */
const GRACE_DAYS = 3;

/** Period states returned by stateFor(). */
const PERIOD_PAST_VIEW          = 'PAST_VIEW';
const PERIOD_PAST_RESTRICTED    = 'PAST_RESTRICTED';
const PERIOD_CURRENT            = 'CURRENT';
const PERIOD_CURRENT_GRACE      = 'CURRENT_GRACE';
const PERIOD_LOCKED             = 'LOCKED';
const PERIOD_HIDDEN             = 'HIDDEN';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Return a DateTimeImmutable fixed to BILLING_TZ.
 */
function billing_tz_now(?DateTimeImmutable $now = null): DateTimeImmutable
{
    if ($now !== null) {
        return $now->setTimezone(new DateTimeZone(BILLING_TZ));
    }
    return new DateTimeImmutable('now', new DateTimeZone(BILLING_TZ));
}

/**
 * Canonical period key: "YYYY-MM".
 *
 * @param DateTimeImmutable $dt Any date in the billing month.
 */
function period_key_from_date(DateTimeImmutable $dt): string
{
    return $dt->setTimezone(new DateTimeZone(BILLING_TZ))->format('Y-m');
}

/**
 * Current period key in BILLING_TZ.
 *
 * @param DateTimeImmutable|null $now Inject now for tests (clock freezing).
 */
function currentPeriodKey(?DateTimeImmutable $now = null): string
{
    return period_key_from_date(billing_tz_now($now));
}

/**
 * Validate a period key string. Returns null when malformed.
 */
function validate_period_key(string $key): ?string
{
    if (!preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $key)) {
        return null;
    }
    return $key;
}

/**
 * Add/subtract whole months to a period key. Period math on keys, UTC-safe.
 *
 * @param int $n Positive or negative month offset.
 */
function addMonths(string $periodKey, int $n): string
{
    $dt = DateTimeImmutable::createFromFormat('Y-m', $periodKey, new DateTimeZone('UTC'));
    if ($dt === false) {
        throw new InvalidArgumentException("Invalid period key: {$periodKey}");
    }
    return $dt->modify(sprintf('%+d months', $n))->format('Y-m');
}

/**
 * First day of a period as a DateTimeImmutable in BILLING_TZ (00:00:00).
 */
function startOfPeriod(string $periodKey): DateTimeImmutable
{
    $dt = DateTimeImmutable::createFromFormat('Y-m', $periodKey, new DateTimeZone(BILLING_TZ));
    if ($dt === false) {
        throw new InvalidArgumentException("Invalid period key: {$periodKey}");
    }
    return $dt;
}

// ---------------------------------------------------------------------------
// Period state model (the single source of truth)
// ---------------------------------------------------------------------------

/**
 * Determine the access state of a billing period.
 *
 * @param string          $periodKey Canonical "YYYY-MM" key (already validated).
 * @param array|null      $invoice   The rent record for this period, or null.
 *                                   Must contain 'status' and 'due_date'.
 * @param DateTimeImmutable|null $now Inject now for tests.
 * @return string One of PERIOD_* constants.
 */
function stateFor(string $periodKey, ?array $invoice = null, ?DateTimeImmutable $now = null): string
{
    $now = billing_tz_now($now);
    $currentKey = currentPeriodKey($now);

    if ($periodKey < $currentKey) {
        // Past period.
        $status = (string) (($invoice['status'] ?? 'Pending') ?: 'Pending');
        $isPaid = $status === 'Paid';
        return $isPaid ? PERIOD_PAST_VIEW : PERIOD_PAST_RESTRICTED;
    }

    if ($periodKey === $currentKey) {
        // Current period: check grace.
        $dueDate = (string) (($invoice['due_date'] ?? '') ?: '');
        $inGrace = false;
        if ($dueDate !== '') {
            $due = DateTimeImmutable::createFromFormat('Y-m-d', $dueDate, new DateTimeZone(BILLING_TZ));
            if ($due !== false) {
                $graceEnd = $due->modify("+".GRACE_DAYS." days");
                $inGrace = $now <= $graceEnd;
            }
        }
        return $inGrace ? PERIOD_CURRENT_GRACE : PERIOD_CURRENT;
    }

    // Future period.
    $horizonKey = addMonths($currentKey, VISIBLE_HORIZON_MONTHS);
    if ($periodKey <= $horizonKey) {
        return PERIOD_LOCKED;
    }

    return PERIOD_HIDDEN;
}

// ---------------------------------------------------------------------------
// Period list generation (server-side, replaces client-built grids)
// ---------------------------------------------------------------------------

/**
 * Build the ordered list of visible billing periods for a tenant, from the
 * oldest retained period through current + horizon.
 *
 * @param array<string,array> $invoices Indexed by periodKey -> rent record.
 * @param DateTimeImmutable|null $now   Inject now for tests.
 * @return array<array{periodKey:string,state:string,actions:array}>
 */
function billing_periods(array $invoices = [], ?DateTimeImmutable $now = null): array
{
    $now = billing_tz_now($now);
    $currentKey = currentPeriodKey($now);
    $horizonKey = addMonths($currentKey, VISIBLE_HORIZON_MONTHS);

    // Oldest retained: 12 months back is a sensible default retention window.
    $oldestKey = addMonths($currentKey, -12);

    $periods = [];
    $key = $oldestKey;
    while ($key <= $horizonKey) {
        $invoice = $invoices[$key] ?? null;
        $state = stateFor($key, $invoice, $now);
        $periods[] = [
            'periodKey' => $key,
            'state' => $state,
            'actions' => period_actions($state, $key, $invoice),
            'summary' => period_summary($state, $invoice),
        ];
        $key = addMonths($key, 1);
    }

    return $periods;
}

/**
 * Compute the allowed client actions for a period state.
 *
 * @param string $periodKey The actual period key (used for unlockOn).
 */
function period_actions(string $state, string $periodKey, ?array $invoice = null): array
{
    $base = ['viewReceipt' => false, 'payNow' => false, 'unlockOn' => null];

    switch ($state) {
        case PERIOD_CURRENT:
        case PERIOD_CURRENT_GRACE:
            $base['viewReceipt'] = true;
            $base['payNow'] = true;
            break;
        case PERIOD_PAST_VIEW:
            $base['viewReceipt'] = true;
            $base['payNow'] = false;
            break;
        case PERIOD_PAST_RESTRICTED:
            $base['viewReceipt'] = ($invoice && !empty($invoice['receipt_number']));
            $base['payNow'] = false;
            break;
        case PERIOD_LOCKED:
            $dt = startOfPeriod($periodKey);
            $base['unlockOn'] = $dt->format('Y-m-d');
            break;
    }

    return $base;
}

/**
 * Compute a human-readable summary line for a period.
 */
function period_summary(string $state, ?array $invoice = null): ?string
{
    if ($invoice === null) {
        return null;
    }
    $amount = (float) ($invoice['amount'] ?? 0);
    $status = (string) ($invoice['status'] ?? 'Pending');

    switch ($state) {
        case PERIOD_CURRENT:
            return 'R ' . number_format($amount, 2) . ' due';
        case PERIOD_CURRENT_GRACE:
            return 'R ' . number_format($amount, 2) . ' due (grace period)';
        case PERIOD_PAST_VIEW:
            return 'Paid · receipt available';
        case PERIOD_PAST_RESTRICTED:
            return 'R ' . number_format($amount, 2) . ' overdue · receipt only';
        case PERIOD_LOCKED:
            return 'Not yet available';
        default:
            return null;
    }
}
