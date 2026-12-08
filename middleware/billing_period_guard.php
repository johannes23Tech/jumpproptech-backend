<?php
// middleware/billing_period_guard.php
//
// Central authorization guard for all billing-period-scoped endpoints.
// Deny by default. A period's state is computed server-side from the
// canonical billing timezone; the client never decides access.
//
// Every period-scoped endpoint MUST include this file and call
// billing_period_require() before serving or mutating period data.
//
// Usage:
//   require_once '../middleware/billing_period_guard.php';
//   billing_period_require();  // reads ?period=YYYY-MM or GET/POST body

declare(strict_types=1);

require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/billing_period.php';

/**
 * Extract the period key from the request.
 *
 * Client-supplied period keys are accepted only for LOOKUP; they are never
 * trusted to decide access. Access is always recomputed server-side.
 *
 * @return string|null The raw period key from the request, or null.
 */
function billing_period_request_key(): ?string
{
    // GET query parameter
    $key = isset($_GET['period']) && is_string($_GET['period'])
        ? trim((string) $_GET['period'])
        : (isset($_GET['periodKey']) && is_string($_GET['periodKey'])
            ? trim((string) $_GET['periodKey'])
            : null);

    if ($key !== null && $key !== '') {
        return $key;
    }

    // POST body (JSON)
    $body = json_decode(file_get_contents('php://input'), true);
    if (is_array($body)) {
        $key = isset($body['period']) && is_string($body['period'])
            ? trim((string) $body['period'])
            : (isset($body['periodKey']) && is_string($body['periodKey'])
                ? trim((string) $body['periodKey'])
                : null);
        if ($key !== null && $key !== '') {
            return $key;
        }
    }

    return null;
}

/**
 * Require a valid, accessible billing period.
 *
 * Returns the resolved period state (one of PERIOD_* constants) and attaches
 * it to $GLOBALS['billing_period_state'] so handlers can scope behavior.
 *
 * @param array|null $invoice Optional rent record for this period (contains
 *                            'status' and 'due_date'). Used to distinguish
 *                            PAST_VIEW from PAST_RESTRICTED.
 * @return string The resolved period state.
 * @throws Never returns on denial; emits security_json_response and exits.
 */
function billing_period_require(?array $invoice = null): string
{
    $rawKey = billing_period_request_key();

    if ($rawKey === null) {
        // No period supplied at all: deny. Clients must request a period.
        security_json_response(400, [
            'error' => 'PERIOD_KEY_REQUIRED',
            'message' => 'A billing period (?period=YYYY-MM) is required.',
        ]);
    }

    $key = validate_period_key($rawKey);
    if ($key === null) {
        security_json_response(400, [
            'error' => 'PERIOD_KEY_INVALID',
            'message' => 'Period must be in YYYY-MM format (e.g. 2026-07).',
        ]);
    }

    $state = stateFor($key, $invoice);

    switch ($state) {
        case PERIOD_HIDDEN:
            // Do not reveal that the period exists.
            security_json_response(404, [
                'error' => 'PERIOD_NOT_FOUND',
                'message' => 'Billing period not found.',
            ]);

        case PERIOD_LOCKED:
            $unlockOn = startOfPeriod($key)->format('Y-m-d');
            security_json_response(403, [
                'error' => 'PERIOD_NOT_YET_AVAILABLE',
                'message' => 'This billing period is not yet available.',
                'availableOn' => $unlockOn,
            ]);
    }

    // Accessible: PAST_VIEW, PAST_RESTRICTED, CURRENT, CURRENT_GRACE.
    $GLOBALS['billing_period_state'] = $state;
    $GLOBALS['billing_period_key'] = $key;

    return $state;
}

/**
 * Require that the current period state allows write/mutating actions.
 *
 * PAST_RESTRICTED -> 402 PAYMENT_REQUIRED (service actions blocked,
 * receipts still viewable).
 * PAST_VIEW       -> read-only allowed.
 * CURRENT / CURRENT_GRACE -> write allowed.
 *
 * @throws Never returns on denial.
 */
function billing_period_require_write(): void
{
    $state = $GLOBALS['billing_period_state'] ?? null;
    if ($state === null) {
        security_json_response(400, [
            'error' => 'PERIOD_NOT_RESOLVED',
            'message' => 'Billing period access has not been resolved.',
        ]);
    }

    if ($state === PERIOD_PAST_RESTRICTED) {
        security_json_response(402, [
            'error' => 'PAYMENT_REQUIRED',
            'message' => 'Service actions are blocked for this period. Only receipts remain viewable.',
        ]);
    }
}

/**
 * Require that the current period state allows read access.
 *
 * HIDDEN and LOCKED are already excluded by billing_period_require(). This
 * is a no-op for readable states, kept for explicitness and future hooks.
 *
 * @throws Never returns on denial.
 */
function billing_period_require_read(): void
{
    $state = $GLOBALS['billing_period_state'] ?? null;
    if ($state === null) {
        security_json_response(400, [
            'error' => 'PERIOD_NOT_RESOLVED',
            'message' => 'Billing period access has not been resolved.',
        ]);
    }
}
