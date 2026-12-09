<?php
// config/contracts.php
//
// Helpers for the Lease Contract Generator.
//
// POLICY: this file never authors legal wording. Contract text comes only from
// a lease_contract_templates row that management supplied and a qualified
// South African legal professional approved. api/generate_lease.php stays
// retired; the helpers below only store, reference and audit those rows.

require_once __DIR__ . '/security.php';

const CONTRACT_STATUSES = [
    'draft', 'ready_for_review', 'issued', 'awaiting_signature',
    'partially_signed', 'fully_signed', 'active', 'expired',
    'terminated', 'cancelled',
];

const CONTRACT_EDITABLE_STATUSES = ['draft', 'ready_for_review'];

const CONTRACT_TYPES = ['new_lease', 'renewal'];

const CONTRACT_SIGNER_ROLES = ['landlord', 'tenant', 'additional_tenant', 'witness_1', 'witness_2'];

const CONTRACT_SIGNATURE_METHODS = ['in_person', 'electronic', 'scanned'];

const CONTRACT_EXPIRING_DAYS = 30;

// Allowed lifecycle transitions. Archiving is a flag and does not change status.
const CONTRACT_TRANSITIONS = [
    'draft'              => ['ready_for_review', 'issued', 'cancelled'],
    'ready_for_review'   => ['draft', 'issued', 'cancelled'],
    'issued'             => ['awaiting_signature', 'partially_signed', 'fully_signed', 'cancelled'],
    'awaiting_signature' => ['partially_signed', 'fully_signed', 'cancelled'],
    'partially_signed'   => ['fully_signed', 'cancelled'],
    'fully_signed'       => ['active', 'cancelled'],
    'active'             => ['expired', 'terminated'],
    'expired'            => [],
    'terminated'         => [],
    'cancelled'          => [],
];

function contract_valid_date($value): bool
{
    if (!is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) !== 1) {
        return false;
    }

    return checkdate((int) substr($value, 5, 2), (int) substr($value, 8, 2), (int) substr($value, 0, 4));
}

function contract_valid_datetime($value): bool
{
    return is_string($value) && trim($value) !== '' && strtotime($value) !== false;
}

function contract_valid_amount($value): bool
{
    return is_numeric($value) && (float) $value >= 0.0 && is_finite((float) $value);
}

/**
 * Cloudinary-only document URLs. Stored URLs are always plain https URLs;
 * never a data URI, javascript: URI or a file on the local server.
 */
function contract_valid_document_url($value): bool
{
    if (!is_string($value)) {
        return false;
    }
    $url = trim($value);

    return $url !== ''
        && strlen($url) <= 500
        && preg_match('/\s/', $url) !== 1
        && strpos($url, 'https://res.cloudinary.com/') === 0;
}

function contract_clean_document_url($value): ?string
{
    return contract_valid_document_url($value) ? trim($value) : null;
}

/**
 * LC-YYYYMMDD-XXXX. Random bytes avoid a predictable sequence; the UNIQUE
 * index plus this DB check make concurrent collisions a retry, never a duplicate.
 */
function contract_reference_generate($conn = null): string
{
    $contractsCol = getCollection('lease_contracts');

    for ($attempt = 0; $attempt < 25; $attempt++) {
        $reference = 'LC-' . date('Ymd') . '-' . strtoupper(bin2hex(random_bytes(2)));
        if ($contractsCol->findOne(['contract_reference' => $reference]) === null) {
            return $reference;
        }
    }

    throw new RuntimeException('Unable to allocate a unique contract reference.');
}

/**
 * Convert nested stdClass values from a decoded request body into arrays.
 */
function contract_payload_convert($value)
{
    if (is_object($value)) {
        $out = [];
        foreach (get_object_vars($value) as $key => $item) {
            $out[$key] = contract_payload_convert($item);
        }
        return $out;
    }
    if (is_array($value)) {
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = contract_payload_convert($item);
        }
        return $out;
    }

    return $value;
}

/**
 * Normalise wizard operational data. Only a JSON object (or stdClass) is
 * accepted; a JSON list or scalar is invalid. Returns null when invalid.
 *
 * @return array<string,mixed>|null
 */
function contract_payload_normalize($value): ?array
{
    if (is_string($value)) {
        $decoded = json_decode($value);
        if (json_last_error() !== JSON_ERROR_NONE || !is_object($decoded)) {
            return null;
        }
        $value = $decoded;
    }
    if (!is_object($value) && !is_array($value)) {
        return null;
    }

    $payload = contract_payload_convert($value);
    if ($payload !== [] && array_is_list($payload)) {
        return null;
    }

    return $payload;
}

function contract_payload_encode(array $payload): string
{
    $encoded = json_encode(
        $payload === [] ? new stdClass() : $payload,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
    );

    return $encoded === false ? '{}' : $encoded;
}

/**
 * @return stdClass Always an object so an empty payload serialises as {}.
 */
function contract_payload_decode($value): stdClass
{
    if ($value instanceof stdClass) {
        return $value;
    }
    if (is_array($value)) {
        return (object) contract_payload_convert($value);
    }
    if (is_string($value) && $value !== '') {
        $decoded = json_decode($value);
        if (is_object($decoded)) {
            return $decoded;
        }
    }

    return new stdClass();
}

/**
 * @return array<string,mixed>|null
 */
function contract_find($conn, int $id): ?array
{
    $contract = getCollection('lease_contracts')->findOne(['legacy_id' => $id]);
    if ($contract === null) {
        return null;
    }
    $row = docToArray($contract);

    $tenant = !empty($row['tenant_id']) ? getCollection('tenants')->findOne(['legacy_id' => (int) $row['tenant_id']]) : null;
    $unit = !empty($row['unit_id']) ? getCollection('units')->findOne(['legacy_id' => (int) $row['unit_id']]) : null;
    $property = $unit && !empty($unit['property_id']) ? getCollection('properties')->findOne(['legacy_id' => (int) $unit['property_id']]) : null;

    $row['id'] = (int) ($row['legacy_id'] ?? 0);
    $row['tenant_name'] = $tenant['name'] ?? null;
    $row['unit_number'] = $unit['unit_number'] ?? null;
    $row['property_id'] = $unit ? (int) ($unit['property_id'] ?? 0) : null;
    $row['property_name'] = $property['name'] ?? null;
    $row['property_address'] = $property['address'] ?? null;

    return $row;
}

function contract_is_editable(array $row): bool
{
    return in_array((string) ($row['status'] ?? ''), CONTRACT_EDITABLE_STATUSES, true);
}

function contract_transition_allowed(string $from, string $to): bool
{
    if ($from === $to) {
        return true;
    }

    return in_array($to, CONTRACT_TRANSITIONS[$from] ?? [], true);
}

/**
 * Derived status: an active contract expiring in the next 30 days is reported
 * as expiring_soon. No background job or stored status is required.
 */
function contract_is_expiring_soon(array $row, ?int $days = null): bool
{
    $endDate = (string) ($row['termination_date'] ?? '');
    if ((string) ($row['status'] ?? '') !== 'active' || !contract_valid_date($endDate)) {
        return false;
    }

    try {
        $today = new DateTimeImmutable('today');
        $end = new DateTimeImmutable($endDate);
        $limit = $today->modify('+' . max(0, $days ?? CONTRACT_EXPIRING_DAYS) . ' days');
    } catch (Throwable $e) {
        return false;
    }

    return $end >= $today && $end <= $limit;
}

function contract_effective_status(array $row): string
{
    return contract_is_expiring_soon($row) ? 'expiring_soon' : (string) ($row['status'] ?? 'draft');
}

function contract_nullable_int($value): ?int
{
    return $value === null || $value === '' ? null : (int) $value;
}

function contract_nullable_float($value): ?float
{
    return $value === null || $value === '' ? null : round((float) $value, 2);
}

/**
 * Exact summary shape returned by GET /api/contracts.
 *
 * @param array<string,mixed> $row
 * @return array<string,mixed>
 */
function contract_serialize_summary(array $row): array
{
    return [
        'id' => (int) ($row['id'] ?? 0),
        'contract_reference' => (string) ($row['contract_reference'] ?? ''),
        'tenant_id' => (int) ($row['tenant_id'] ?? 0),
        'tenant_name' => (string) ($row['tenant_name'] ?? ''),
        'property_id' => contract_nullable_int($row['property_id'] ?? null),
        'property_name' => (string) ($row['property_name'] ?? ''),
        'unit_id' => (int) ($row['unit_id'] ?? 0),
        'unit_number' => (string) ($row['unit_number'] ?? ''),
        'template_id' => contract_nullable_int($row['template_id'] ?? null),
        'contract_type' => (string) ($row['contract_type'] ?? 'new_lease'),
        'status' => contract_effective_status($row),
        'agreement_date' => $row['agreement_date'] ?? null,
        'commencement_date' => $row['commencement_date'] ?? null,
        'termination_date' => $row['termination_date'] ?? null,
        'monthly_rent' => round((float) ($row['monthly_rent'] ?? 0), 2),
        'deposit_amount' => round((float) ($row['deposit_amount'] ?? 0), 2),
        'issued_at' => $row['issued_at'] ?? null,
        'landlord_signed_at' => $row['landlord_signed_at'] ?? null,
        'tenant_signed_at' => $row['tenant_signed_at'] ?? null,
        'previous_contract_id' => contract_nullable_int($row['previous_contract_id'] ?? null),
        'version' => (int) ($row['version'] ?? 1),
        'created_at' => $row['created_at'] ?? null,
        'updated_at' => $row['updated_at'] ?? null,
    ];
}

/**
 * @param array<string,mixed> $row
 * @param array<string,mixed> $extra tenant, property, unit, landlord, clauses,
 *                                   signatures, versions, audit
 * @return array<string,mixed>
 */
function contract_serialize_detail(array $row, array $extra = []): array
{
    $contract = contract_serialize_summary($row);
    $contract['tenant'] = $extra['tenant'] ?? [
        'name' => null, 'email' => null, 'phone' => null, 'id_number' => null,
    ];
    $contract['property'] = $extra['property'] ?? ['name' => null, 'address' => null];
    $contract['unit'] = $extra['unit'] ?? ['unit_number' => null];
    $contract['landlord'] = $extra['landlord'] ?? [
        'name' => null, 'email' => null, 'phone' => null, 'id_number' => null,
    ];
    $contract['payment_due_day'] = contract_nullable_int($row['payment_due_day'] ?? null);
    $contract['payment_frequency'] = $row['payment_frequency'] ?? null;
    $contract['escalation_percentage'] = $row['escalation_percentage'] ?? null;
    $contract['escalation_date'] = $row['escalation_date'] ?? null;
    $contract['notice_period'] = $row['notice_period'] ?? null;
    $contract['lease_duration'] = $row['lease_duration'] ?? null;
    $contract['generated_document_url'] = $row['generated_document_url'] ?? null;
    $contract['signed_document_url'] = $row['signed_document_url'] ?? null;
    $contract['archived_at'] = $row['archived_at'] ?? null;
    $contract['termination_reason'] = $row['termination_reason'] ?? null;
    $contract['landlord_id'] = (int) ($row['landlord_id'] ?? 0);
    $contract['template_id'] = contract_nullable_int($row['template_id'] ?? null);
    $contract['payload'] = contract_payload_decode($row['payload'] ?? null);
    $contract['clauses'] = $extra['clauses'] ?? [];
    $contract['signatures'] = $extra['signatures'] ?? [];
    $contract['versions'] = $extra['versions'] ?? [];
    $contract['audit'] = $extra['audit'] ?? [];
    $contract['can_edit'] = contract_is_editable($row);

    return $contract;
}

/**
 * @return array<int,array<string,mixed>>
 */
function contract_clauses($conn, int $contractId): array
{
    $rows = [];
    $cursor = getCollection('lease_contract_clauses')->find(
        ['contract_id' => $contractId],
        ['sort' => ['display_order' => 1, 'clause_number' => 1, 'legacy_id' => 1]]
    );
    foreach ($cursor as $doc) {
        $row = docToArray($doc);
        $rows[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'contract_id' => (int) ($row['contract_id'] ?? 0),
            'clause_number' => (int) ($row['clause_number'] ?? 0),
            'clause_title' => (string) ($row['clause_title'] ?? ''),
            'clause_content' => (string) ($row['clause_content'] ?? ''),
            'enabled' => (bool) ($row['enabled'] ?? false),
            'display_order' => (int) ($row['display_order'] ?? 0),
            'source' => (string) ($row['source'] ?? ''),
            'created_at' => normalize_bson($row['created_at'] ?? null),
        ];
    }

    return $rows;
}

/**
 * @return array<int,array<string,mixed>>
 */
function contract_signatures($conn, int $contractId): array
{
    $rows = [];
    $cursor = getCollection('lease_contract_signatures')->find(
        ['contract_id' => $contractId],
        ['sort' => ['signed_at' => 1, 'legacy_id' => 1]]
    );
    foreach ($cursor as $doc) {
        $row = docToArray($doc);
        $rows[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'contract_id' => (int) ($row['contract_id'] ?? 0),
            'signer_role' => (string) ($row['signer_role'] ?? ''),
            'signer_name' => (string) ($row['signer_name'] ?? ''),
            'signature_method' => (string) ($row['signature_method'] ?? ''),
            'evidence_url' => $row['evidence_url'] ?? null,
            'signed_at' => normalize_bson($row['signed_at'] ?? null),
            'recorded_by' => contract_nullable_int($row['recorded_by'] ?? null),
            'created_at' => normalize_bson($row['created_at'] ?? null),
        ];
    }

    return $rows;
}

/**
 * @return array<int,array<string,mixed>>
 */
function contract_versions($conn, int $contractId): array
{
    $rows = [];
    $cursor = getCollection('lease_contract_versions')->find(
        ['contract_id' => $contractId],
        ['sort' => ['version_number' => -1, 'legacy_id' => -1], 'limit' => 100]
    );
    foreach ($cursor as $doc) {
        $row = docToArray($doc);
        $rows[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'contract_id' => (int) ($row['contract_id'] ?? 0),
            'version_number' => (int) ($row['version_number'] ?? 0),
            'previous_contract_id' => contract_nullable_int($row['previous_contract_id'] ?? null),
            'document_url' => $row['document_url'] ?? null,
            'change_summary' => $row['change_summary'] ?? null,
            'created_by' => contract_nullable_int($row['created_by'] ?? null),
            'created_at' => normalize_bson($row['created_at'] ?? null),
        ];
    }

    return $rows;
}

/**
 * @return array<int,array<string,mixed>>
 */
function contract_audit($conn, int $contractId): array
{
    $events = [];
    $usersCol = getCollection('users');
    $cursor = getCollection('audit_logs')->find(
        ['entity_type' => 'contract', 'entity_id' => $contractId],
        ['sort' => ['legacy_id' => -1], 'limit' => 100]
    );
    foreach ($cursor as $doc) {
        $row = docToArray($doc);
        $meta = $row['meta'] ?? null;
        if (is_string($meta) && $meta !== '') {
            $decoded = json_decode($meta, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                $meta = $decoded;
            }
        }
        $account = !empty($row['actor_user_id']) ? $usersCol->findOne(['legacy_id' => (int) $row['actor_user_id']]) : null;
        $events[] = [
            'id' => (int) ($row['legacy_id'] ?? 0),
            'actor_user_id' => contract_nullable_int($row['actor_user_id'] ?? null),
            'actor_email' => $row['actor_email'] ?? null,
            'actor_name' => $account['full_name'] ?? null,
            'action' => (string) ($row['action'] ?? ''),
            'entity_type' => $row['entity_type'] ?? null,
            'entity_id' => contract_nullable_int($row['entity_id'] ?? null),
            'outcome' => (string) ($row['outcome'] ?? ''),
            'meta' => $meta,
            'created_at' => normalize_bson($row['created_at'] ?? null),
        ];
    }

    return $events;
}

/**
 * Insert a new contract row. Caller supplies validated values; the status
 * always starts as draft. MUST be called inside a transaction by the API.
 *
 * @param array<string,mixed> $values
 */
function contract_insert($conn, array $values): int
{
    $allowed = [
        'contract_reference', 'landlord_id', 'tenant_id', 'unit_id', 'template_id',
        'previous_contract_id', 'version', 'contract_type', 'agreement_date',
        'commencement_date', 'termination_date', 'monthly_rent', 'deposit_amount',
        'payment_due_day', 'payment_frequency', 'escalation_percentage',
        'escalation_date', 'notice_period', 'lease_duration', 'payload', 'created_by',
    ];

    $doc = ['status' => 'draft'];
    foreach ($allowed as $column) {
        if (array_key_exists($column, $values)) {
            $doc[$column] = $values[$column];
        }
    }

    $insert = db_insert('lease_contracts', $doc);

    return (int) $insert['id'];
}

/**
 * Optional tenancy integration on activation. Opt out with
 * CONTRACTS_SKIP_TENANCY_SYNC=1 when another module owns tenancy state.
 * MUST be called inside the activation transaction.
 *
 * @param array<string,mixed> $row
 */
function contract_apply_activation($conn, array $row): void
{
    if (getenv('CONTRACTS_SKIP_TENANCY_SYNC') === '1') {
        return;
    }

    $now = new DateTime();

    getCollection('tenants')->updateOne(
        ['legacy_id' => (int) ($row['tenant_id'] ?? 0)],
        ['$set' => [
            'status' => 'active',
            'lease_start' => $row['commencement_date'] ?? null,
            'lease_end' => $row['termination_date'] ?? null,
            'monthly_rent' => $row['monthly_rent'] ?? 0,
            'deposit' => $row['deposit_amount'] ?? 0,
            'updated_at' => $now,
        ]]
    );

    getCollection('units')->updateOne(
        ['legacy_id' => (int) ($row['unit_id'] ?? 0), 'archived_at' => null],
        ['$set' => ['status' => 'Occupied', 'updated_at' => $now]]
    );
}
