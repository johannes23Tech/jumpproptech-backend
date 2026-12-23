<?php
// config/db.php — MongoDB only (Azure/MySQL removed)
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/circuit_breaker.php';

require_once __DIR__ . '/../vendor/autoload.php';

use MongoDB\Client;

$mongoUri = getenv('MONGO_URI');
$dbName   = getenv('MONGO_DB');

if ($mongoUri === false || $dbName === false) {
    http_response_code(500);
    echo json_encode(["error" => "MongoDB configuration missing. Set MONGO_URI and MONGO_DB env vars."]);
    exit();
}

try {
    $client = new Client($mongoUri, [
        'connectTimeoutMS'   => 15000,
        'socketTimeoutMS'    => 60000,
        'serverSelectionTimeoutMS' => 15000,
    ], [
    // Return documents as plain PHP arrays so endpoints can treat
    // them like the old PDO rows (and json_encode them directly).
    'typeMap' => [
        'array'    => 'array',
        'document' => 'array',
        'root'     => 'array',
    ],
]);
    $db = $client->selectDatabase($dbName);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('MongoDB connection failed: ' . $e->getMessage());
    echo json_encode(["error" => "Database connection failed."]);
    exit();
}

/**
 * Create/repair performance indexes across MongoDB collections.
 *
 * Run via `php scripts/create_indexes.php` (deployment step), NOT on every
 * request — createIndex is a round-trip per index. Safe to run repeatedly:
 * existing indexes that already satisfy the requirement are skipped, and a
 * conflicting index is only replaced when it is wrong (for example a unique
 * index on a field that must allow duplicates). Each index is attempted
 * independently and failures are logged, never thrown, so one problem (e.g.
 * duplicate data on a collection) cannot block the rest.
 *
 * @return array<string, array{ok:bool, index?:string, existed?:bool, replaced?:bool, error?:string}>
 */
function db_create_indexes(): array
{
    $results = [];
    $db = getDatabase();

    $legacyPartial = ['partialFilterExpression' => ['legacy_id' => ['$type' => 'number']]];

    $indexes = [
        // collection => [ [keys, options, label], ... ]
        'users' => [
            [['email' => 1], ['unique' => true], 'users_email_unique'],
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'users_legacy_id'],
            [['is_active' => 1], [], 'users_is_active'],
            [['role' => 1, 'is_active' => 1], [], 'users_role_active'],
            [['mfa_enabled' => 1], [], 'users_mfa_enabled'],
        ],
        'tenants' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'tenants_legacy_id'],
            [['user_id' => 1], [], 'tenants_user_id'],
            [['unit_id' => 1], [], 'tenants_unit_id'],
            [['status' => 1], [], 'tenants_status'],
        ],
        'properties' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'properties_legacy_id'],
            [['archived_at' => 1], [], 'properties_archived_at'],
            [['property_type' => 1], [], 'properties_property_type'],
            [['city' => 1], [], 'properties_city'],
        ],
        'units' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'units_legacy_id'],
            [['property_id' => 1], [], 'units_property_id'],
            [['status' => 1], [], 'units_status'],
            [['archived_at' => 1], [], 'units_archived_at'],
            [['building_id' => 1], [], 'units_building_id'],
        ],
        'qr_tokens' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'qr_tokens_legacy_id'],
            [['token_hash' => 1], ['unique' => true], 'qr_tokens_token_hash_unique'],
            [['unit_id' => 1, 'created_at' => -1], [], 'qr_tokens_unit_created'],
        ],
        'onboarding_tokens' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'onboarding_tokens_legacy_id'],
            [['token_hash' => 1], ['unique' => true], 'onboarding_tokens_token_hash_unique'],
            [['unit_id' => 1, 'used_at' => 1, 'expires_at' => 1], [], 'onboarding_tokens_unit_state'],
        ],
        'tenant_applications' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'tenant_applications_legacy_id'],
            [['email' => 1, 'unit_id' => 1, 'status' => 1], [], 'tenant_applications_email_unit_status'],
        ],
        'application_documents' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'application_documents_legacy_id'],
            [['application_id' => 1, 'created_at' => 1], [], 'application_documents_application_created'],
        ],
        'leases' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'leases_legacy_id'],
            [['tenant_id' => 1], [], 'leases_tenant_id'],
            [['status' => 1], [], 'leases_status'],
            [['start_date' => 1], [], 'leases_start_date'],
            [['end_date' => 1], [], 'leases_end_date'],
        ],
        'lease_signatures' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'lease_signatures_legacy_id'],
            [['lease_id' => 1, 'party' => 1], ['unique' => true, 'name' => 'lease_signatures_lease_party_unique'], 'lease_signatures_lease_party_unique'],
        ],
        'lease_contract_templates' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'lease_contract_templates_legacy_id'],
            [['template_type' => 1, 'approval_status' => 1], [], 'lease_contract_templates_type_approval'],
        ],
        'lease_contracts' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'lease_contracts_legacy_id'],
            [['tenant_id' => 1], [], 'lease_contracts_tenant_id'],
            [['unit_id' => 1], [], 'lease_contracts_unit_id'],
            [['status' => 1], [], 'lease_contracts_status'],
        ],
        'inspections' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'inspections_legacy_id'],
            [['tenant_id' => 1, 'created_at' => -1], [], 'inspections_tenant_created'],
            [['unit_id' => 1], [], 'inspections_unit_id'],
        ],
        'inspection_photos' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'inspection_photos_legacy_id'],
            [['inspection_id' => 1, 'legacy_id' => 1], [], 'inspection_photos_inspection'],
        ],
        'rent_records' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'rent_records_legacy_id'],
            [['tenant_id' => 1], [], 'rent_records_tenant_id'],
            [['month_for' => 1], [], 'rent_records_month_for'],
            [['status' => 1], [], 'rent_records_status'],
        ],
        'messages' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'messages_legacy_id'],
            [['tenant_id' => 1, 'created_at' => -1], [], 'messages_tenant_created'],
        ],
        'rent_payments' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'rent_payments_legacy_id'],
            // A rent record can have several payments over time (submitted,
            // rejected, verified, reversed) — this MUST NOT be unique. If an
            // older unique index exists it is replaced below.
            [['rent_record_id' => 1], [], 'rent_payments_rent_record_id'],
            [['method' => 1], [], 'rent_payments_method'],
            [['status' => 1], [], 'rent_payments_status'],
            [['tenant_id' => 1], [], 'rent_payments_tenant_id'],
            // Enforce idempotency at the database level for concurrent retries.
            [[
                'idempotency_key' => 1,
                'rent_record_id' => 1,
            ], [
                'unique' => true,
                'name' => 'rent_payments_idempotency_unique',
                'partialFilterExpression' => ['idempotency_key' => ['$type' => 'string']],
            ], 'rent_payments_idempotency_unique'],
        ],
        'receipts' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'receipts_legacy_id'],
            [['receipt_number' => 1], ['unique' => true, 'name' => 'receipts_receipt_number'], 'receipts_receipt_number'],
            [['rent_record_id' => 1], [], 'receipts_rent_record_id'],
            [['payment_id' => 1], [], 'receipts_payment_id'],
            [['tenant_id' => 1], [], 'receipts_tenant_id'],
        ],
        'maintenance' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'maintenance_legacy_id'],
            [['created_at' => 1], [], 'maintenance_created_at'],
            [['status' => 1], [], 'maintenance_status'],
            [['tenant_id' => 1], [], 'maintenance_tenant_id'],
            [['unit_id' => 1], [], 'maintenance_unit_id'],
        ],
        'notifications' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'notifications_legacy_id'],
            [['user_id' => 1], [], 'notifications_user_id'],
            [['status' => 1], [], 'notifications_status'],
            [['created_at' => 1], [], 'notifications_created_at'],
            [['channel' => 1], [], 'notifications_channel'],
        ],
        'expenses' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'expenses_legacy_id'],
            [['property_id' => 1], [], 'expenses_property_id'],
            [['approval_status' => 1], [], 'expenses_approval_status'],
        ],
        'contractors' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'contractors_legacy_id'],
        ],
        'payments' => [
            [['legacy_id' => 1], ['unique' => true, 'name' => 'legacy_id_1'] + $legacyPartial, 'payments_legacy_id'],
        ],
        'audit_logs' => [
            [['created_at' => 1], [], 'audit_logs_created_at'],
            [['action' => 1], [], 'audit_logs_action'],
            [['entity_type' => 1], [], 'audit_logs_entity_type'],
        ],
        'faq_assistance_requests' => [
            [['status' => 1, 'created_at' => 1], [], 'faq_assistance_status_created'],
            [['user_id' => 1, 'created_at' => -1], [], 'faq_assistance_user_created'],
        ],
        'rate_limits' => [
            [['bucket' => 1, 'identifier' => 1], [], 'rate_limits_bucket_identifier'],
            [['locked_until' => 1], [], 'rate_limits_locked_until'],
        ],
        'password_resets' => [
            [['token' => 1], [], 'password_resets_token'],
            [['email' => 1], [], 'password_resets_email'],
        ],
        'email_otps' => [
            [['email' => 1], ['unique' => false], 'email_otps_email'],
            [['expires_at' => 1], [], 'email_otps_expires_at'],
        ],
        'user_sessions' => [
            [['jti_hash' => 1], ['unique' => true], 'user_sessions_jti_unique'],
            [['user_id' => 1], [], 'user_sessions_user_id'],
        ],
    ];

    foreach ($indexes as $collectionName => $definitions) {
        $collection = $db->selectCollection($collectionName);

        // Snapshot existing indexes once per collection.
        $existing = [];
        try {
            foreach ($collection->listIndexes() as $idx) {
                $info = method_exists($idx, '__debugInfo') ? $idx->__debugInfo() : [];
                $existing[] = [
                    'name' => $idx->getName(),
                    'keys' => $idx->getKey(),
                    'sig' => db_index_signature($idx->getKey()),
                    'unique' => $idx->isUnique(),
                    'sparse' => $idx->isSparse(),
                    'partial' => isset($info['partialFilterExpression'])
                        ? json_decode((string) json_encode($info['partialFilterExpression']), true)
                        : null,
                ];
            }
        } catch (Throwable $e) {
            // Collection does not exist yet — createIndex will create it.
        }

        foreach ($definitions as [$keys, $options, $label]) {
            try {
                $sig = db_index_signature($keys);
                $desiredUnique = !empty($options['unique']);
                $desiredSparse = !empty($options['sparse']);
                $desiredPartial = $options['partialFilterExpression'] ?? null;

                $matchIndex = null;
                foreach ($existing as $i => $ex) {
                    if ($ex['sig'] === $sig) {
                        $matchIndex = $i;
                        break;
                    }
                }

                // No index on this key pattern, but a different index already
                // uses the requested explicit name -> cannot create safely.
                if ($matchIndex === null && isset($options['name'])) {
                    foreach ($existing as $ex) {
                        if ($ex['name'] === $options['name']) {
                            throw new RuntimeException(
                                "Index name '{$options['name']}' already exists with a different key pattern."
                            );
                        }
                    }
                }

                if ($matchIndex !== null) {
                    $ex = $existing[$matchIndex];
                    $satisfies = true;

                    if ($desiredUnique) {
                        if (!$ex['unique']) {
                            $satisfies = false;
                        } elseif ($desiredPartial !== null) {
                            // Plain unique is stricter than partial unique, so it
                            // satisfies the requirement; a partial index must match.
                            if ($ex['partial'] !== null) {
                                $satisfies = (json_decode((string) json_encode($desiredPartial), true) == $ex['partial']);
                            }
                        } elseif ($ex['partial'] !== null) {
                            // Partial unique is weaker than plain unique.
                            $satisfies = false;
                        }
                        if ($desiredSparse && !$ex['sparse'] && $ex['partial'] === null) {
                            $satisfies = true; // non-sparse unique is stricter
                        }
                    } else {
                        // Desired non-unique: an existing unique index is too strict.
                        if ($ex['unique']) {
                            $satisfies = false;
                        }
                    }

                    if ($satisfies) {
                        $results[$label] = ['ok' => true, 'index' => $ex['name'], 'existed' => true];
                        continue;
                    }

                    // Conflicting index (e.g. unique where duplicates are valid):
                    // drop it and recreate with the correct options.
                    $collection->dropIndex($ex['name']);
                    unset($existing[$matchIndex]);
                    error_log("Index migration: dropped conflicting index {$collectionName}.{$ex['name']}");
                }

                if (!isset($options['name'])) {
                    $options['name'] = $label;
                }
                $indexName = $collection->createIndex($keys, $options);
                $results[$label] = [
                    'ok' => true,
                    'index' => (string) $indexName,
                    'replaced' => $matchIndex !== null,
                ];
            } catch (Throwable $e) {
                $results[$label] = ['ok' => false, 'error' => $e->getMessage()];
                error_log("Index creation failed for {$label}: " . $e->getMessage());
            }
        }
    }

    return $results;
}

/** Canonical signature of an index key specification (order-sensitive). */
function db_index_signature(array $keys): string
{
    $parts = [];
    foreach ($keys as $field => $direction) {
        $parts[] = $field . ':' . (is_int($direction) ? $direction : json_encode($direction));
    }
    return implode(',', $parts);
}

/** True when a MongoDB exception is a duplicate-key (E11000) write error. */
function mongo_is_duplicate_key_error(Throwable $e): bool
{
    if ($e instanceof \MongoDB\Driver\Exception\WriteException) {
        try {
            $writeResult = $e->getWriteResult();
            if ($writeResult !== null) {
                foreach ($writeResult->getWriteErrors() as $writeError) {
                    if ((int) $writeError->getCode() === 11000) {
                        return true;
                    }
                }
            }
        } catch (Throwable $ignored) {
            // fall through to other checks
        }
    }
    if ($e instanceof \MongoDB\Driver\Exception\CommandException && (int) $e->getCode() === 11000) {
        return true;
    }
    return (int) $e->getCode() === 11000;
}

/**
 * Recursively convert PHP DateTime values into BSON dates.
 *
 * ext-mongodb does not serialise DateTimeInterface on its own; without this a
 * date is stored as an empty embedded document ({}), which silently breaks
 * every date comparison (token expiry, rate limits, "updated at" stamps).
 */
function mongo_convert($value)
{
    if ($value instanceof \DateTimeInterface) {
        return new \MongoDB\BSON\UTCDateTime($value);
    }
    if (is_array($value)) {
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = mongo_convert($item);
        }
        return $out;
    }
    if ($value instanceof \stdClass) {
        $out = new \stdClass();
        foreach (get_object_vars($value) as $key => $item) {
            $out->{$key} = mongo_convert($item);
        }
        return $out;
    }
    return $value;
}

/**
 * Thin collection wrapper that converts dates on the way into MongoDB.
 *
 * Every endpoint goes through getCollection(), so date handling happens once,
 * centrally, instead of at 160 call sites.
 */
class JptCollection
{
    public function __construct(private \MongoDB\Collection $collection) {}

    public function __call(string $name, array $args)
    {
        $breaker = get_circuit_breaker('mongodb', [
            'failure_threshold' => 3,
            'recovery_timeout' => 15,
            'timeout' => 5,
        ]);

        if (!$breaker->allow()) {
            circuit_breaker_unavailable_response(
                'mongodb',
                'Database is temporarily unavailable. Please retry shortly.'
            );
        }

        foreach ($args as $i => $arg) {
            $args[$i] = mongo_convert($arg);
        }

        try {
            $result = $this->collection->{$name}(...$args);
            $breaker->record_success();
            return $result;
        } catch (Throwable $e) {
            if (
                $e instanceof \MongoDB\Driver\Exception\ConnectionException
                || $e instanceof \MongoDB\Driver\Exception\ConnectionTimeoutException
                || $e instanceof \MongoDB\Driver\Exception\ExecutionTimeoutException
                || $e instanceof \MongoDB\Driver\Exception\AuthenticationException
            ) {
                $breaker->record_failure();
                error_log('MongoDB availability error: ' . get_class($e) . ': ' . $e->getMessage());
                circuit_breaker_unavailable_response(
                    'mongodb',
                    'Database is temporarily unavailable. Please retry shortly.',
                    'service_unavailable'
                );
            }
            // Non-availability errors (duplicate key, validation, etc.) are
            // returned to the caller unchanged; they are not service outages.
            throw $e;
        }
    }

    public function getCollectionName(): string
    {
        return $this->collection->getCollectionName();
    }

    public function getDatabaseName(): string
    {
        return $this->collection->getDatabaseName();
    }

    public function getNamespace(): string
    {
        return $this->collection->getNamespace();
    }
}

function getCollection(string $collectionName): JptCollection {
    global $db;
    return new JptCollection($db->selectCollection($collectionName));
}

function getDatabase(): \MongoDB\Database {
    global $db;
    return $db;
}

function getMongoClient(): \MongoDB\Client {
    global $client;
    return $client;
}

function docToArray(array $doc): array {
    if (isset($doc['_id']) && $doc['_id'] instanceof \MongoDB\BSON\ObjectId) {
        $doc['_id'] = (string) $doc['_id'];
    }
    return $doc;
}

function docsToArray(array $docs): array {
    return array_map('docToArray', $docs);
}

function strToObjectId($id): ?\MongoDB\BSON\ObjectId {
    if (!is_string($id) || $id === '' || !\MongoDB\BSON\ObjectId::isValid($id)) {
        return null;
    }
    return new \MongoDB\BSON\ObjectId($id);
}

/**
 * Recursively convert BSON types into JSON-friendly scalars.
 */
function normalize_bson($value)
{
    if ($value instanceof \MongoDB\BSON\ObjectId) {
        return (string) $value;
    }
    if ($value instanceof \MongoDB\BSON\UTCDateTime) {
        return $value->toDateTime()->format('Y-m-d H:i:s');
    }
    if ($value instanceof \DateTimeInterface) {
        return $value->format('Y-m-d H:i:s');
    }
    if (is_array($value)) {
        $out = [];
        foreach ($value as $k => $v) {
            $out[$k] = normalize_bson($v);
        }
        // The frontend types every public id as `id: number`. Expose the
        // integer `legacy_id` as `id` on every document-shaped array.
        if (isset($out['legacy_id']) && !array_key_exists('id', $out)) {
            $out['id'] = (int) $out['legacy_id'];
        }
        return $out;
    }
    if ($value instanceof \Traversable) {
        return normalize_bson(iterator_to_array($value));
    }
    return $value;
}

/** Emit a JSON response with BSON values normalised. */
function json_out($data, int $flags = 0): void
{
    echo json_encode(normalize_bson($data), $flags);
}

function getDbType(): string {
    return 'mongodb';
}

function getDbConnection() {
    global $db;
    return $db;
}

/**
 * Allocate the next integer public id for a collection.
 *
 * The whole application speaks in integer ids (the frontend types everything
 * as `id: number`), so every document carries a `legacy_id`. A dedicated
 * counters collection hands out monotonically increasing values.
 */
function db_next_legacy_id(string $collectionName): int
{
    $counters = getCollection('counters');
    $col = getCollection($collectionName);
    $max = 0;
    foreach ($col->find([], [
        'sort' => ['legacy_id' => -1],
        'limit' => 100,
        'projection' => ['legacy_id' => 1],
    ]) as $doc) {
        $max = max($max, (int) ($doc['legacy_id'] ?? 0));
    }

    $counters->updateOne(
        ['_id' => $collectionName],
        ['$max' => ['seq' => $max]],
        ['upsert' => true]
    );

    $result = $counters->findOneAndUpdate(
        ['_id' => $collectionName],
        ['$inc' => ['seq' => 1]],
        ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
    );

    return (int) ($result['seq'] ?? 1);
}

/**
 * Insert a document, assigning its integer `legacy_id`.
 *
 * Optional $writeConcern: ['w' => 'majority', 'wtimeout' => 10000]
 * for critical operations (payments, audit logs).
 *
 * @return array{id:int,_id:\MongoDB\BSON\ObjectId}
 */
function db_insert(string $collectionName, array $doc, array $writeConcern = []): array
{
    if (empty($doc['legacy_id'])) {
        $doc['legacy_id'] = db_next_legacy_id($collectionName);
    }

    if (empty($doc['created_at'])) {
        $doc['created_at'] = new DateTime();
    }
    if (empty($doc['updated_at'])) {
        $doc['updated_at'] = new DateTime();
    }

    $options = [];
    if (!empty($writeConcern)) {
        $options['writeConcern'] = new \MongoDB\Driver\WriteConcern(
            $writeConcern['w'] ?? 'majority',
            isset($writeConcern['wtimeout']) ? (int) $writeConcern['wtimeout'] : 10000
        );
    }

    $result = getCollection($collectionName)->insertOne($options + $doc);

    return [
        'id' => (int) $doc['legacy_id'],
        '_id' => $result->getInsertedId(),
    ];
}

function db_find(string $collectionName, int $id): ?array
{
    return getCollection($collectionName)->findOne(['legacy_id' => $id]);
}

function db_update(string $collectionName, int $id, array $set): bool
{
    $set['updated_at'] = new DateTime();
    $result = getCollection($collectionName)->updateOne(
        ['legacy_id' => $id],
        ['$set' => $set]
    );
    return $result->getMatchedCount() > 0;
}

/**
 * Convert a request value (numeric id, numeric string, or ObjectId string)
 * into an integer legacy id. Returns null when it is not usable.
 */
function to_legacy_id($value): ?int
{
    if ($value === null || $value === '') {
        return null;
    }
    if ($value instanceof \MongoDB\BSON\ObjectId) {
        return null;
    }
    if (is_int($value)) {
        return $value > 0 ? $value : null;
    }
    if (is_numeric($value)) {
        $int = (int) $value;
        return $int > 0 ? $int : null;
    }
    return null;
}