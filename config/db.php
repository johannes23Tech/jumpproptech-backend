<?php
// config/db.php — MongoDB only (Azure/MySQL removed)
require_once __DIR__ . '/config.php';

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
        foreach ($args as $i => $arg) {
            $args[$i] = mongo_convert($arg);
        }
        return $this->collection->{$name}(...$args);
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
    $counter = $counters->findOne(['_id' => $collectionName]);

    if ($counter === null) {
        // Bootstrap from the highest existing id so we never collide.
        $col = getCollection($collectionName);
        $highest = $col->find([], [
            'sort' => ['legacy_id' => -1],
            'limit' => 1,
            'projection' => ['legacy_id' => 1],
        ])->current();
        $max = $highest ? (int) ($highest['legacy_id'] ?? 0) : 0;
        $counters->updateOne(
            ['_id' => $collectionName],
            ['$setOnInsert' => ['seq' => $max]],
            ['upsert' => true]
        );
    }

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
 * @return array{id:int,_id:\MongoDB\BSON\ObjectId}
 */
function db_insert(string $collectionName, array $doc): array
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

    $result = getCollection($collectionName)->insertOne($doc);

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