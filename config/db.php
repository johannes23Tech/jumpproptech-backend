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
    ]);
    $db = $client->selectDatabase($dbName);
} catch (Throwable $e) {
    http_response_code(500);
    error_log('MongoDB connection failed: ' . $e->getMessage());
    echo json_encode(["error" => "Database connection failed."]);
    exit();
}

function getCollection(string $collectionName): \MongoDB\Collection {
    global $db;
    return $db->selectCollection($collectionName);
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

function strToObjectId(string $id): ?\MongoDB\BSON\ObjectId {
    if (empty($id) || !\MongoDB\BSON\ObjectId::isValid($id)) {
        return null;
    }
    return new \MongoDB\BSON\ObjectId($id);
}

function getDbType(): string {
    return 'mongodb';
}

function getDbConnection() {
    global $db;
    return $db;
}
