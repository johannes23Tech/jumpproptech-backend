<?php
// config/mongodb.php
// MongoDB connection for Jump PropTech backend
// Replaces MySQL PDO connection with MongoDB Atlas cloud database

require_once __DIR__ . '/config.php';

require_once __DIR__ . '/../vendor/autoload.php';

use MongoDB\Client;
use MongoDB\Exception\ConnectionException;

$mongoUri = getenv('MONGO_URI');
$dbName = getenv('MONGO_DB');

if ($mongoUri === false || $dbName === false) {
    http_response_code(500);
    echo json_encode(["error" => "MongoDB configuration missing. Set MONGO_URI and MONGO_DB env vars."]);
    exit();
}

try {
    $client = new Client($mongoUri, [
        'connectTimeoutMS' => 10000,
        'socketTimeoutMS' => 30000,
        'serverSelectionTimeoutMS' => 10000,
    ]);
    
    // Test connection
    $client->selectDatabase($dbName)->runCommand(['ping' => 1]);
    
    $db = $client->selectDatabase($dbName);
    
} catch (Throwable $e) {
    http_response_code(500);
    error_log('MongoDB connection failed: ' . $e->getMessage());
    echo json_encode(["error" => "Database connection failed."]);
    exit();
}

/**
 * Get a MongoDB collection by name
 * @param string $collectionName
 * @return \MongoDB\Collection
 */
function getCollection(string $collectionName): \MongoDB\Collection {
    global $db;
    return $db->selectCollection($collectionName);
}

/**
 * Get the MongoDB database instance
 * @return \MongoDB\Database
 */
function getDatabase(): \MongoDB\Database {
    global $db;
    return $db;
}

/**
 * Get the MongoDB client instance
 * @return \MongoDB\Client
 */
function getMongoClient(): \MongoDB\Client {
    global $client;
    return $client;
}

/**
 * Convert MongoDB document to array with _id as string
 * @param array $doc
 * @return array
 */
function docToArray(array $doc): array {
    if (isset($doc['_id']) && $doc['_id'] instanceof \MongoDB\BSON\ObjectId) {
        $doc['_id'] = (string) $doc['_id'];
    }
    return $doc;
}

/**
 * Convert array of documents
 * @param array $docs
 * @return array
 */
function docsToArray(array $docs): array {
    return array_map('docToArray', $docs);
}

/**
 * Convert string ID to MongoDB ObjectId
 * @param string $id
 * @return \MongoDB\BSON\ObjectId|null
 */
function strToObjectId(string $id): ?\MongoDB\BSON\ObjectId {
    if (empty($id) || !\MongoDB\BSON\ObjectId::isValid($id)) {
        return null;
    }
    return new \MongoDB\BSON\ObjectId($id);
}

/**
 * Find active onboarding token (MongoDB version)
 * @param \MongoDB\Database $db
 * @param string $token
 * @return array|null
 */
function onboarding_find_active_token_mongo(\MongoDB\Database $db, string $token): ?array {
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        return null;
    }

    $tokensCollection = $db->selectCollection('onboarding_tokens');
    $unitsCollection = $db->selectCollection('units');
    $propertiesCollection = $db->selectCollection('properties');
    $buildingsCollection = $db->selectCollection('properties'); // buildings are in properties collection

    $tokenDoc = $tokensCollection->findOne([
        'token_hash' => hash('sha256', $token),
        'revoked_at' => null,
        'used_at' => null,
        'expires_at' => ['$gt' => new DateTime()]
    ]);

    if (!$tokenDoc) {
        return null;
    }

    $unitDoc = $unitsCollection->findOne(['_id' => $tokenDoc['unit_id']]);
    if (!$unitDoc || !empty($unitDoc['archived_at'])) {
        return null;
    }

    $propertyDoc = $propertiesCollection->findOne(['_id' => $unitDoc['property_id']]);
    $propertyName = $propertyDoc['name'] ?? '';
    $propertyAddress = $propertyDoc['address'] ?? null;

    $buildingName = null;
    if (isset($unitDoc['building_id']) && $unitDoc['building_id'] instanceof \MongoDB\BSON\ObjectId) {
        $buildingDoc = $propertiesCollection->findOne(['_id' => $unitDoc['building_id']]);
        if ($buildingDoc) {
            $buildingName = $buildingDoc['name'] ?? null;
        }
    }

    return [
        'token_id' => (string) $tokenDoc['_id'],
        'unit_id' => (string) $tokenDoc['unit_id'],
        'expires_at' => $tokenDoc['expires_at'],
        'unit_number' => $unitDoc['unit_number'],
        'monthly_rent' => $unitDoc['monthly_rent'] ?? 0,
        'archived_at' => $unitDoc['archived_at'],
        'property_name' => $propertyName,
        'property_address' => $propertyAddress,
        'building_name' => $buildingName,
    ];
}
