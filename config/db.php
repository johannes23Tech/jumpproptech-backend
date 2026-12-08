<?php
// config/db.php
// Database connection - Supports both MySQL (legacy) and MongoDB (new)
// Auto-detects based on MONGO_URI env var presence

require_once __DIR__ . '/config.php';

// Try MongoDB first (new primary database)
$mongoUri = getenv('MONGO_URI');
$dbName = getenv('MONGO_DB');

if ($mongoUri !== false && $dbName !== false) {
    require_once __DIR__ . '/mongodb.php';
    $conn = $db; // MongoDB database object
    $dbType = 'mongodb';
} else {
    // Fallback to MySQL PDO (legacy)
    $host = getenv('DB_HOST');
    $db_name = getenv('DB_NAME');
    $username = getenv('DB_USER');
    $password = getenv('DB_PASS');

    if ($host === false || $db_name === false || $username === false || $password === false) {
        http_response_code(500);
        echo json_encode(["error" => "Service temporarily unavailable."]);
        exit();
    }

    try {
        $dsn = "mysql:host=$host;dbname=$db_name;charset=utf8mb4";

        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
        ];

        $caFile = __DIR__ . '/../DigiCertGlobalRootG2.crt.pem';
        if (stripos($host, 'azure') !== false && file_exists($caFile)) {
            $options[PDO::MYSQL_ATTR_SSL_CA] = $caFile;
            $options[PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] = true;
        }

        $conn = new PDO($dsn, $username, $password, $options);
        $dbType = 'mysql';
    } catch(PDOException $e) {
        http_response_code(500);
        error_log('Database connection failed: ' . $e->getMessage());
        echo json_encode(["error" => "Database connection failed."]);
        exit();
    }
}

/**
 * Get the database type being used ('mongodb' or 'mysql')
 * @return string
 */
function getDbType(): string {
    global $dbType;
    return $dbType ?? 'mysql';
}

/**
 * Get the database connection
 * @return \MongoDB\Database|\PDO
 */
function getDbConnection() {
    global $db, $conn, $dbType;
    if ($dbType === 'mongodb') {
        return $db;
    }
    return $conn;
}

/**
 * Get a MongoDB collection by name
 * @param string $collectionName
 * @return \MongoDB\Collection|null
 */
if (!function_exists('getCollection')) {
    function getCollection(string $collectionName): ?\MongoDB\Collection {
        global $dbType, $db;
        if ($dbType === 'mongodb') {
            return $db->selectCollection($collectionName);
        }
        return null;
    }
}

/**
 * Convert MongoDB document to array with _id as string
 * @param array $doc
 * @return array
 */
if (!function_exists('docToArray')) {
    function docToArray(array $doc): array {
        if (isset($doc['_id']) && $doc['_id'] instanceof \MongoDB\BSON\ObjectId) {
            $doc['_id'] = (string) $doc['_id'];
        }
        return $doc;
    }
}

/**
 * Convert array of documents to arrays
 * @param array $docs
 * @return array
 */
if (!function_exists('docsToArray')) {
    function docsToArray(array $docs): array {
        return array_map('docToArray', $docs);
    }
}

/**
 * Convert string ID to MongoDB ObjectId
 * @param string $id
 * @return \MongoDB\BSON\ObjectId|null
 */
if (!function_exists('strToObjectId')) {
    function strToObjectId(string $id): ?\MongoDB\BSON\ObjectId {
        if (empty($id) || !\MongoDB\BSON\ObjectId::isValid($id)) {
            return null;
        }
        return new \MongoDB\BSON\ObjectId($id);
    }
}
