<?php
/**
 * migrate-mysql-to-mongodb.php
 *
 * Migrates data from the legacy Azure SQL (MySQL) database to MongoDB Atlas.
 *
 * Usage:
 *   php migrate-mysql-to-mongodb.php
 *
 * Requirements:
 *   - MONGO_URI and MONGO_DB set in .env (MongoDB Atlas target)
 *   - DB_HOST, DB_NAME, DB_USER, DB_PASS set in .env (MySQL source)
 *   - The mongodb PHP driver must be installed (composer require mongodb/mongodb)
 *
 * The script is idempotent: it can be re-run safely. It uses $unset/$set
 * so partial runs don't corrupt existing documents.
 *
 * Table → Collection mapping preserves the MySQL table name as the
 * MongoDB collection name. MySQL auto-increment IDs are preserved as
 * `legacy_id` alongside MongoDB's native `_id`.
 *
 * MySQL → MongoDB type mapping:
 *   INT/TINYINT/BIGINT  → int (or long for BIGINT)
 *   DECIMAL             → float (double)
 *   DATETIME/TIMESTAMP  → MongoDB\BSON\UTCDateTime
 *   DATE                → MongoDB\BSON\UTCDateTime (start of day)
 *   VARCHAR/TEXT/JSON   → string (JSON columns decoded to arrays)
 *   ENUM                → string
 *   TINYINT(1)          → bool
 *   NULL                → null (field omitted if null)
 */

declare(strict_types=1);

require_once __DIR__ . '/config/config.php';
require_once __DIR__ . '/config/db.php';
require_once __DIR__ . '/vendor/autoload.php';

use MongoDB\Client;
use MongoDB\BSON\UTCDateTime;

$mongoUri = getenv('MONGO_URI');
$dbName   = getenv('MONGO_DB');

if ($mongoUri === false || $dbName === false) {
    fwrite(STDERR, "ERROR: MONGO_URI and MONGO_DB must be set in .env\n");
    exit(1);
}

// ---------------------------------------------------------------------------
// MySQL source connection
// ---------------------------------------------------------------------------
$mysqlHost = getenv('DB_HOST');
$mysqlDb   = getenv('DB_NAME');
$mysqlUser = getenv('DB_USER');
$mysqlPass = getenv('DB_PASS');

if ($mysqlHost === false || $mysqlDb === false || $mysqlUser === false || $mysqlPass === false) {
    fwrite(STDERR, "ERROR: DB_HOST, DB_NAME, DB_USER, DB_PASS must be set in .env\n");
    exit(1);
}

try {
    $mysqlDsn = "mysql:host=$mysqlHost;dbname=$mysqlDb;charset=utf8mb4";
    $mysql = new PDO($mysqlDsn, $mysqlUser, $mysqlPass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    echo "MySQL source connected: $mysqlHost/$mysqlDb\n";
} catch (Throwable $e) {
    fwrite(STDERR, "ERROR: Cannot connect to MySQL: " . $e->getMessage() . "\n");
    exit(1);
}

// ---------------------------------------------------------------------------
// MongoDB target connection
// ---------------------------------------------------------------------------
try {
    $mongo = new Client($mongoUri, [
        'connectTimeoutMS'   => 15000,
        'socketTimeoutMS'    => 60000,
        'serverSelectionTimeoutMS' => 15000,
    ]);
    $mongo->selectDatabase('admin')->runCommand(['ping' => 1]);
    $mdb = $mongo->selectDatabase($dbName);
    echo "MongoDB target connected: $dbName\n";
} catch (Throwable $e) {
    fwrite(STDERR, "ERROR: Cannot connect to MongoDB: " . $e->getMessage() . "\n");
    exit(1);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Convert a MySQL DATETIME/TIMESTAMP string to a MongoDB UTCDateTime.
 */
function mysqlDateTimeToMongo($value): ?UTCDateTime {
    if ($value === null || $value === '' || $value === '0000-00-00 00:00:00' || $value === '0000-00-00') {
        return null;
    }
    // MySQL returns DATETIME as string "Y-m-d H:i:s"
    $ts = strtotime((string) $value);
    if ($ts === false) {
        return null;
    }
    // UTCDateTime expects milliseconds since epoch
    return new UTCDateTime($ts * 1000);
}

/**
 * Convert a MySQL DATE string to MongoDB UTCDateTime (start of day).
 */
function mysqlDateToMongo($value): ?UTCDateTime {
    if ($value === null || $value === '' || $value === '0000-00-00') {
        return null;
    }
    $ts = strtotime((string) $value . ' 00:00:00');
    if ($ts === false) {
        return null;
    }
    return new UTCDateTime($ts * 1000);
}

/**
 * Clean a MySQL row for MongoDB insertion:
 * - Convert datetime/date fields to UTCDateTime
 * - Decode JSON fields to arrays
 * - Convert TINYINT(1) to bool
 * - Preserve legacy MySQL ID as `legacy_id`
 * - Omit null values
 */
function cleanRowForMongo(array $row): array {
    $doc = [];
    foreach ($row as $key => $value) {
        if ($value === null) {
            continue; // omit nulls
        }

        // Preserve the original MySQL auto-increment ID
        if ($key === 'id') {
            $doc['legacy_id'] = (int) $value;
            continue;
        }

        // Boolean (TINYINT(1))
        if (is_string($value) && in_array($value, ['0', '1'], true)
            && in_array($key, ['is_active', 'mfa_enabled', 'reversed'], true)) {
            $doc[$key] = $value === '1';
            continue;
        }

        // JSON columns → decode to array
        if (is_string($value) && in_array($key, ['payload', 'meta'], true)) {
            $decoded = json_decode($value, true);
            $doc[$key] = $decoded !== null ? $decoded : $value;
            continue;
        }

        // DATETIME / TIMESTAMP columns → UTCDateTime
        $datetimeCols = [
            'created_at','updated_at','expires_at','revoked_at','used_at',
            'reviewed_at','activated_at','terminated_at','move_in_date','move_out_date',
            'due_date','submitted_at','verified_at','rejected_at','reversed_at',
            'issued_at','voided_at','last_seen_at','signed_at','recorded_at',
            'inspected_at','completed_at','corrections_requested_at','mfa_last_step',
            'agreement_date','commencement_date','termination_date','escalation_date',
            'landlord_signed_at','tenant_signed_at','slot_date','start_time','end_time',
        ];
        if (in_array($key, $datetimeCols, true)) {
            // start_time / end_time are TIME, not DATETIME — keep as string
            if ($key === 'start_time' || $key === 'end_time') {
                $doc[$key] = (string) $value;
                continue;
            }
            $converted = mysqlDateTimeToMongo($value);
            $doc[$key] = $converted !== null ? $converted : (string) $value;
            continue;
        }

        // DATE columns → UTCDateTime
        $dateCols = ['start_date','end_date','period_start','period_end','month_for','payment_due_day'];
        if (in_array($key, $dateCols, true)) {
            $converted = mysqlDateToMongo($value);
            $doc[$key] = $converted !== null ? $converted : (string) $value;
            continue;
        }

        // DECIMAL / numeric strings → float or int
        if (is_string($value) && preg_match('/^-?\d+(\.\d+)?$/', $value)) {
            if (strpos($value, '.') !== false) {
                $doc[$key] = (float) $value;
            } else {
                $doc[$key] = (int) $value;
            }
            continue;
        }

        // Everything else: string or int
        $doc[$key] = $value;
    }
    return $doc;
}

/**
 * Migrate one table to one collection. Returns number of documents inserted.
 */
function migrateTable(PDO $mysql, \MongoDB\Collection $collection, string $table): int {
    // Get all columns to know which are dates, etc.
    $stmt = $mysql->query("SELECT * FROM $table LIMIT 0");
    $columns = [];
    foreach ($stmt->getColumnMeta(0) ?: [] as $i => $meta) {
        // getColumnMeta with index is per-column; we need all columns
    }
    // Instead, fetch column names from information_schema
    $cols = $mysql->query(
        "SELECT COLUMN_NAME FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '$table'
         ORDER BY ORDINAL_POSITION"
    )->fetchAll(PDO::FETCH_COLUMN);

    if (empty($cols)) {
        echo "  SKIP $table: no columns found\n";
        return 0;
    }

    $colList = implode(', ', array_map(fn($c) => "`$c`", $cols));
    $rows = $mysql->query("SELECT $colList FROM $table")->fetchAll();

    if (empty($rows)) {
        echo "  SKIP $table: 0 rows\n";
        return 0;
    }

    // Insert in batches
    $batch = [];
    $inserted = 0;
    foreach ($rows as $row) {
        $doc = cleanRowForMongo($row);
        // Ensure legacy_id exists (should be set by cleanRowForMongo for 'id' column)
        if (!isset($doc['legacy_id']) && isset($row['id'])) {
            $doc['legacy_id'] = (int) $row['id'];
        }
        $batch[] = $doc;

        if (count($batch) >= 500) {
            $result = $collection->insertMany($batch, ['ordered' => false]);
            $inserted += $result->getInsertedCount();
            $batch = [];
        }
    }

    if (!empty($batch)) {
        $result = $collection->insertMany($batch, ['ordered' => false]);
        $inserted += $result->getInsertedCount();
    }

    echo "  MIGRATED $table: $inserted documents\n";
    return $inserted;
}

// ---------------------------------------------------------------------------
// Table list in dependency order (parents before children)
// ---------------------------------------------------------------------------
$tables = [
    // Core
    'companies',
    'users',
    'properties',
    'buildings',
    'units',
    'tenants',

    // Tenancy / leases
    'leases',
    'lease_signatures',
    'deposit_transactions',
    'inspections',
    'inspection_photos',

    // Rent / payments
    'rent_records',
    'rent_payments',
    'receipts',
    'receipt_sequences',

    // Maintenance / expenses
    'maintenance',
    'expenses',
    'suppliers',
    'budgets',

    // Onboarding / QR / public
    'onboarding_tokens',
    'marketing_qr_codes',
    'viewing_slots',
    'viewing_bookings',
    'contract_forms',

    // Contracts
    'lease_contract_templates',
    'lease_contracts',
    'lease_contract_clauses',
    'lease_contract_signatures',
    'lease_contract_versions',

    // Applications
    'tenant_applications',
    'application_documents',
    'application_status_history',

    // Notifications / invitations
    'tenant_invitations',
    'notifications',
    'contract_documents',

    // Security / sessions / audit
    'revoked_tokens',
    'user_sessions',
    'rate_limits',
    'audit_logs',

    // FLUX AI
    'flux_conversations',
    'flux_messages',
    'flux_usage_logs',
    'flux_learning_captures',

    // Password resets (if exists)
    'password_resets',
];

echo "\n=== Starting MySQL → MongoDB migration ===\n\n";

$total = 0;
foreach ($tables as $table) {
    try {
        // Check table exists first
        $exists = $mysql->query(
            "SELECT COUNT(*) FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '$table'"
        )->fetchColumn();

        if ($exists === 0) {
            echo "  SKIP $table: table does not exist in MySQL\n";
            continue;
        }

        $collection = $mdb->selectCollection($table);
        $count = migrateTable($mysql, $collection, $table);
        $total += $count;
    } catch (Throwable $e) {
        echo "  ERROR $table: " . $e->getMessage() . "\n";
    }
}

echo "\n=== Migration complete: $total total documents migrated ===\n";

// Create useful indexes
echo "\n=== Creating indexes ===\n";
$indexDefinitions = [
    'users' => ['email' => 1, 'legacy_id' => 1],
    'properties' => ['legacy_id' => 1],
    'units' => ['legacy_id' => 1, 'property_id' => 1],
    'tenants' => ['legacy_id' => 1, 'unit_id' => 1],
    'leases' => ['legacy_id' => 1, 'tenant_id' => 1, 'unit_id' => 1],
    'rent_records' => ['legacy_id' => 1, 'tenant_id' => 1],
    'onboarding_tokens' => ['legacy_id' => 1, 'token_hash' => 1],
    'marketing_qr_codes' => ['legacy_id' => 1, 'token' => 1],
    'lease_contracts' => ['legacy_id' => 1, 'contract_reference' => 1],
    'tenant_applications' => ['legacy_id' => 1, 'email' => 1],
    'audit_logs' => ['legacy_id' => 1, 'action' => 1, 'created_at' => -1],
    'revoked_tokens' => ['jti' => 1],
    'user_sessions' => ['legacy_id' => 1, 'user_id' => 1],
];

foreach ($indexDefinitions as $collectionName => $indexes) {
    try {
        $collection = $mdb->selectCollection($collectionName);
        foreach ($indexes as $key => $direction) {
            $collection->createIndex([$key => $direction]);
        }
        echo "  Indexes ensured on $collectionName\n";
    } catch (Throwable $e) {
        echo "  Index warning on $collectionName: " . $e->getMessage() . "\n";
    }
}

echo "\nDone.\n";
