<?php
// Backfill integer legacy IDs on existing documents before enforcing ID invariants.

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("This script must be run from the command line.\n");
}

$arguments = array_slice($argv, 1);
$runQa = in_array('--qa', $arguments, true);
$allowProduction = in_array('--allow-production', $arguments, true);
if (count($arguments) !== 1 || ($runQa && $allowProduction)) {
    fwrite(STDERR, "Usage: php scripts/backfill_legacy_ids.php --qa\n");
    fwrite(STDERR, "       php scripts/backfill_legacy_ids.php --allow-production (with MONGO_DB=jumpproptech)\n");
    exit(2);
}

if ($runQa) {
    putenv('MONGO_DB=jumpproptech_qa');
    $_ENV['MONGO_DB'] = 'jumpproptech_qa';
}

require_once __DIR__ . '/../config/config.php';

$databaseName = getenv('MONGO_DB');
if ($databaseName !== 'jumpproptech_qa' && !($allowProduction && $databaseName === 'jumpproptech')) {
    fwrite(STDERR, "Refusing to run: select jumpproptech_qa, or explicitly allow jumpproptech for deployment.\n");
    exit(2);
}

require_once __DIR__ . '/../config/db.php';
if (getDatabase()->getDatabaseName() !== $databaseName) {
    fwrite(STDERR, "Refusing to run: connected database does not match the selected database.\n");
    exit(2);
}

$collections = [
    'users', 'properties', 'units', 'tenants', 'leases', 'rent_records',
    'expenses', 'maintenance', 'messages', 'contractors', 'receipts',
    'rent_payments', 'notifications', 'payments',
];

$updated = 0;
foreach ($collections as $name) {
    $collection = getCollection($name);
    foreach ($collection->find([], ['sort' => ['_id' => 1]]) as $document) {
        $legacyId = $document['legacy_id'] ?? null;
        if (is_int($legacyId) && $legacyId > 0) {
            continue;
        }

        $filter = ['_id' => $document['_id']];
        if (array_key_exists('legacy_id', $document)) {
            $filter['legacy_id'] = $document['legacy_id'];
        } else {
            $filter['legacy_id'] = ['$exists' => false];
        }
        $result = $collection->updateOne($filter, ['$set' => ['legacy_id' => db_next_legacy_id($name)]]);
        if ($result->getModifiedCount() === 1) {
            $updated++;
        } else {
            fwrite(STDERR, "Document changed during migration in {$name}; rerun the migration.\n");
            exit(1);
        }
    }

    foreach ($collection->find([], ['projection' => ['legacy_id' => 1]]) as $document) {
        $legacyId = $document['legacy_id'] ?? null;
        if (!is_int($legacyId) || $legacyId < 1) {
            fwrite(STDERR, "Invalid legacy_id remains in {$name}; migration incomplete.\n");
            exit(1);
        }
    }
}

echo "Backfilled {$updated} document(s) in {$databaseName}.\n";
