<?php
// scripts/verify_backup.php — Verify database health indicators and backup readiness.
//
// Full backup/restore verification requires the Atlas console or mongodump.
// This script checks live health indicators: collection counts, index sanity,
// and replica set status (when the user has clusterMonitor privileges).

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("This script must be run from the command line.\n");
}

require_once __DIR__ . '/../config/db.php';

$exitCode = 0;

try {
    $client = getMongoClient();
    $db = getDatabase();

    $collections = [
        'users', 'tenants', 'properties', 'units', 'leases',
        'rent_records', 'rent_payments', 'maintenance', 'notifications',
        'audit_logs', 'rate_limits', 'user_sessions',
    ];

    echo "Collection document counts:\n";
    foreach ($collections as $col) {
        try {
            $count = $db->selectCollection($col)->countDocuments([]);
            $indexes = iterator_to_array($db->selectCollection($col)->listIndexes());
            echo "  {$col}: {$count} documents, " . count($indexes) . " indexes\n";
        } catch (Throwable $e) {
            $exitCode = 1;
            echo "  {$col}: ERROR — " . $e->getMessage() . "\n";
        }
    }

    // Replica set status requires the clusterMonitor role on Atlas; skip
    // gracefully when the application user lacks it.
    echo "\nReplica set status:\n";
    try {
        $rsStatus = $client->selectDatabase('admin')->command(['replSetGetStatus' => 1])->toArray();
        $members = $rsStatus[0]['members'] ?? [];
        if ($members === []) {
            echo "  Unavailable (not a replica set or no permission).\n";
        } else {
            foreach ($members as $member) {
                $name = $member['name'] ?? 'unknown';
                $state = $member['stateStr'] ?? 'unknown';
                $health = !empty($member['health']) ? 'ok' : 'UNHEALTHY';
                echo "  {$name}: {$state} ({$health})\n";
                if (($member['stateStr'] ?? '') !== 'PRIMARY' && empty($member['health'])) {
                    $exitCode = 1;
                }
            }
        }
    } catch (Throwable $e) {
        echo "  Skipped: " . $e->getMessage() . "\n";
    }

    echo "\nKey user-related counts:\n";
    $usersCol = $db->selectCollection('users');
    echo "  Active users: " . $usersCol->countDocuments(['is_active' => true]) . "\n";
    echo "  Total users: " . $usersCol->countDocuments([]) . "\n";

    echo "\nHealth indicator check complete.\n";
    echo "Note: Full backup/restore verification requires the Atlas console (Backup → restore drill).\n";
} catch (Throwable $e) {
    $exitCode = 1;
    echo "Error: " . $e->getMessage() . "\n";
}

exit($exitCode);
