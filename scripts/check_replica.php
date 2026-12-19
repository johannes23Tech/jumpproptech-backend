<?php
// scripts/check_replica.php - Check MongoDB Atlas replica-set status
//
// Requires: MongoDB PHP Library, environment variables configured

require_once __DIR__ . '/../config/db.php';

try {
    $client = getMongoClient();
    
    // Get replica set status (must run against admin database)
    $cursor = $client->selectDatabase("admin")->command(["replSetGetStatus" => 1]);
    $result = $cursor->toArray();
    
    echo "=== MongoDB Atlas Replica-Set Status ===\n\n";
    
    echo "My State: " . $result["myState"] . "\n\n";
    
    echo "Member Status:\n";
    echo str_pad("Host", 40) . str_pad("State", 15) . str_pad("Health", 10) . "\n";
    echo str_repeat("-", 65) . "\n";
    
    foreach ($result["members"] as $member) {
        $host = $member["name"];
        $state = $member["stateStr"] ?? "unknown";
        $health = $member["health"] ?? "unknown";
        $stateNum = $member["state"] ?? 0;
        
        // Color-code (we'll just use text)
        echo str_pad($host, 40) . str_pad($state, 15) . str_pad($health, 10) . "\n";
    }
    
    echo "\n";
    
    // Check if primary is healthy
    $primaryFound = false;
    foreach ($result["members"] as $member) {
        if ($member["stateStr"] === "PRIMARY") {
            $primaryFound = true;
            echo "✓ Primary node: " . $member["name"] . "\n";
            echo "  Priority: " . ($member["priority"] ?? "N/A") . "\n";
            echo "  Votes: " . ($member["votes"] ?? "N/A") . "\n";
        }
    }
    
    if (!$primaryFound) {
        echo "✗ No PRIMARY node found!\n";
    }
    
    echo "\n";
    
    // Check version info
    $ver = $client->selectDatabase("jumpproptech")->command(["buildInfo" => 1]);
    $verArray = $ver->toArray();
    echo "MongoDB Version: " . $verArray["version"] . "\n";
    echo "Server Time: " . date('Y-m-d H:i:s', $verArray["localTime"] / 1000) . "\n";
    
} catch (Throwable $e) {
    echo "✗ Error checking replica set: " . $e->getMessage() . "\n";
    exit(1);
}