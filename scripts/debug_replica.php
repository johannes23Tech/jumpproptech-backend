<?php
require "config/db.php";
$client = getMongoClient();
$cursor = $client->selectDatabase("admin")->command(["replSetGetStatus" => 1]);
$arr = $cursor->toArray();

// Print the full structure
echo "Full structure:\n";
print_r($arr);

// Check if it's indexed differently
echo "\nFirst element keys:\n";
$first = $arr[0] ?? null;
if ($first) {
    echo "Has 'myState': " . (isset($first["myState"]) ? $first["myState"] : "NO") . "\n";
    echo "Has 'members': " . (isset($first["members"]) ? "YES" : "NO") . "\n";
    if (isset($first["members"])) {
        echo "Members count: " . count($first["members"]) . "\n";
        foreach ($first["members"] as $m) {
            echo "  - " . $m["name"] . " -> " . ($m["stateStr"] ?? "no stateStr") . "\n";
        }
    }
}