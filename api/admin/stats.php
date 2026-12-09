<?php
// api/admin/stats.php
//
// Internal system overview for authorised administrators. The retired SaaS
// subscription metrics are no longer returned as the primary figures.

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../middleware/check_role.php';

$user = authenticate();
permission_require((array) $user, 'settings.manage');

$usersCol = getCollection('users');
$propertiesCol = getCollection('properties');
$unitsCol = getCollection('units');
$rentCol = getCollection('rent_records');

$staff = (int) $usersCol->countDocuments(['role' => ['$ne' => 'tenant']]);
$properties = (int) $propertiesCol->countDocuments();
$units = (int) $unitsCol->countDocuments();

$rent = 0.0;
foreach ($rentCol->find(['status' => 'Paid'], ['projection' => ['amount' => 1]]) as $row) {
    $rent += (float) ($row['amount'] ?? 0);
}

$recentStaff = [];
foreach ($usersCol->find(
    ['role' => ['$ne' => 'tenant']],
    ['sort' => ['created_at' => -1], 'limit' => 5, 'projection' => [
        'legacy_id' => 1, 'full_name' => 1, 'email' => 1, 'created_at' => 1,
        'role' => 1, 'staff_role' => 1, 'is_active' => 1,
    ]]
) as $staffDoc) {
    $staffDoc = docToArray($staffDoc);
    $staffDoc['id'] = (int) ($staffDoc['legacy_id'] ?? 0);
    $recentStaff[] = $staffDoc;
}

json_out([
    // total_landlords is kept as a compatibility alias for older clients.
    "total_staff" => $staff,
    "total_landlords" => $staff,
    "total_properties" => $properties,
    "total_units" => $units,
    "total_rent_processed" => round($rent, 2),
    "recent_signups" => $recentStaff,
]);
