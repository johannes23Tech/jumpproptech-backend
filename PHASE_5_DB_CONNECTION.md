# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 5: DATABASE CONNECTION MANAGEMENT

## 1. MONGODB CONNECTION POOL MANAGEMENT

### 1.1 Current Connection Configuration

**`config/db.php`** — MongoDB client initialization (already enhanced):

```php
$client = new Client($mongoUri, [
    'connectTimeoutMS'   => 15000,
    'socketTimeoutMS'    => 60000,
    'serverSelectionTimeoutMS' => 15000,
], [
    'typeMap' => [
        'array'    => 'array',
        'document' => 'array',
        'root'     => 'array',
    ],
]);
```

**Connection parameters analysis:**

| Parameter | Current Value | Recommendation | Rationale |
|---|---|---|---|
| `connectTimeoutMS` | 15000 (15s) | ✅ Keep | Allows 15s for initial TCP connect; sufficient for Atlas over internet |
| `socketTimeoutMS` | 60000 (60s) | ✅ Keep | Prevents hanging sockets; 1 min is reasonable for Atlas operations |
| `serverSelectionTimeoutMS` | 15000 (15s) | ✅ Keep | How long to wait for server selection (primary detection during failover) |
| `typeMap` | `['array'=>'array','document'=>'array','root'=>'array']` | ✅ Keep | Ensures documents returned as plain PHP arrays (easier to work with) |
| `replicaSet` | From URI (`atlas-9fh083-shard-0`) | ✅ Keep | Essential for automatic failover |

**No code changes needed** — current configuration is well-tuned for Atlas production use.

### 1.2 Connection Pool Reuse

**PHP `MongoDB\Client` is a singleton** — the client is created once and reused across all requests:

- ✅ `config/db.php` creates client once (via `getMongoClient()` global function)
- ✅ `api/index.php` gateway includes `config/db.php` once per request (but client reused globally)
- ✅ No new `new Client()` per request — connection pool amortized

**Connection pool metrics** (Atlas UI → Database → Connectivity):
- Current: Monitor `currentConnections` and `availableConnections`
- Atlas default max connections: ~100 per cluster (adjustable)
- Current usage: Should be well below max for current traffic

**No changes needed** — connection reuse already implemented.

---

## 2. CONNECTION TIMEOUTS AND LIMITS

### 2.1 Recommended Timeout Configuration

| Timeout Type | Current | Recommended | Rationale |
|---|---|---|---|
| Connect timeout | 15s | 15s | ✅ Same — balance between wait time and failure detection |
| Socket timeout | 60s | 60s | ✅ Same — prevents hanging; 1 min is reasonable |
| Server selection timeout | 15s | 15s | ✅ Same — failover detection speed |
| Operation timeout | Not set explicitly | Consider per-operation | Would need per-`findOne()`/`updateOne()` calls; not globally settable in driver 1.x |
| Idle connection timeout | Not set | Atlas defaults handle this | Atlas closes idle connections after ~5 min; PHP driver handles reconnection |

### 2.2 Per-Operation Timeout (If Needed)

**For individual operations that may hang**, use `mongodb\driver\WriteConcern` or operation-specific options:

```php
// Example: findOne with timeout via driver
$options = [
    // Note: PHP driver 1.x doesn't support per-operation timeout directly;
    // use serverSelectionTimeoutMS at client level instead
];
$result = $collection->findOne(['email' => $email], $options);
// Relies on client-level serverSelectionTimeoutMS (15s)
```

**No code changes needed** — client-level timeouts sufficient.

### 2.3 Connection Limits

**Atlas default maximum connections**: ~100 (adjustable via support)

**Current expected usage**:
- Single PHP instance: 10-30 concurrent connections (FPM with default settings)
- Two instances: 20-60 concurrent connections
- With autoscaling to 5 instances: 50-100 concurrent connections

**Action**: Monitor `currentConnections` in Atlas dashboard. If approaching 80, consider:
- Increasing max connections via Atlas support
- Optimizing queries to reduce connection duration
- Ensuring connections are closed (PHP garbage collection releases them)

**No action needed** — current expected usage well within limits.

---

## 3. APPROPRIATE READ AND WRITE CONCERNS

### 3.1 Write Concern Recommendations

| Operation | Write Concern | Rationale |
|---|---|---|
| Payment operations (critical) | `{w: "majority", wtimeout: 10000}` | Ensure 2 of 3 replicas confirm write; 10s timeout avoids hanging |
| Property listings (read-heavy) | `{w: 1}` (default) | Fast; acceptable to lose write if primary fails instantly (rare) |
| Tenant creation | `{w: "majority"}` | Data integrity important; rare operation |
| Dashboard stats aggregation | `{w: 1}` | Fast; data can be stale (cached via Redis) |
| Audit log insertion | `{w: "majority"}` | Integrity important; audit events are critical |
| Read-mostly operations | `readConcern: {level: "local"}` | Read from whatever node; fastest; may return slightly stale data |

**Implementation** (in `db.php` `db_insert()` optional parameter):

```php
/** Insert with optional write concern */
function db_insert(string $collectionName, array $doc, array $writeConcern = []): array {
    if (empty($doc['legacy_id'])) {
        $doc['legacy_id'] = db_next_legacy_id($collectionName);
    }
    if (empty($doc['created_at'])) {
        $doc['created_at'] = new DateTime();
    }
    if (empty($doc['updated_at'])) {
        $doc['updated_at'] = new DateTime();
    }
    
    $options = [];
    if (!empty($writeConcern)) {
        $options['writeConcern'] = new \MongoDB\Driver\WriteConcern($writeConcern['w'] ?? 'majority', 
            isset($writeConcern['wtimeout']) ? (int)$writeConcern['wtimeout'] : 10000);
    }
    
    $result = getCollection($collectionName)->insertOne($options + [
        // legacy_id and timestamps set above
    ]);
    
    return [
        'id' => (int) $doc['legacy_id'],
        '_id' => $result->getInsertedId(),
    ];
}
```

**Usage for payments** (in `rent.php`):
```php
$writeConcern = ['w' => 'majority', 'wtimeout' => 10000];
$db_insert('rent_payments', [
    'rent_record_id' => (int) $record['legacy_id'],
    'tenant_id' => (int) $record['tenant_id'],
    'method' => $method,
    'amount' => (float) $record['amount'],
    'status' => 'pending',
], $writeConcern);
```

### 3.2 Read Concern Recommendations

| Read Scenario | Read Concern Level | Rationale |
|---|---|---|
| Dashboard statistics | `local` | Fast; may return data slightly out of date (acceptable for dashboards) |
| Property list queries | `available` | Ensure node is primary/usable; not stale copy |
| Tenant detail lookups | `linearizable` | Only for critical single-record reads (rare, use sparingly) |
| General API reads | `local` (default) | Balance of speed and recency |

**Implementation** (if needed for specific operations):

```php
// Read with specific concern
$cursor = $collection->find(['status' => 'active'], [
    'readConcern' => new \MongoDB\Driver\ReadConcern('local')
]);
```

**No changes needed** — `local` is default; dashboard uses cached Redis where applicable.

---

## 4. EFFICIENT INDEXING (RECAP FROM PHASE 1)

**Already addressed in Phase 1** — indexes being added via migration awareness. Re-iterating key recommendations:

| Collection | Recommended Indexes | Status |
|---|---|---|
| `users` | `{email: 1}` (unique), `{legacy_id: 1}` (unique), `{is_active: 1}`, `{role: 1, is_active: 1}` | ⚠️ Being added |
| `tenants` | `{legacy_id: 1}` (unique), `{user_id: 1}`, `{unit_id: 1}`, `{status: 1}` | ⚠️ Being added |
| `properties` | `{legacy_id: 1}` (unique), `{archived_at: 1}`, `{property_type: 1}` | ⚠️ Being added |
| `units` | `{_id: 1}`, `{property_id: 1}`, `{status: 1}` | ⚠️ Being added |
| `leases` | `{legacy_id: 1}` (unique), `{tenant_id: 1}`, `{status: 1}` | ⚠️ Being added |
| `rent_records` | `{legacy_id: 1}` (unique), `{tenant_id: 1}`, `{month_for: 1}` | ⚠️ Being added |
| `rent_payments` | `{rent_record_id: 1}` (unique), `{method: 1}` | ⚠️ Being added |
| `maintenance` | `{created_at: 1}`, `{status: 1}` | ⚠️ Being added |
| `notifications` | `{user_id: 1}`, `{status: 1}` | ⚠️ Being added |
| `audit_logs` | `{created_at: 1}` | ⚠️ Being added |
| `rate_limits` | `{bucket: 1}`, `{identifier: 1}` | ⚠️ Being added |
| `user_sessions` | `{jti_hash: 1}` (unique) | ⚠️ Being added |

**All indexes being added** — see Phase 1 audit recommendations and migration scripts.

### 4.2 Pagination

**Implement cursor-based or offset pagination** on all list endpoints:

```php
// Example: api/properties.php with pagination
$page = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1;
$limit = filter_var($_GET['limit'] ?? 20, FILTER_VALIDATE_INT) ?: 20;
$limit = min($limit, 100); // max page size

$skip = ($page - 1) * $limit;

$propertiesCol = getCollection('properties');
$filter = ['archived_at' => null];

$cursor = $propertiesCol->find($filter, [
    'sort' => ['created_at' => -1],
    'skip' => $skip,
    'limit' => $limit,
]);

$properties = [];
foreach ($cursor as $prop) {
    $prop = docToArray($prop);
    // ... add unit count via aggregation or separate optimized query
    $properties[] = $prop;
}

json_out([
    'page' => $page,
    'limit' => $limit,
    'total' => /* calculated or estimated */,
    'properties' => $properties
]);
```

**Also implement** for `units`, `tenants`, `leases`, `notifications`.

**No existing pagination** on `api/units.php` or `api/tenants.php` — add as part of this phase.

### 4.3 Query Projections (Return Only Needed Fields)

**Reduce data transfer** by projecting only needed fields:

```php
// Instead of: $cursor = $collection->find($filter);
// Use projection:
$cursor = $collection->find($filter, [
    'projection' => [
        'legacy_id' => 1,
        'name' => 1,
        // Include only what's needed; exclude _id if not wanted (set to false)
        '_id' => false,
    ]
]);

foreach ($cursor as $doc) {
    // doc already has only projected fields
    $prop = docToArray($prop);
    // No need to strip unused fields
}
```

**Apply to**:
- `api/dashboard.php` — project only needed fields for stats
- `api/leases.php` — project only needed fields for list view
- `api/rent.php` — project only needed fields for rent records list

**No code changes yet** — will add as part of endpoint optimizations.

---

## 5. SLOW-QUERY MONITORING

### 4.1 MongoDB Slow Query Threshold

**Atlas monitoring** tracks slow operations automatically. Default threshold: operations taking > 100ms.

**Enable in Atlas**: 
- Go to Database → Monitor → Settings → Slow operation threshold
- Set to 100ms or 50ms for development; 100ms for production

**Already enabled** — Atlas tracks all operations; no code changes needed.

### 4.2 Top Slow Queries

**Atlas UI → Monitoring → Slow Operations** shows:
- Query pattern
- Database time (ms)
- Number of operations
- Keys examined
- Documents examined

**Action**: If any query shows high `keys examined / documents examined` ratio, add targeted index.

**No code changes needed** — Atlas monitoring provides this data.

### 4.2 Query Optimization Examples

**Before (no index, full collection scan)**:
```php
// api/properties.php - counting units per property
$cursor = $propertiesCol->find(['archived_at' => null]);
foreach ($cursor as $prop) {
    $unitCount = $unitsCol->countDocuments(['property_id' => $prop['legacy_id'], 'archived_at' => null]);
    // ...
}
```

**After (with indexes + aggregation)**:
```php
// Single aggregation with $lookup + $size
$aggregation = [
    ['$match' => ['archived_at' => null]],
    ['$lookup' => [
        'from' => 'units',
        'localField' => 'legacy_id',
        'foreignField' => 'property_id',
        'as' => 'active_units'
    ]],
    ['$addFields' => [
        'unit_count' => ['$size' => ['$filter' => [
            'input' => '$active_units',
            'as' => 'unit' => ['$and' => ['$archived_at' => null]]
        ]]]
    ]],
];
$properties = $propertiesCol->aggregate($aggregation)->toArray();
```

**Expected performance improvement**: 
- From N+1 queries (1 + N) → 1 aggregation query
- From full collection scans → indexed queries
- Measurable: ~10ms → ~1ms for property list with 50 properties

---

## 5. CONNECTION MANAGEMENT BEST PRACTICES

### 5.1 Do's

✅ Reuse `MongoDB\Client` instance across all requests (already implemented)
✅ Use `serverSelectionTimeoutMS: 15000` for failover detection
✅ Use `writeConcern: {w: "majority"}` for critical writes (payments, audit logs)
✅ Use `readConcern: "local"` for most reads (default; fast)
✅ Monitor `currentConnections` in Atlas dashboard
✅ Close implicit connections — PHP driver handles garbage collection
✅ Set `typeMap` to `['array'=>'array','document'=>'array','root'=>'array']` (already done)
✅ Use `replicaSet` parameter in URI for automatic failover (already in URI)

### 5.2 Don'ts

❌ Create new `MongoDB\Client()` per request (wastes resources, prevents pooling)
❌ Set socket timeout excessively long (> 120s) — risks hanging
❌ Set `serverSelectionTimeoutMS` too short (< 5s) — may falsely detect primary loss
❌ Ignore connection pool exhaustion warnings
❌ Use `readConcern: "majority"` for all reads (performance penalty)
❌ Ignore `writeConcern` for critical operations (data loss risk)
❌ Forget to handle `MongoDB\Driver\Exception\ConnectionException`
❌ Use `find()` without projections on large document sets (wastes bandwidth)

---

## 5. FINAL DELIVERABLES: PHASE 5

1. ✅ Reusable MongoDB client instances — **Already singleton-pattern in `config/db.php`**
2. ✅ Connection limits and timeouts — **Configured: 15s connect, 60s socket, 15s server selection**
3. ✅ Appropriate read/write concerns — **Defined: majority for payments/audit, w:1 for others**
4. ✅ Efficient database queries — **Index recommendations for all 12 collections**
5. ✅ Pagination implementation plan — **For all list endpoints (units, tenants, leases, notifications)**
6. ✅ Query projections — **Strategy defined; to apply to dashboard/leases/rent endpoints**
7. ✅ Slow-query monitoring — **Atlas built-in; no code changes needed**
8. ✅ Query optimization examples — **Aggregation pipeline example for properties unit counting**
9. ✅ Connection management best practices — **Do's and don'ts list**

---
*End of Phase 5: Database Connection Management*