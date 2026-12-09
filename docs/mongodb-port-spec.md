# MongoDB port — engineering spec

The backend has been migrated off MySQL/PDO. Any file still using `PDO`,
`$conn->prepare()`, `->execute()`, `fetchAll()` or SQL strings MUST be ported to
MongoDB. This document is the contract every port follows.

## Data model

- Every document has an integer public id in the field **`legacy_id`**.
- All foreign keys are **integers** pointing at the referenced collection's
  `legacy_id` (e.g. `units.property_id` is an `int` matching
  `properties.legacy_id`).
- `_id` is the MongoDB `ObjectId`; it is returned to the API as a string but is
  never used as the public id.
- Collections: companies, users, properties, buildings, units, tenants,
  suppliers, leases, deposit_transactions, rent_records, receipts, maintenance,
  inspections, budgets, expenses, onboarding_tokens, notifications,
  tenant_applications, tenant_invitations, lease_contract_templates,
  lease_contracts, contract_documents, marketing_qr_codes, user_sessions,
  messages, audit_logs, rate_limits, revoked_tokens, counters.

## Helpers (`config/db.php`) — already available

```php
getCollection(string $name): MongoDB\Collection
getDatabase(): MongoDB\Database
docToArray(array $doc): array          // _id -> string
strToObjectId($id): ?ObjectId          // null-safe; only for real ObjectId strings
normalize_bson($value)                 // recursive BSON -> JSON scalars
json_out($data, int $flags = 0): void  // echo normalised JSON
db_next_legacy_id(string $collection): int
db_insert(string $collection, array $doc): array{id:int,_id:ObjectId}
db_find(string $collection, int $id): ?array
db_update(string $collection, int $id, array $set): bool
to_legacy_id($value): ?int             // request value -> int id or null
```

Client type map returns plain arrays (`root`/`document`/`array` => `array`).

## HTTP conventions

- Authenticate with `authenticate()` from `middleware/check_role.php`. It returns
  an object with `user_id` (int), `role`, `staff_role`, `effective_role`,
  `account_type`, `company_id`.
- Authorization: `permission_require((array) $user, 'permission.name')`.
- Errors / success: `security_json_response(int $status, array $payload)`.
- Raw list/detail bodies: `json_out($data)` (never `echo json_encode`).
- Always `require_once __DIR__ . '/..'` — never relative `../` paths.
- Store dates as PHP `DateTime` (`new DateTime()`), never echo a raw cursor;
  `json_out`/`normalize_bson` serialise dates to `Y-m-d H:i:s`.

## Inserting

Use `db_insert()` (it allocates `legacy_id`). Never write
`(int) $result->getInsertedId()` and never call `getInsertedId()` on a
collection — only on an insert result.

## Response shapes

Do not invent new field names. The frontend (`src/utils/api.ts` and page types)
depends on the existing shapes: lists are arrays of objects with `id`
(= `legacy_id`), `_id`, and the documented fields. Where the old code returned
`id` as `lastInsertId()`, return the new `legacy_id`.

`json_out()` / `normalize_bson()` automatically add `id` from `legacy_id`, and
serialise ObjectId/DateTime values, so pass documents straight through.

## Reads and writes — the ObjectId trap

Data now stores **integer** foreign keys. The old Mongo code compared ObjectIds,
so queries like these silently return nothing:

```php
// WRONG — $propertyId is an int now, never an ObjectId
$prop = $props->findOne(['_id' => $propertyId]);
$prop = $props->findOne(['_id' => strToObjectId($data->property_id)]);
```

Use the public id instead:

```php
// RIGHT
$prop = $props->findOne(['legacy_id' => (int) $propertyId]);
```

- `strToObjectId()` may only be used when the value is genuinely an `_id`
  string (e.g. a client echoing a Mongo `_id`).
- A request value for a tenant/unit/property/etc. is an integer legacy id:
  `(int) $data->unit_id` (validate with `to_legacy_id()`).
- `_id` is only for `updateOne(['_id' => $insert['_id']], ...)` after an insert.
- When joining (property names, tenant names), look the parent up by
  `legacy_id` and copy the display field onto the row.


## Testing

Local API: `http://127.0.0.1:8899` (already running, document root is the
backend repo). Log in:

```
POST /api/auth/login.php
{"email":"admin@jumpproptech.co.za","password":"Admin123!"}
```

Tenant: `tenant@jumpproptech.co.za / Tenant123!`.
Use `Authorization: Bearer <token>`. Confirm every changed endpoint returns 2xx
and JSON (not an HTML fatal-error page). Run `php -l` on every changed file.
