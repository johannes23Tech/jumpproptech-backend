<?php
/**
 * Shared test harness for the JumpPropTech backend QA suite.
 *
 * No external test framework is required: this file provides assertions,
 * a tiny reporting layer, a cURL client, a PHP built-in server controller and
 * database helpers. Every test talks to the disposable `jumpproptech_qa`
 * database and a local server bound to 127.0.0.1.
 */

declare(strict_types=1);

const QA_ROOT = __DIR__ . '/..';
const QA_DB = 'jumpproptech_qa';
const QA_PASSWORD = 'QaTest!2026';
const QA_JWT_SECRET = 'qa-only-jwt-secret-0123456789abcdef0123456789abcdef';
const QA_CRON_SECRET = 'qa-only-cron-secret-0123456789abcdef';
const QA_FRONTEND = 'https://jumpproptech-frontend.vercel.app';
const QA_DEV_ORIGIN = 'http://localhost:5173';
const QA_EVIL_ORIGIN = 'https://evil.example';

final class TestFailure extends RuntimeException
{
}

final class Assert
{
    public static function ok(bool $condition, string $message): void
    {
        if (!$condition) {
            throw new TestFailure($message);
        }
    }

    public static function same($expected, $actual, string $message = ''): void
    {
        if ($expected !== $actual) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . 'expected ' . self::export($expected) . ', got ' . self::export($actual)
            );
        }
    }

    public static function equals($expected, $actual, string $message = ''): void
    {
        if ($expected != $actual) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . 'expected ' . self::export($expected) . ', got ' . self::export($actual)
            );
        }
    }

    public static function true($actual, string $message = ''): void
    {
        self::same(true, $actual, $message);
    }

    public static function false($actual, string $message = ''): void
    {
        self::same(false, $actual, $message);
    }

    public static function contains(string $needle, string $haystack, string $message = ''): void
    {
        if (strpos($haystack, $needle) === false) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . "expected to contain \"{$needle}\", got " . self::export($haystack)
            );
        }
    }

    public static function notContains(string $needle, string $haystack, string $message = ''): void
    {
        if (strpos($haystack, $needle) !== false) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . "expected NOT to contain \"{$needle}\""
            );
        }
    }

    public static function matches(string $pattern, string $value, string $message = ''): void
    {
        if (!preg_match($pattern, $value)) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . "expected to match {$pattern}, got " . self::export($value)
            );
        }
    }

    public static function between($value, $min, $max, string $message = ''): void
    {
        if ($value < $min || $value > $max) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . "expected between {$min} and {$max}, got " . self::export($value)
            );
        }
    }

    public static function status(int $expected, array $response, string $message = ''): void
    {
        if ($response['status'] !== $expected) {
            $body = substr((string) $response['body'], 0, 400);
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . "expected HTTP {$expected}, got {$response['status']} body: {$body}"
            );
        }
    }

    public static function json($response, string $message = ''): void
    {
        if (!is_array($response['json'])) {
            throw new TestFailure(
                ($message !== '' ? $message . ' — ' : '')
                . 'expected a JSON body, got: ' . substr((string) $response['body'], 0, 400)
            );
        }
    }

    private static function export($value): string
    {
        if (is_string($value)) {
            return '"' . (strlen($value) > 200 ? substr($value, 0, 200) . '…' : $value) . '"';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if ($value === null) {
            return 'null';
        }
        if (is_array($value)) {
            $json = json_encode($value);
            return strlen($json) > 300 ? substr($json, 0, 300) . '…' : $json;
        }
        return (string) $value;
    }
}

final class Reporter
{
    public int $passed = 0;
    public int $failed = 0;
    public int $skipped = 0;
    /** @var array<int, array{suite:string,name:string,status:string,detail:string,ms:float}> */
    public array $results = [];
    private string $currentSuite = 'General';

    public function section(string $suite): void
    {
        $this->currentSuite = $suite;
        echo PHP_EOL . "== {$suite} ==" . PHP_EOL;
    }

    public function test(string $name, callable $fn): void
    {
        $start = microtime(true);
        try {
            $fn();
            $this->passed++;
            $this->results[] = [
                'suite' => $this->currentSuite,
                'name' => $name,
                'status' => 'PASS',
                'detail' => '',
                'ms' => round((microtime(true) - $start) * 1000, 1),
            ];
            echo "  PASS  {$name}" . PHP_EOL;
        } catch (TestFailure $e) {
            $this->failed++;
            $this->results[] = [
                'suite' => $this->currentSuite,
                'name' => $name,
                'status' => 'FAIL',
                'detail' => $e->getMessage(),
                'ms' => round((microtime(true) - $start) * 1000, 1),
            ];
            echo "  FAIL  {$name}" . PHP_EOL . "        " . $e->getMessage() . PHP_EOL;
        } catch (Throwable $e) {
            $this->failed++;
            $this->results[] = [
                'suite' => $this->currentSuite,
                'name' => $name,
                'status' => 'ERROR',
                'detail' => get_class($e) . ': ' . $e->getMessage(),
                'ms' => round((microtime(true) - $start) * 1000, 1),
            ];
            echo "  ERROR {$name}" . PHP_EOL . "        " . get_class($e) . ': ' . $e->getMessage() . PHP_EOL;
        }
    }

    public function skip(string $name, string $reason): void
    {
        $this->skipped++;
        $this->results[] = [
            'suite' => $this->currentSuite,
            'name' => $name,
            'status' => 'SKIP',
            'detail' => $reason,
            'ms' => 0.0,
        ];
        echo "  SKIP  {$name} ({$reason})" . PHP_EOL;
    }

    public function note(string $message): void
    {
        echo "  note  {$message}" . PHP_EOL;
    }

    public function summary(): int
    {
        $total = $this->passed + $this->failed + $this->skipped;
        echo PHP_EOL . str_repeat('-', 72) . PHP_EOL;
        echo "TOTAL {$total}  PASS {$this->passed}  FAIL {$this->failed}  SKIP {$this->skipped}" . PHP_EOL;

        if ($this->failed > 0) {
            echo PHP_EOL . 'Failed checks:' . PHP_EOL;
            foreach ($this->results as $result) {
                if ($result['status'] !== 'PASS' && $result['status'] !== 'SKIP') {
                    echo "  - [{$result['suite']}] {$result['name']}: {$result['detail']}" . PHP_EOL;
                }
            }
        }

        $artifact = sys_get_temp_dir() . '/opencode/jpt-qa-results.json';
        if (!is_dir(dirname($artifact))) {
            @mkdir(dirname($artifact), 0777, true);
        }
        @file_put_contents($artifact, json_encode([
            'generated_at' => date('c'),
            'php' => PHP_VERSION,
            'os' => PHP_OS_FAMILY,
            'passed' => $this->passed,
            'failed' => $this->failed,
            'skipped' => $this->skipped,
            'results' => $this->results,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        echo 'Artifact: ' . $artifact . PHP_EOL;

        return $this->failed === 0 ? 0 : 1;
    }
}

// ---------------------------------------------------------------------------
// MongoDB QA helpers (strict database-name guard)
// ---------------------------------------------------------------------------

/**
 * Load plain KEY=value entries from the project .env without printing values.
 *
 * Existing environment variables win (so CI/deployment overrides still work),
 * except QA_DB which is always forced later by the runner.
 *
 * @return array<string,string>
 */
function qa_load_dotenv(string $path = QA_ROOT . '/.env'): array
{
    $loaded = [];
    if (!is_file($path)) {
        return $loaded;
    }
    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || strpos($line, '#') === 0 || strpos($line, '=') === false) {
            continue;
        }
        [$key, $value] = explode('=', $line, 2);
        $key = trim($key);
        $value = trim($value);
        if ($key === '') {
            continue;
        }
        if (strlen($value) >= 2) {
            $first = $value[0];
            $last = $value[strlen($value) - 1];
            if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                $value = substr($value, 1, -1);
            }
        }
        $loaded[$key] = $value;
        if (getenv($key) === false) {
            putenv($key . '=' . $value);
            $_ENV[$key] = $value;
        }
    }
    return $loaded;
}

function qa_assert_qa_database(string $name): void
{
    if ($name !== QA_DB) {
        throw new RuntimeException('Refusing to touch database "' . $name . '": QA may only use ' . QA_DB);
    }
}

/** @return MongoDB\Database */
function qa_mongo_db(?string $dbName = null): MongoDB\Database
{
    static $client = null;
    static $dbs = [];
    $target = $dbName ?? QA_DB;
    qa_assert_qa_database($target);

    if (isset($dbs[$target])) {
        return $dbs[$target];
    }

    require_once QA_ROOT . '/vendor/autoload.php';

    $uri = getenv('MONGO_URI');
    if ($uri === false || trim((string) $uri) === '') {
        throw new RuntimeException('MONGO_URI is not configured; cannot connect to QA database.');
    }

    if ($client === null) {
        $client = new MongoDB\Client((string) $uri, [
            'connectTimeoutMS' => 15000,
            'socketTimeoutMS' => 60000,
            'serverSelectionTimeoutMS' => 15000,
        ], [
            'typeMap' => [
                'array' => 'array',
                'document' => 'array',
                'root' => 'array',
            ],
        ]);
    }

    $selected = $client->selectDatabase($target);
    qa_assert_qa_database($selected->getDatabaseName());
    $dbs[$target] = $selected;
    return $selected;
}

function qa_bson_convert($value)
{
    if ($value instanceof DateTimeInterface) {
        return new MongoDB\BSON\UTCDateTime($value);
    }
    if (is_array($value)) {
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = qa_bson_convert($item);
        }
        return $out;
    }
    return $value;
}

function qa_normalize($value)
{
    if ($value instanceof MongoDB\BSON\ObjectId) {
        return (string) $value;
    }
    if ($value instanceof MongoDB\BSON\UTCDateTime) {
        return $value->toDateTime()->format('Y-m-d H:i:s');
    }
    if ($value instanceof DateTimeInterface) {
        return $value->format('Y-m-d H:i:s');
    }
    if (is_array($value)) {
        $out = [];
        foreach ($value as $key => $item) {
            $out[$key] = qa_normalize($item);
        }
        if (isset($out['legacy_id']) && !array_key_exists('id', $out)) {
            $out['id'] = (int) $out['legacy_id'];
        }
        return $out;
    }
    if ($value instanceof Traversable) {
        return qa_normalize(iterator_to_array($value));
    }
    return $value;
}

/**
 * @return array<int,array<string,mixed>>
 */
function qa_find(string $collection, array $filter = [], array $options = []): array
{
    $options['typeMap'] = ['root' => 'array', 'document' => 'array', 'array' => 'array'];
    $rows = [];
    foreach (qa_mongo_db()->selectCollection($collection)->find(qa_bson_convert($filter), $options) as $doc) {
        $rows[] = qa_normalize($doc);
    }
    return $rows;
}

function qa_find_one(string $collection, array $filter = [], array $options = []): ?array
{
    $options['typeMap'] = ['root' => 'array', 'document' => 'array', 'array' => 'array'];
    $doc = qa_mongo_db()->selectCollection($collection)->findOne(qa_bson_convert($filter), $options);
    return $doc === null ? null : qa_normalize($doc);
}

function qa_count(string $collection, array $filter = []): int
{
    return (int) qa_mongo_db()->selectCollection($collection)->countDocuments(qa_bson_convert($filter));
}

function qa_unique_suffix(): string
{
    return bin2hex(random_bytes(6));
}

/**
 * Insert a document for test setup, providing a unique integer legacy_id when
 * not supplied. Returns the inserted document including `id` and `_id`.
 *
 * @return array<string,mixed>
 */
function qa_insert(string $collection, array $doc): array
{
    $col = qa_mongo_db()->selectCollection($collection);
    if (!isset($doc['legacy_id']) || (int) $doc['legacy_id'] < 1) {
        $highest = $col->find([], ['sort' => ['legacy_id' => -1], 'limit' => 1, 'projection' => ['legacy_id' => 1]])->toArray();
        $max = 0;
        foreach ($highest as $row) {
            $max = max($max, (int) ($row['legacy_id'] ?? 0));
        }
        $counters = qa_mongo_db()->selectCollection('counters');
        $counters->updateOne(
            ['_id' => $collection],
            ['$max' => ['seq' => $max]],
            ['upsert' => true]
        );
        $counter = $counters->findOneAndUpdate(
            ['_id' => $collection],
            ['$inc' => ['seq' => 1]],
            ['returnDocument' => MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );
        if ($counter === null || !isset($counter['seq'])) {
            throw new RuntimeException('Could not allocate a QA legacy_id for ' . $collection . '.');
        }
        $doc['legacy_id'] = (int) $counter['seq'];
    }
    $doc = qa_bson_convert($doc);
    $result = $col->insertOne($doc);
    $doc['_id'] = (string) $result->getInsertedId();
    $doc['id'] = (int) $doc['legacy_id'];
    return qa_normalize($doc);
}

function qa_update(string $collection, array $filter, array $set): int
{
    $result = qa_mongo_db()->selectCollection($collection)->updateMany(
        qa_bson_convert($filter),
        ['$set' => qa_bson_convert($set)]
    );
    return $result->getModifiedCount();
}

function qa_delete(string $collection, array $filter = []): int
{
    $result = qa_mongo_db()->selectCollection($collection)->deleteMany(qa_bson_convert($filter));
    return $result->getDeletedCount();
}

function qa_reset_rate_limits(): void
{
    qa_assert_qa_database(qa_mongo_db()->getDatabaseName());
    qa_mongo_db()->selectCollection('rate_limits')->deleteMany([]);
}

/** Backwards-compatible Mongo QA SQL helper for legacy suites. */
function qa_pdo(): MongoDB\Database
{
    return qa_mongo_db();
}

function qa_sql_params(array $params, array $values): array
{
    $out = [];
    foreach ($params as $param) {
        $out[$param] = array_shift($values);
    }
    return $out;
}

function qa_sql_filter(string $where, array $params): array
{
    $filter = [];
    if ($where === '') {
        return $filter;
    }

    $literalPattern = '/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[\'"]([^\'"]*)[\'"]/';
    preg_match_all($literalPattern, $where, $literalMatches, PREG_SET_ORDER);
    foreach ($literalMatches as $match) {
        $field = $match[1] === 'id' ? 'legacy_id' : $match[1];
        $filter[$field] = $match[2];
    }
    if (preg_match('/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<>|!=)\s*[\'"]([^\'"]*)[\'"]/i', $where, $notMatch)) {
        $field = $notMatch[1] === 'id' ? 'legacy_id' : $notMatch[1];
        $filter[$field] = ['$ne' => $notMatch[2]];
    }
    preg_match_all('/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(\d+)\b/', $where, $numberMatches, PREG_SET_ORDER);
    foreach ($numberMatches as $match) {
        $field = $match[1] === 'id' ? 'legacy_id' : $match[1];
        $filter[$field] = (int) $match[2];
    }

    $pattern = '/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(=|<>|!=|LIKE)\s*\?/';
    preg_match_all($pattern, $where, $matches, PREG_SET_ORDER);
    $valueIndex = 0;
    foreach ($matches as $match) {
        $field = $match[1];
        $field = $field === 'id' ? 'legacy_id' : $field;
        $operator = strtoupper($match[2]);
        $value = $params[$valueIndex++] ?? null;
        if ($operator === 'LIKE') {
            $like = rtrim((string) $value, '%');
            $filter[$field] = ['$regex' => '^' . preg_quote($like, '/')];
        } else {
            $filter[$field] = $value;
        }
    }
    return $filter;
}

/** Translate a limited legacy SELECT used by the QA suites. */
function qa_query(string $sql, array $params = []): array
{
    if (!preg_match('/^\s*SELECT\s+(.*?)\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_]*)/is', $sql, $m)) {
        return [];
    }
    $projection = trim($m[1]);
    $collection = $m[2];

    $where = '';
    if (preg_match('/\sWHERE\s+(.*?)(?:\sORDER\s+BY|\sLIMIT|$)/is', $sql, $wm)) {
        $where = $wm[1];
    }
    $filter = qa_sql_filter($where, $params);

    if (preg_match('/WHERE\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([0-9]+)/i', $sql, $literal)) {
        $field = $literal[1] === 'id' ? 'legacy_id' : $literal[1];
        $filter[$field] = (int) $literal[2];
    }

    if (stripos($sql, 'COUNT(*)') !== false) {
        return [['COUNT(*)' => qa_mongo_db()->selectCollection($collection)->countDocuments($filter)]];
    }
    if (preg_match('/\bMAX\(([^)]+)\)/i', $sql, $mm)) {
        $field = trim($mm[1]) === 'id' ? 'legacy_id' : trim($mm[1]);
        $values = [];
        foreach (qa_mongo_db()->selectCollection($collection)->find($filter) as $doc) {
            if (array_key_exists($field, $doc)) {
                $values[] = (int) $doc[$field];
            }
        }
        return [['MAX' => $values === [] ? null : max($values)]];
    }

    $options = [];
    if (preg_match('/\bLIMIT\s+(\d+)/i', $sql, $lm)) {
        $options['limit'] = (int) $lm[1];
    }
    if (preg_match('/\bORDER\s+BY\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+(ASC|DESC)/i', $sql, $om)) {
        $field = $om[1] === 'id' ? 'legacy_id' : $om[1];
        $options['sort'] = [$field => strtoupper($om[2]) === 'DESC' ? -1 : 1];
    }

    $cursor = qa_mongo_db()->selectCollection($collection)->find($filter, $options);
    $rows = [];
    foreach ($cursor as $doc) {
        $doc = qa_normalize($doc);
        if ($projection === '*') {
            $rows[] = $doc;
            continue;
        }
        $row = [];
        foreach (array_map('trim', explode(',', $projection)) as $fieldExpr) {
            $fieldExpr = preg_replace('/^.*\bAS\s+/i', '', $fieldExpr);
            $field = trim($fieldExpr);
            $mongoField = $field === 'id' ? 'legacy_id' : $field;
            if (array_key_exists($mongoField, $doc)) {
                $row[$field] = $doc[$mongoField];
            }
        }
        $rows[] = $row;
    }
    return $rows;
}

function qa_value(string $sql, array $params = [])
{
    $rows = qa_query($sql, $params);
    if ($rows === []) {
        return null;
    }
    $row = $rows[0];
    if (preg_match('/^\s*SELECT\s+(?:MAX\()?([a-zA-Z_][a-zA-Z0-9_]*)/i', $sql, $m)) {
        $key = strtolower($m[1]);
        if (array_key_exists($key, $row)) {
            return $row[$key];
        }
    }
    return reset($row);
}

function qa_exec(string $sql, array $params = []): int
{
    if (stripos($sql, 'INSERT INTO rent_records') !== false) {
        if (!preg_match('/INSERT\s+INTO\s+rent_records\s*\(([^)]+)\)\s*VALUES\s*(.+)$/is', $sql, $insertMatch)) {
            return 0;
        }

        $fields = array_map('trim', explode(',', $insertMatch[1]));
        preg_match_all('/\(([^()]*)\)/', $insertMatch[2], $rowMatches);
        $count = 0;
        $parameterIndex = 0;
        foreach ($rowMatches[1] as $rowValues) {
            $values = str_getcsv($rowValues, ',', "'");
            if (count($values) !== count($fields)) {
                throw new RuntimeException('Invalid rent_records test fixture insert.');
            }

            $doc = [];
            foreach ($fields as $index => $field) {
                $value = trim($values[$index]);
                if ($value === '?') {
                    $value = $params[$parameterIndex++] ?? null;
                } elseif (strcasecmp($value, 'NULL') === 0) {
                    $value = null;
                } elseif (is_numeric($value)) {
                    $value = strpos($value, '.') !== false ? (float) $value : (int) $value;
                }
                $doc[$field === 'id' ? 'legacy_id' : $field] = $value;
            }

            qa_mongo_db()->selectCollection('rent_records')->replaceOne(
                ['legacy_id' => (int) $doc['legacy_id']],
                qa_bson_convert($doc),
                ['upsert' => true]
            );
            $count++;
        }
        return $count;
    }
    if (preg_match('/^\s*UPDATE\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+SET\s+(.*?)(?:\s+WHERE\s+(.*))?$/is', $sql, $m)) {
        $collection = $m[1];
        $setSql = $m[2];
        $where = $m[3] ?? '';
        $set = [];
        preg_match_all('/([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(?:\'([^\']*)\'|"?([0-9]+)"?|\?)/i', $setSql, $literalSet, PREG_SET_ORDER);
        foreach ($literalSet as $setMatch) {
            $field = $setMatch[1] === 'id' ? 'legacy_id' : $setMatch[1];
            if (isset($setMatch[2]) && $setMatch[2] !== '') {
                $set[$field] = $setMatch[2];
            } elseif (isset($setMatch[3]) && $setMatch[3] !== '') {
                $set[$field] = (int) $setMatch[3];
            }
        }
        if (preg_match_all('/([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([?]|[a-zA-Z_][a-zA-Z0-9_]*)/i', $setSql, $sm, PREG_SET_ORDER)) {
            $valueIndex = 0;
            foreach ($sm as $setMatch) {
                $field = $setMatch[1] === 'id' ? 'legacy_id' : $setMatch[1];
                if ($setMatch[2] === '?') {
                    $set[$field] = $params[$valueIndex++] ?? null;
                } else {
                    $set[$field] = $setMatch[2];
                }
            }
        }
        $filter = qa_sql_filter($where, $params);
        if (isset($set['legacy_id']) && $set['legacy_id'] === 'token_version') {
            unset($set['legacy_id']);
        }
        if (stripos($setSql, 'token_version = token_version + 1') !== false) {
            $legacyId = null;
            if (preg_match('/\b(?:id|legacy_id)\s*=\s*(\d+)/i', $where, $idm)) {
                $legacyId = (int) $idm[1];
            } elseif (isset($params[0])) {
                $legacyId = (int) $params[0];
            }
            $filter = $legacyId !== null ? ['legacy_id' => $legacyId] : $filter;
            qa_mongo_db()->selectCollection($collection)->updateMany($filter, ['$inc' => ['token_version' => 1]]);
            return 1;
        }
        return qa_update($collection, $filter, $set);
    }

    if (preg_match('/^\s*DELETE\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_]*)/is', $sql, $m)) {
        $collection = $m[1];
        $where = '';
        if (preg_match('/\sWHERE\s+(.*)$/is', $sql, $wm)) {
            $where = $wm[1];
        }
        $filter = qa_sql_filter($where, $params);
        return qa_delete($collection, $filter);
    }

    if (preg_match('/^\s*INSERT\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)/is', $sql, $m)) {
        $collection = $m[1];
        $fields = array_map('trim', explode(',', $m[2]));
        $doc = [];
        foreach ($fields as $index => $field) {
            $value = $params[$index] ?? null;
            if ($field === 'created_at' && $value === null) {
                $value = new DateTime();
            }
            $doc[$field === 'id' ? 'legacy_id' : $field] = $value;
        }
        qa_insert($collection, $doc);
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// PHP built-in server controller
// ---------------------------------------------------------------------------

/** @var array<int, array{proc:resource,pid:int,log:string}> */
$GLOBALS['qa_servers'] = [];

function qa_base_env(array $overrides = []): array
{
    $env = getenv();
    if (!is_array($env)) {
        $env = [];
    }

    return array_merge($env, [
        'APP_ENV' => 'development',
        'APP_TIMEZONE' => 'Africa/Johannesburg',
        'MONGO_DB' => QA_DB,
        'JWT_SECRET' => QA_JWT_SECRET,
        'JWT_EXPIRY' => '3600',
        'JWT_ISSUER' => 'jumpproptech',
        'CRON_SECRET' => QA_CRON_SECRET,
        'CORS_ALLOWED_ORIGINS' => QA_FRONTEND . ',' . QA_DEV_ORIGIN,
        'ALLOWED_ORIGINS' => QA_FRONTEND . ',' . QA_DEV_ORIGIN,
        'FRONTEND_URL' => QA_FRONTEND,
        'MAIL_HOST' => '127.0.0.1',
        'MAIL_PORT' => '1',
        'MAIL_USERNAME' => '',
        'MAIL_PASSWORD' => '',
        'MAIL_ENCRYPTION' => 'none',
        'MAIL_FROM' => 'qa@example.test',
        'MAIL_FROM_NAME' => 'Jump PropTech QA',
        'SMS_PROVIDER' => 'dryrun',
        'TRUSTED_PROXIES' => '127.0.0.1,::1,10.0.0.0/8',
    ], $overrides);
}

function qa_start_server(int $port, array $overrides = []): array
{
    $probe = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.3);
    if ($probe) {
        fclose($probe);
        throw new RuntimeException("Port {$port} is already in use");
    }

    $log = sys_get_temp_dir() . '/opencode/jpt-qa-server-' . $port . '.log';
    if (!is_dir(dirname($log))) {
        @mkdir(dirname($log), 0777, true);
    }
    @file_put_contents($log, '');

    $command = [PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=1', '-S', '127.0.0.1:' . $port, '-t', realpath(QA_ROOT)];
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['file', $log, 'a'],
        2 => ['file', $log, 'a'],
    ];

    $proc = proc_open($command, $descriptors, $pipes, realpath(QA_ROOT), qa_base_env($overrides));
    if (!is_resource($proc)) {
        throw new RuntimeException("Could not start PHP server on port {$port}");
    }
    if (isset($pipes[0]) && is_resource($pipes[0])) {
        fclose($pipes[0]);
    }

    $status = proc_get_status($proc);
    $pid = (int) ($status['pid'] ?? 0);

    for ($i = 0; $i < 100; $i++) {
        $probe = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
        if ($probe) {
            fclose($probe);
            $server = ['proc' => $proc, 'pid' => $pid, 'log' => $log, 'port' => $port];
            $GLOBALS['qa_servers'][$port] = $server;
            return $server;
        }
        usleep(100000);
    }

    throw new RuntimeException("PHP server did not start on port {$port}. Log: " . qa_tail($log));
}

function qa_stop_server(array $server): void
{
    if (!is_resource($server['proc'])) {
        return;
    }

    if (PHP_OS_FAMILY === 'Windows') {
        @exec('taskkill /F /T /PID ' . (int) $server['pid'] . ' 2>NUL');
    } else {
        @proc_terminate($server['proc'], 9);
    }
    @proc_close($server['proc']);
    unset($GLOBALS['qa_servers'][$server['port']]);
}

function qa_stop_all_servers(): void
{
    foreach ($GLOBALS['qa_servers'] as $server) {
        qa_stop_server($server);
    }
}

function qa_tail(string $file, int $lines = 40): string
{
    if (!is_file($file)) {
        return '(no log)';
    }
    $all = file($file, FILE_IGNORE_NEW_LINES);
    return implode(PHP_EOL, array_slice($all ?: [], -$lines));
}

function qa_server_log(array $server): string
{
    return qa_tail($server['log']);
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

/**
 * Perform an HTTP request against a local server.
 *
 * @param array{
 *   json?:mixed, body?:string, headers?:array<string,string>, origin?:string,
 *   timeout?:int
 * } $options
 * @return array{status:int,headers:array<string,string>,body:string,json:mixed,ms:float,error:?string}
 */
function qa_http(string $method, int $port, string $path, array $options = []): array
{
    $url = 'http://127.0.0.1:' . $port . $path;
    $headers = [];

    foreach (($options['headers'] ?? []) as $name => $value) {
        $headers[] = $name . ': ' . $value;
    }
    if (isset($options['origin'])) {
        $headers[] = 'Origin: ' . $options['origin'];
    }

    $body = $options['body'] ?? null;
    if (array_key_exists('json', $options)) {
        $body = json_encode($options['json']);
        $headers[] = 'Content-Type: application/json';
    }

    $responseHeaders = [];
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => strtoupper($method),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => (int) ($options['timeout'] ?? 30),
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$responseHeaders): int {
            $length = strlen($line);
            if (preg_match('#^HTTP/\S+\s+\d+#', $line)) {
                $responseHeaders = [];
            } elseif (strpos($line, ':') !== false) {
                [$name, $value] = explode(':', $line, 2);
                $responseHeaders[strtolower(trim($name))] = trim($value);
            }
            return $length;
        },
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    }

    $start = microtime(true);
    $raw = curl_exec($ch);
    $ms = (microtime(true) - $start) * 1000;
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $error = $raw === false ? curl_error($ch) : null;
    curl_close($ch);

    $text = $raw === false ? '' : (string) $raw;
    $json = null;
    if ($text !== '') {
        $decoded = json_decode($text, true);
        if (json_last_error() === JSON_ERROR_NONE) {
            $json = $decoded;
        }
    }

    return [
        'status' => $status,
        'headers' => $responseHeaders,
        'body' => $text,
        'json' => $json,
        'ms' => $ms,
        'error' => $error,
    ];
}

function qa_request(string $method, int $port, string $path, array $options = []): array
{
    return qa_http($method, $port, $path, $options);
}

function qa_login(int $port, string $email, ?string $password = null, ?string $origin = null): array
{
    $options = ['json' => ['email' => $email, 'password' => $password ?? QA_PASSWORD]];
    if ($origin !== null) {
        $options['origin'] = $origin;
    }
    return qa_http('POST', $port, '/api/auth/login.php', $options);
}

function qa_token(int $port, string $email, ?string $password = null): string
{
    $response = qa_login($port, $email, $password);
    Assert::status(200, $response, 'login for ' . $email);
    Assert::json($response);
    Assert::ok(isset($response['json']['token']) && is_string($response['json']['token']), 'login did not return a token');
    return $response['json']['token'];
}

function qa_auth(string $token, array $extra = []): array
{
    return ['headers' => array_merge(['Authorization' => 'Bearer ' . $token], $extra['headers'] ?? [])];
}

function qa_auth_request(string $method, int $port, string $path, string $token, array $options = []): array
{
    $options['headers'] = array_merge($options['headers'] ?? [], ['Authorization' => 'Bearer ' . $token]);
    return qa_http($method, $port, $path, $options);
}

function qa_header(array $response, string $name): ?string
{
    return $response['headers'][strtolower($name)] ?? null;
}

function qa_assert_no_php_errors(array $response, string $context = ''): void
{
    foreach (['Fatal error', 'Parse error', 'Warning:', 'Notice:', 'Deprecated:', 'Stack trace', 'Uncaught'] as $needle) {
        Assert::notContains($needle, $response['body'], $context . ' leaked PHP diagnostics');
    }
}

function qa_now(): string
{
    return date('Y-m-d H:i:s');
}

register_shutdown_function('qa_stop_all_servers');
