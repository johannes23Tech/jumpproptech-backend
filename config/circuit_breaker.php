<?php
// config/circuit_breaker.php — Circuit breaker pattern for service resilience
//
// PHP is shared-nothing: every request starts a fresh process, so breaker
// state cannot live only in memory or it would reset on every request and
// never open. State is persisted as a small JSON file in the system temp
// directory (override with CIRCUIT_BREAKER_STATE_DIR). This works on the
// single-instance Render deployment with zero extra infrastructure.
//
// Performance: in the normal "closed" state, allow() and record_success()
// touch memory only — no disk I/O or locking per database call. The state
// file is read once per request and written only on state changes/failures.

declare(strict_types=1);

require_once __DIR__ . '/config.php';

// Default settings (can be overridden per service in the constructor).
const CIRCUIT_BREAKER_DEFAULT_CONFIG = [
    'failure_threshold' => 5,           // consecutive failures to open circuit
    'recovery_timeout' => 30,           // seconds before half-open probe
    'timeout' => 5,                     // downstream request timeout (seconds)
    'half_open_max_requests' => 3,      // max probe requests while half-open
];

/** Thrown when a call is rejected because the breaker is open. */
class CircuitBreakerOpenException extends RuntimeException
{
    private string $breakerName;

    public function __construct(string $breakerName, string $message = '')
    {
        $this->breakerName = $breakerName;
        parent::__construct($message !== '' ? $message : "Service temporarily unavailable ({$breakerName}).", 503);
    }

    public function getBreakerName(): string
    {
        return $this->breakerName;
    }
}

class CircuitBreaker
{
    private string $name;
    private array $config;
    private bool $persist;

    /** @var array{state:string,failure_count:int,half_open_probes:int,last_failure_time:int,last_success_time:int} */
    private array $state;
    private bool $loaded = false;

    public function __construct(string $name, array $config = [], bool $persist = true)
    {
        $this->name = $name;
        $this->config = array_merge(CIRCUIT_BREAKER_DEFAULT_CONFIG, $config);
        $this->persist = $persist && (getenv('CIRCUIT_BREAKER_PERSIST') !== 'false');
        $this->state = self::defaultState();
    }

    private static function defaultState(): array
    {
        return [
            'state' => 'closed',
            'failure_count' => 0,
            'half_open_probes' => 0,
            'last_failure_time' => 0,
            'last_success_time' => 0,
        ];
    }

    private function stateFile(): ?string
    {
        if (!$this->persist) {
            return null;
        }
        $dir = getenv('CIRCUIT_BREAKER_STATE_DIR');
        if ($dir === false || trim($dir) === '') {
            $dir = sys_get_temp_dir();
        }
        $dir = rtrim($dir, "/\\");
        if (!is_dir($dir) || !is_writable($dir)) {
            return null;
        }
        return $dir . DIRECTORY_SEPARATOR . 'jpt_cb_' . md5($this->name) . '.json';
    }

    /** @return resource|null */
    private function openStateFile(bool $exclusive = true)
    {
        $file = $this->stateFile();
        if ($file === null) {
            return null;
        }
        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            return null;
        }
        if (!flock($fp, $exclusive ? LOCK_EX : LOCK_SH)) {
            fclose($fp);
            return null;
        }
        return $fp;
    }

    private function readFrom($fp): ?array
    {
        rewind($fp);
        $raw = stream_get_contents($fp);
        if ($raw === false || trim($raw) === '') {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data['state']) || !in_array($data['state'], ['closed', 'open', 'half-open'], true)) {
            return null;
        }
        return array_merge(self::defaultState(), $data);
    }

    private function writeTo($fp, array $state): void
    {
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, json_encode($state));
        fflush($fp);
    }

    private function closeFile($fp): void
    {
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    /** Read persisted state once per request (lazy). */
    private function loadState(): void
    {
        if ($this->loaded) {
            return;
        }
        $this->loaded = true;
        $fp = $this->openStateFile(false);
        if ($fp === null) {
            return;
        }
        $data = $this->readFrom($fp);
        if ($data !== null) {
            $this->state = $data;
        }
        $this->closeFile($fp);
    }

    /**
     * Apply a mutation under an exclusive file lock, reloading the latest
     * persisted state first so concurrent requests do not lose updates.
     * The callback receives the state array by value and returns the new
     * state; persistence happens only if the state actually changed.
     */
    private function mutate(callable $fn): mixed
    {
        $fp = $this->openStateFile();
        $this->loaded = true;

        if ($fp === null) {
            $before = $this->state;
            $after = $fn($this->state);
            if (is_array($after)) {
                $this->state = $after;
            }
            return $before !== $this->state;
        }

        $disk = $this->readFrom($fp);
        if ($disk !== null) {
            $this->state = $disk;
        }
        $before = $this->state;
        $after = $fn($this->state);
        if (is_array($after)) {
            $this->state = $after;
        }
        if ($this->state !== $before) {
            $this->writeTo($fp, $this->state);
        }
        $this->closeFile($fp);
        return $this->state !== $before;
    }

    private function logTransition(string $from, string $to, int $failures, string $detail = ''): void
    {
        $requestId = $_SERVER['HTTP_X_REQUEST_ID'] ?? '-';
        error_log(sprintf(
            '[circuit] %s %s -> %s (failures=%d%s) request_id=%s',
            $this->name,
            $from,
            $to,
            $failures,
            $detail !== '' ? ', ' . $detail : '',
            $requestId
        ));
    }

    /**
     * Check whether a call should be allowed. Transitions open -> half-open
     * automatically after recovery_timeout seconds and admits at most
     * half_open_max_requests probes.
     */
    public function allow(): bool
    {
        $this->loadState();

        // Hot path: closed circuit -> allow without any disk I/O.
        if ($this->state['state'] === 'closed') {
            return true;
        }

        $now = time();
        $allowed = false;
        $this->mutate(function (array $state) use ($now, &$allowed): array {
            if ($state['state'] === 'closed') {
                $allowed = true;
                return $state;
            }

            if ($state['state'] === 'open') {
                if (($now - (int) $state['last_failure_time']) >= (int) $this->config['recovery_timeout']) {
                    $state['state'] = 'half-open';
                    $state['half_open_probes'] = 1; // this call is the first probe
                    $this->logTransition('open', 'half-open', (int) $state['failure_count'], 'recovery timeout elapsed');
                    $allowed = true;
                } else {
                    $allowed = false;
                }
                return $state;
            }

            // half-open: admit only the configured number of probes
            if ((int) $state['half_open_probes'] < (int) $this->config['half_open_max_requests']) {
                $state['half_open_probes'] = (int) $state['half_open_probes'] + 1;
                $allowed = true;
            } else {
                $allowed = false;
            }
            return $state;
        });

        return $allowed;
    }

    /** Record a successful call. In half-open state, a success closes the circuit. */
    public function record_success(): void
    {
        $this->loadState();

        // Hot path: already closed with no failures -> nothing to persist.
        if ($this->state['state'] === 'closed' && (int) $this->state['failure_count'] === 0) {
            return;
        }

        $this->mutate(function (array $state): array {
            $from = $state['state'];
            $state['state'] = 'closed';
            $state['failure_count'] = 0;
            $state['half_open_probes'] = 0;
            $state['last_success_time'] = time();
            if ($from !== 'closed') {
                $this->logTransition($from, 'closed', 0, 'service recovered');
            }
            return $state;
        });
    }

    /** Record a failed call. In half-open state, any failure immediately re-opens. */
    public function record_failure(): void
    {
        $this->loadState();

        $this->mutate(function (array $state): array {
            $now = time();
            $from = $state['state'];
            $state['last_failure_time'] = $now;

            if ($from === 'half-open') {
                $state['state'] = 'open';
                $state['half_open_probes'] = 0;
                $this->logTransition('half-open', 'open', (int) $state['failure_count'], 'recovery probe failed');
                return $state;
            }

            $state['failure_count'] = (int) $state['failure_count'] + 1;
            if ($from === 'closed' && $state['failure_count'] >= (int) $this->config['failure_threshold']) {
                $state['state'] = 'open';
                $state['half_open_probes'] = 0;
                $this->logTransition('closed', 'open', (int) $state['failure_count'], 'failure threshold reached');
            }
            // Already open: stay open and refresh the failure timestamp.
            return $state;
        });
    }

    /** Execute a callable guarded by this breaker; records success/failure. */
    public function call(callable $fn)
    {
        if (!$this->allow()) {
            throw new CircuitBreakerOpenException($this->name);
        }
        try {
            $result = $fn();
            $this->record_success();
            return $result;
        } catch (Throwable $e) {
            $this->record_failure();
            throw $e;
        }
    }

    public function is_open(): bool
    {
        $this->loadState();
        return $this->state['state'] !== 'closed';
    }

    public function get_state(): string
    {
        $this->loadState();
        return $this->state['state'];
    }

    public function get_failure_count(): int
    {
        $this->loadState();
        return (int) $this->state['failure_count'];
    }

    /** Reset state (intended for tests/operations). */
    public function reset(): void
    {
        $this->state = self::defaultState();
        $this->loaded = true;
        $fp = $this->openStateFile();
        if ($fp !== null) {
            $this->writeTo($fp, $this->state);
            $this->closeFile($fp);
        }
    }
}

function get_circuit_breaker(string $name, array $config = []): CircuitBreaker
{
    if (!isset($GLOBALS['__circuit_breakers'])) {
        $GLOBALS['__circuit_breakers'] = [];
    }
    if (!isset($GLOBALS['__circuit_breakers'][$name])) {
        $GLOBALS['__circuit_breakers'][$name] = new CircuitBreaker($name, $config);
    }
    return $GLOBALS['__circuit_breakers'][$name];
}

/** Emit a controlled 503 for an open circuit / unavailable service and stop. */
function circuit_breaker_unavailable_response(
    string $service,
    string $message = 'Service temporarily unavailable. Please retry shortly.',
    string $reason = 'circuit_open'
): void
{
    if (!headers_sent()) {
        http_response_code(503);
        header('Content-Type: application/json; charset=UTF-8');
        header('Retry-After: 30');
    }
    $requestId = $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16));
    echo json_encode([
        'success' => false,
        'message' => $message,
        'data' => null,
        'meta' => [
            'request_id' => $requestId,
            'service' => $service,
            'reason' => $reason,
        ],
    ]);
    exit();
}
