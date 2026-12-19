<?php
// config/redis_cache.php — Optional Redis caching layer
//
// Provides caching for frequently accessed data with graceful degradation.
// When Redis is unavailable, all cache operations are no-ops (cache miss),
// and MongoDB remains the permanent source of truth.
//
// Features:
// - Cache expiration (TTL)
// - Cache invalidation
// - Cache key naming conventions
// - Cache versioning where necessary
// - Cache fallback if Redis becomes unavailable
//
// Usage:
//   $cache = get_redis_cache();
//   $cached = $cache->get('dashboard:stats');
//   if ($cached === null) {
//       // Compute from DB
//       $data = compute_dashboard_stats();
//       $cache->set('dashboard:stats', $data, 60); // 60 seconds TTL
//   }
//   return $cached;

// Redis connection configuration
$redisEnabled = false;
$redis = null;

// Attempt to connect to Redis if the extension is available
if (extension_loaded('redis')) {
    try {
        $redis = new Redis();
        $redis->connect(getenv('REDIS_HOST') ?? '127.0.0.1', intval(getenv('REDIS_PORT') ?? 6379));
        // Authenticate if password set
        $redisPassword = getenv('REDIS_PASSWORD');
        if ($redisPassword !== '') {
            $redis->auth($redisPassword);
        }
        $redisEnabled = true;
    } catch (Throwable $e) {
        error_log('Redis connection failed: ' . $e->getMessage());
        $redisEnabled = false;
    }
} else {
    // Only log in development; production would log this on every request.
    if (getenv('APP_ENV') !== 'production') {
        error_log('Redis extension not loaded — caching will fall back to MongoDB-only.');
    }
}

/**
 * Get the Redis cache instance.
 *
 * @return Redis|null Returns Redis instance or null if unavailable
 */
function get_redis_cache(): ?Redis
{
    global $redis, $redisEnabled;

    if ($redisEnabled === true && $redis !== null) {
        return $redis;
    }

    // Try to connect on demand
    try {
        $r = new Redis();
        $r->connect(getenv('REDIS_HOST') ?? '127.0.0.1', intval(getenv('REDIS_PORT') ?? 6379));
        $redis = $r;
        $redisEnabled = true;
        return $r;
    } catch (Throwable $e) {
        error_log('Redis on-demand connection failed: ' . $e->getMessage());
        return null;
    }
}

/**
 * Check if Redis caching is enabled.
 *
 * @return bool
 */
function redis_is_enabled(): bool
{
    global $redis, $redisEnabled;

    if ($redisEnabled === true) {
        return true;
    }

    // Try a ping if not already connected
    if ($redis === null) {
        $r = get_redis_cache();
        if ($r !== null) {
            return true;
        }
    }

    return false;
}

/**
 * Cache key naming convention.
 *
 * Format: "prefix:module:key"
 * Example: "cache:dashboard:stats:2026-01"
 * Example: "cache:properties:123"
 * Example: "cache:users:1001"
 *
 * @param string $prefix Cache prefix/category
 * @param string $key    Cache key identifier
 * @param array  $extra  Additional key components
 * @return string
 */
function redis_key(string $prefix, string $key, array $extra = []): string
{
    $parts = [$prefix, $key];
    foreach ($extra as $k => $v) {
        $parts[] = $k . '=' . (is_array($v) ? json_encode($v) : $v);
    }
    return implode(':', $parts);
}

/**
 * Get a value from the cache.
 *
 * @param string $key Cache key (will be normalized via redis_key())
 * @return mixed|null Cached value, or null if not found/expired/Redis unavailable
 */
function redis_get(string $key): mixed
{
    $cache = get_redis_cache();
    if ($cache === null) {
        // Redis unavailable - return null (caller should compute from DB)
        return null;
    }

    try {
        $stored = $cache->get($key);
        if ($stored !== false) {
            // Unserialize the value
            $decoded = @unserialize($stored);
            if ($decoded !== false) {
                return $decoded;
            }
            // If not serialized, return raw string
            return $stored;
        }
        // Key not found
        return null;
    } catch (Throwable $e) {
        error_log('Redis get failed for key ' . $key . ': ' . $e->getMessage());
        return null; // Fail-open: treat as cache miss
    }
}

/**
 * Set a value in the cache with TTL.
 *
 * @param string $key     Cache key
 * @param mixed  $value  Value to cache (will be serialized)
 * @param int    $ttl    Time-to-live in seconds (default: 300 = 5 minutes)
 * @return bool
 */
function redis_set(string $key, $value, int $ttl = 300): bool
{
    $cache = get_redis_cache();
    if ($cache === null) {
        // Redis unavailable - no-op
        return false;
    }

    try {
        $serialized = serialize($value);
        return $cache->set($key, $serialized, $ttl);
    } catch (Throwable $e) {
        error_log('Redis set failed for key ' . $key . ': ' . $e->getMessage());
        return false;
    }
}

/**
 * Delete a value from the cache.
 *
 * @param string $key Cache key
 * @return bool
 */
function redis_delete(string $key): bool
{
    $cache = get_redis_cache();
    if ($cache === null) {
        return false;
    }

    try {
        return $cache->delete($key);
    } catch (Throwable $e) {
        error_log('Redis delete failed for key ' . $key . ': ' . $e->getMessage());
        return false;
    }
}

/**
 * Check if a key exists in the cache.
 *
 * @param string $key Cache key
 * @return bool
 */
function redis_exists(string $key): bool
{
    $cache = get_redis_cache();
    if ($cache === null) {
        return false;
    }

    try {
        return $cache->exists($key);
    } catch (Throwable $e) {
        error_log('Redis exists failed for key ' . $key . ': ' . $e->getMessage());
        return false;
    }
}

/**
 * Invalidate cache for a specific pattern/prefix.
 *
 * @param string $pattern Cache key pattern (partial match)
 * @return int Number of keys deleted
 */
function redis_invalidate_prefix(string $pattern): int
{
    $cache = get_redis_cache();
    if ($cache === null) {
        return 0;
    }

    try {
        $keys = $cache->keys($pattern);
        if (empty($keys)) {
            return 0;
        }
        return $cache->del(...$keys);
    } catch (Throwable $e) {
        error_log('Redis invalidate prefix failed: ' . $e->getMessage());
        return 0;
    }
}

/**
 * Increment a cached counter with TTL.
 *
 * Useful for counters that need to be atomically incremented.
 *
 * @param string $key      Cache key
 * @param int    $amount   Amount to increment by (default: 1)
 * @param int    $ttl      TTL in seconds if key is newly created (default: 3600)
 * @return int New value after increment, or false on failure
 */
function redis_incr(string $key, int $amount = 1, int $ttl = 3600): int|false
{
    $cache = get_redis_cache();
    if ($cache === null) {
        return false;
    }

    try {
        $newValue = $cache->incrBy($key, $amount);
        // Set TTL if this is a new key (ttl is reset to 0 after incr, so set it)
        if ($newValue === $amount) {
            // Key was created, set TTL
            $cache->expire($key, $ttl);
        }
        return $newValue;
    } catch (Throwable $e) {
        error_log('Redis incr failed for key ' . $key . ': ' . $e->getMessage());
        return false;
    }
}

/**
 * Cache expiration utility.
 *
 * Determines appropriate TTL based on data type and freshness requirements.
 *
 * @param string $dataType Type of data being cached
 * @return int TTL in seconds
 */
function redis_ttl_for(string $dataType): int
{
    $ttls = [
        'dashboard:stats'       => 60,       // 1 minute - financial data changes frequently
        'property:list'         => 300,      // 5 minutes - properties change infrequently
        'unit:availability'    => 120,     // 2 minutes - unit status changes
        'user:profile'          => 3600,     // 1 hour - user profiles stable
        'configuration:ref'     => 86400,    // 24 hours - reference configs stable
        'notification:types'    => 86400,    // 24 hours - notification types never change
        'payment:recent'        => 120,      // 2 minutes - recent payments
    ];

    return $ttls[$dataType] ?? 300; // Default 5 minutes
}

/**
 * Cache invalidation patterns for common scenarios.
 *
 * Should be called when underlying data changes to ensure cache coherence.
 *
 * @param string $entityType 'property', 'unit', 'tenant', 'lease', 'payment', etc.
 * @param int|string  $entityId Entity ID or null for all of a type
 */
function redis_invalidate_entity(string $entityType, $entityId = null): void
{
    $cache = get_redis_cache();
    if ($cache === null) {
        return;
    }

    switch (strtolower($entityType)) {
        case 'dashboard':
            // Invalidate all dashboard-related cache
            redis_delete(redis_key('dashboard', 'stats'));
            redis_invalidate_prefix('dashboard:');
            break;

        case 'property':
            if ($entityId !== null) {
                redis_delete(redis_key('property', (string) $entityId));
            } else {
                redis_invalidate_prefix('property:');
            }
            break;

        case 'unit':
            if ($entityId !== null) {
                redis_delete(redis_key('unit', (string) $entityId));
            } else {
                redis_invalidate_prefix('unit:');
            }
            break;

        case 'tenant':
            if ($entityId !== null) {
                redis_delete(redis_key('tenant', (string) $entityId));
            } else {
                redis_invalidate_prefix('tenant:');
            }
            break;

        case 'lease':
            if ($entityId !== null) {
                redis_delete(redis_key('lease', (string) $entityId));
            } else {
                redis_invalidate_prefix('lease:');
            }
            break;

        case 'payment':
            if ($entityId !== null) {
                redis_delete(redis_key('payment', (string) $entityId));
            } else {
                redis_invalidate_prefix('payment:');
            }
            break;

        case 'all':
            // Invalidate everything - use with caution
            redis_invalidate_prefix('cache:');
            break;
    }
}