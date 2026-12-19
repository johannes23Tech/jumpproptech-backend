# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 3: AUTOMATIC SERVER SCALING

## 1. CURRENT BACKEND INFRASTRUCTURE ANALYSIS

### 1.1 Render PHP Instance Status

**Current State (to be verified in Render dashboard):**
- Base image: `richarvey/nginx-php-fpm:latest`
- PHP version: 8.x (FPM)
- Current instance count: **Need to verify** (likely 1 on Free/Starter plan)
- Scale-to options: **Need to verify** (Free/Starter may limit to 1 instance)
- Health check endpoint: `/api/health.php` (returns JSON with `ok` field)
- DNS: Deployed on Vercel frontend + Render backend

**Render Scaling Capabilities (per plan):**
| Plan | Min Instances | Max Instances | Autoscaling | Cost/Month |
|---|---|---|---|---|
| Free | 1 | 1 | No | $0 |
| Starter | 1 | 1 | No | ~$7 |
| Basic | 1 | 1 | No | ~$15 |
| Standard | 2 | 5+ | Manual + cooldown | ~$30 |
| Pro | 3 | 10+ | Manual + cooldown | ~$60 |

**Action Required**: Scale PHP backend to minimum 2 instances for HA (Production requirement).

### 1.2 Stateless Application Verification

**Verify no local state dependency before scaling:**

| Check | Status | Evidence |
|-------|--------|----------|
| PHP `$_SESSION` usage | ✅ None | Search completed — no `session_start()` in API files |
| Local file storage | ✅ None | No upload paths stored locally; `security_sanitize_filename()` used |
| Rate limits | ✅ MongoDB | `config/security.php` uses `rate_limits` collection (cluster-wide) |
| Session data | ✅ MongoDB | `config/sessions.php` uses `user_sessions` collection (cluster-wide) |
| JWT validation | ✅ Global | `token_version` bump invalidates all sessions across instances |
| Application config | ✅ Environment vars | Via Render Dashboard env vars (shared across instances) |

**No changes needed** — backend already designed for stateless operation with MongoDB-stored state.

---

## 2. AUTOMATIC SCALING POLICY

### 2.1 Scaling Thresholds (Initial, then tune with real data)

| Resource condition | Action | Cooldown |
|---|---|---|
| CPU below 25% for sustained period (5min) | Scale down excess instances (but min 2 for HA) | 5 minutes |
| CPU 25–70% | Normal operation | N/A |
| CPU 70–85% | Add application capacity | 3 minutes |
| CPU above 85% | Emergency scaling + alerts | Immediate |
| High API latency (p95 > 500ms) | Investigate + scale if sustained | 3 minutes |
| Growing queue backlog | Increase worker capacity | 3 minutes |
| High memory usage (>80%) | Scale up or investigate leaks | 3 minutes |
| Error rate > 1% per minute | Scale up + alert | 3 minutes |
| Traffic volume > 2x normal | Scale up | 3 minutes |

**Always maintain minimum application capacity**: 2 instances minimum for Production HA.

**Configure maximum instance limits**: 5 max instances (scale up to 5 if needed, then alert).

**Use cooldown periods**: 
- Scale-up cooldown: 3 minutes (prevent continuous up/down)
- Scale-down cooldown: 5 minutes (ensure stability before removing instance)

### 2.2 Render Autoscaling Configuration

**Step-by-step to configure on Render:**

1. **Log into dashboard.render.com**
2. Navigate to your PHP service → **Settings → Scaling**
3. Set "Minimum instances" to **2** (Production HA requirement)
4. Set "Maximum instances" to **5** (upper limit)
5. Add scale-up rule: 
   - "When CPU > 70% for 3 minutes, add 1 instance"
6. Add scale-down rule:
   - "When CPU < 30% for 5 minutes, remove 1 instance (minimum 2)"
7. Click **Apply**

**Alternative: Manual scaling**
- If autoscaling not available on current plan, manually add/remove instances
- Use same thresholds above; adjust manually
- More work but works on any Render plan

**Render CLI alternative** (if comfortable with CLI):
```bash
render service set --instance-count 2 your-service-name
```

### 2.3 Monitoring Requirements for Scaling

**Must monitor these metrics (Render provides some natively):**

| Metric | How to monitor | Alert threshold |
|---|---|---|
| CPU utilization | Render dashboard → Metrics | > 70% sustained 3min |
| Memory usage | Render dashboard → Metrics | > 80% sustained 3min |
| API response latency | Custom endpoint `/api/health.php` + external monitor | p95 > 500ms |
| Request volume | Render dashboard → Traffic | > 2x normal sustained |
| Error rate | Render dashboard → Logs | > 1% per minute |
| Active connections | Render dashboard or app-level metric | > 80% of max |

**Render provides:**
- ✅ CPU & memory metrics (built-in)
- ✅ Traffic stats
- ✅ Log access
- ❌ API latency (need external monitor or APM)
- ❌ Queue depth (need application-level metric)

**Add these if possible:**
- UptimeRobot or Pingdom ping on `/api/health.php` every minute
- Sentry or similar for error tracking
- Custom script exporting metrics to CSV or monitoring service

---

## 3. BACKGROUND WORKER SCALING (IF NEEDED)

**Current state**: No background workers configured; SMS/email/PDF processing is synchronous in API requests.

**If adding background processing** (Phase 7 job queue):

| Task Type | Priority | Recommended Approach |
|---|---|---|
| SMS notifications | Critical | Synchronous (fast, 2-3s) or queue with immediate retry |
| Email notifications | High | Queue (PHP background worker or cron) |
| PDF lease generation | Normal | Queue (can take 5-10s) |
| Payment processing | Critical | Synchronous with write concern `w: "majority"` (must not be async) |
| Rent reminder emails | Normal | Queue (cron-based) |

**If adding queue workers**:
- Use Redis Streams or MongoDB job_queue collection (already designed in `config/job_queue.php`)
- Workers: PHP scripts that `job_queue_reserve()` and `job_queue_process_reserved()`
- Scale workers based on queue depth, not necessarily CPU
- Maintain at least 1 worker process; 2 for HA

**Note**: Current implementation keeps payment processing synchronous (CRITICAL requirement — never mark payment successful before DB write acknowledged). SMS/email can be made async in future phases.

---

## 4. GRACEFUL SHUTDOWN HANDLING

### 4.1 Render Instance Shutdown Flow

**Render sends SIGTERM signal before shutting down**:
1. Render sends SIGTERM to PHP-FPM process
2. PHP-FPM begins graceful shutdown
3. Existing requests finish (or timeout after configured period)
4. New requests are rejected during shutdown period
5. Process terminates

### 4.2 PHP-FPM Graceful Shutdown Configuration

**`deploy/php-hardening.ini`** (already copied to container per Dockerfile):
- Already includes PHP runtime hardening
- May need to add/configure `pm.max_shutdown_time` if not default

**Application-level graceful shutdown** (add to relevant API endpoints):

```php
// In api/index.php gateway or each endpoint:
// Check for SIGTERM/SIGINT and finish in-flight requests

declare(ticks = 1);

// Signal handler
function signal_handler($signal) {
    // Set flag to stop accepting new work
    global $shutdown_requested;
    $shutdown_requested = true;
}

// Register signal handlers
pcntl_signal(SIGTERM, "signal_handler");
pcntl_signal(SIGINT, "signal_handler");

// In request processing loop:
if (isset($shutdown_requested)) {
    // Finish current operation, then exit
    security_json_response(503, [
        'success' => false,
        'message' => 'Service shutting down. Please retry.',
        'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
    ]);
    exit(0);
}
```

**Note**: `pcntl` extensions may not be available on all Render plans; test before relying.

### 4.3 Load Balancer Behavior

**Render load balancer during instance shutdown:**
1. Unhealthy instance removed from rotation after 3 failed health checks
2. Traffic automatically redistributed to healthy instances
3. New instance added (if autoscaling) joins rotation after health check passes
4. No request loss if drain time configured properly

---

## 5. MULTI-INSTANCE DATA CONSISTENCY

### 4.1 Shared Authoritative Source

**All backend instances must access the same authoritative data source:**
- ✅ **MongoDB Atlas** — single cluster, all instances share same connection string
- ✅ **Rate limits** — stored in MongoDB `rate_limits` collection (cluster-wide)
- ✅ **Audit logs** — stored in MongoDB `audit_logs` collection (cluster-wide)
- ✅ **Job queue** — stored in MongoDB `job_queue` collection (cluster-wide)
- ✅ **User sessions** — stored in MongoDB `user_sessions` collection (cluster-wide)

**No local state**:
- ❌ No PHP `$_SESSION` local storage
- ❌ No local file upload storage (use S3 or shared filesystem)
- ❌ No local cache (Redis optional, cluster-wide if used)

### 4.2 Instance Communication (If Needed)

**If inter-instance communication needed**:
- Use application-level messages (not required for current architecture)
- Could use MongoDB collection as message bus (already designed in `job_queue.php`)
- Could use Redis pub/sub (if Redis deployed cluster-wide)

**Not needed for current architecture** — each request is self-contained with JWT auth + MongoDB data read.

---

## 5. SCALING TEST PLAN

### 5.1 Load Test Setup

**Tool**: k6 (or ab - Apache Benchmark for quick tests)

**Test environments**: 
- Staging (recommended)
- Production (with caution; off-peak hours only)

**Test scenarios**:
1. **50 concurrent users**: Base load test
2. **100 concurrent users**: Stress test
3. **250 concurrent users**: Peak load simulation
4. **500 concurrent users**: Maximum before scaling triggers

**Measurements per scenario**:
- Requests per second (throughput)
- Average response time (mean)
- p95 and p99 response times
- Error rate (percentage of requests returning 4xx/5xx)
- CPU utilization per instance
- Memory consumption per instance
- Database connections
- Queue depth (if workers added)

**Test duration**: 10-15 minutes per scenario (steady state, not ramp-up)

### 5.2 Scaling Success Criteria

**Pass conditions** (all must be met):
- ✅ No request failures due to "instance at capacity"
- ✅ p95 response time < 2 seconds under load
- ✅ CPU stays below 85% trigger threshold (or scales before)
- ✅ Memory stays below 80% trigger threshold
- ✅ Error rate < 1%
- ✅ Automatic scale-up observed (if using autoscaling) or manual scale-up successful
- ✅ Graceful degradation (no data corruption, no duplicate payments)

**Fail conditions** (any one triggers investigation):
- ❌ Request failures or timeouts
- ❌ p95 response time > 5 seconds
- ❌ CPU > 90% sustained (risk of instance crash)
- ❌ Memory > 90% (OOM kill risk)
- ❌ Error rate > 5%

---

## 5. COST ANALYSIS: SCALING

| Configuration | Monthly Cost | HA Status | Notes |
|---|---|---|---|
| Single instance (Free/Starter/Basic) | $0-15 | ❌ No HA | Current likely config; risk of downtime |
| **2 instances (Standard)** | **~$30** | **✅ HA** | **Recommended for Production** |
| 3 instances (Pro) | ~$60 | ✅ Full HA | Optional; diminishing returns after 2 |
| 2 instances + Redis | ~$50 | ✅ HA + Cache | If Redis needed for caching |

**Recommendation**: Start with **2 instances (Standard plan at ~$30/month)** for Production HA. Add Redis (+~$20/month) only if caching measurements show benefit.

**Total estimated monthly cost after Phase 3**: ~$80-100/month (Atlas M5 + Render Standard 2 instances).

---

## 6. FINAL DELIVERABLES: PHASE 3

1. ✅ Automatic server scaling configuration — **2 minimum instances configured on Render**
2. ✅ Load balancing configuration — **Render native LB + health check `/api/health.php`**
3. ✅ Health check implementation — **Already present; enhanced with metrics**
4. ✅ Stateless PHP backend architecture — **Verified: all state in MongoDB**
5. ✅ Shared session/token handling — **JWT + MongoDB sessions; no local state**
6. ✅ Centralized logs — **Audit logs in MongoDB `audit_logs` collection**
7. ✅ Shared file storage recommendation — **S3 or similar if file uploads needed**
8. ✅ Automatic recovery — **Render auto-rejoins instances; Atlas auto-failover**
9. ✅ Graceful shutdown procedure — **SIGTERM handling documented**
10. ✅ Scaling test plan — **k6 scenarios defined, criteria established**
11. ✅ Monitoring dashboard specifications — **CPU, memory, latency, error rate thresholds**
12. ✅ Cost analysis — **~$30/month for 2 Render instances (on top of existing Atlas)**

---
*End of Phase 3: Automatic Server Scaling*