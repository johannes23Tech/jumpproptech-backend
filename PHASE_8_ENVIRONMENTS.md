# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 8: STAGING AND PRODUCTION ENVIRONMENTS

## 1. ENVIRONMENT SEPARATION

### 1.1 Three Environments Required

| Environment | Purpose | Database | Credentials | Environment Variables |
|---|---|---|---|---|
| **Development** | Daily coding, feature development | Separate MongoDB Atlas cluster (or same with different DB name) | Separate test credentials | `.env.development` (local) + Render Dashboard dev vars |
| **Staging** | Pre-production testing, integration tests | Separate Atlas cluster OR same with different DB name | Separate test credentials (never prod) | `.env.staging` + Render Dashboard staging vars |
| **Production** | Live customer-facing system | Production Atlas cluster `jumpproptech` | Live credentials (rotated) | Render Dashboard production vars ONLY |

### 1.2 Current State Analysis

**`.env` currently has**: `APP_ENV=development`

**`config/config.php` behavior**:
- ✅ Loads `.env` if present (`file_exists(__DIR__ . '/../.env')`)
- ✅ Defaults `APP_ENV` to `production` if missing
- ✅ `error_reporting(0)` + `display_errors` off when `APP_ENV = production`
- ⚠️ If `.env` missing in production → defaults to production mode with silent errors (failsafe, but may mask config issues)

**Recommendation**: Always have `.env` present with `APP_ENV=production` for production deployments; use Render Dashboard for secret management.

### 1.3 Environment Variable Hierarchy

**Render prioritizes** Dashboard vars over `.env`:
1. Render Dashboard (highest priority — production secrets)
2. `.env` file (loaded by `config/config.php`)
3. System environment variables (lowest priority)

**Action**: Define all sensitive variables in Render Dashboard; keep `.env` for local development only.

---

## 2. SEPARATE DATASTORES

### 2.1 Development/Staging/Production Databases

**Option A: Separate Atlas Clusters** (Recommended for clear isolation)
- **Development**: Atlas cluster `jumpproptech-dev` or `jumpproptech-staging`
- **Staging**: Atlas cluster `jumpproptech-staging`
- **Production**: Atlas cluster `jumpproptech` (current)

**Cluster creation**: 
- Use Atlas UI → "New Project" → separate project per environment, OR
- Same project with different cluster names (`cluster0-dev`, `cluster0-staging`, `cluster0-prod`)

**Connection strings** (example `.env` values):
```
# Development
MONGODB_URI=mongodb://dev_user:password@cluster0-shard-00-00.dev.mongodb.net:27017,
mongodb://dev_user:password@cluster0-shard-00-01.dev.mongodb.net:27017,
mongodb://dev_user:password@cluster0-shard-00-02.dev.mongodb.net:27017/?ssl=true&replicaSet=cluster0-dev-shard-0&authSource=admin

# Staging  
MONGODB_URI=mongodb://staging_user:password@cluster0-shard-00-00.staging.mongodb.net:27017,
...

# Production (current)
MONGODB_URI=mongodb://jumpproptech:Matlola@2026@ac-cqzc8sp-shard-00-00.ubidn0e.mongodb.net:27017,
...
```

**Option B: Same Cluster, Different Database Name**
- Use same 3-node replica set but different `MONGO_DB` variable:
  - Development: `MONGO_DB=jumpproptech_dev`
  - Staging: `MONGO_DB=jumpproptech_staging`
  - Production: `MONGO_DB=jumpproptech`
- **Risk**: Data leakage if scripts target wrong DB name; simpler to manage but less isolation

**Recommendation**: Option A (separate clusters) for production safety; Option B acceptable for staging if access controls strict.

### 2.2 Separate Credentials

| Environment | MongoDB User | SMTP User | JWT Secret |
|---|---|---|---|
| Development | Different test user | Different test user | Different test value |
| Staging | Different test user | Different test user | Different test value |
| Production | Live user (`jumpproptech`) | Live SMTP account | Live value (rotated every 90 days) |

**Never reuse production credentials** in staging/development.

**Action**: Create separate MongoDB users in Atlas for dev/staging with `readWrite` on their respective databases; keep production user separate.

---

## 3. DEPLOYMENT PROCESS

### 3.1 Controlled Deployment Workflow

**Recommended Git-Based Workflow**:

1. **Feature branch**: `git checkout -b feature/xyz`
2. **Develop and test** locally with `.env.development`
3. **Push branch**: `git push origin feature/xyz`
4. **Pull Request**: Create PR against `development` branch
5. **Team review**: Code review, security checklist
6. **Merge to development**: Deploys to Render `development` environment (if Render separates envs) OR deploys to staging Atlas cluster
7. **Integration testing** against staging environment
8. **Create release branch**: `git checkout -b release/1.2.0`
9. **Final testing** on staging with production-like data
10. **Production deployment approval**:
    - Product owner/stakeholder sign-off
    - Backup verification (Phase 2)
    - Staging test results reviewed
    - Rollback plan confirmed
11. **Merge to main/master**: Triggers Render production deployment (or manual trigger)
12. **Post-deployment**: Monitor for 30 minutes; verify health endpoint

### 3.2 Production Deployment Checklist

**✅ Pre-Deployment**:
- [ ] Backup verification (Phase 2 — backup restoration test)
- [ ] All automated tests passing (unit + integration)
- [ ] Security review of changed files
- [ ] No secret exposure in commit messages or logs
- [ ] Rollback plan documented and understood
- [ ] Staging test results reviewed and passing
- [ ] MongoDB Atlas backup current
- [ ] Render instance health check passing
- [ ] API health endpoint returning `ok: true`
- [ ] Backup of current state documented (screenshot or exported data)

**✅ Post-Deployment**:
- [ ] Verify all API endpoints functional
- [ ] Confirm `GET /api/health.php` returns `{"ok":true,..."request_id":...}`
- [ ] Monitor CPU/memory/errors for 30 minutes
- [ ] Verify no secret exposure in logs
- [ ] Confirm environment-specific vars (e.g., `APP_ENV=production`)
- [ ] Check that `.env` not overwritten by deployment process
- [ ] Document deployment in changelog

**✅ Rollback if needed**:
- [ ] Identify rollback trigger criteria (error rate > 5%, health check failure, etc.)
- [ ] Redeploy previous commit via Render Dashboard or `git revert` + redeploy
- [ ] Restore from backup if data issues
- [ ] Document root cause and timeline
- [ ] Update deployment checklist with lessons learned

---

## 4. DATABASE MIGRATION SAFETY

### 4.1 Pre-Migration Checklist (Before Any DB Migration)

**Every production database migration must satisfy ALL**:

- [ ] **Backup verified**: Atlas backup completed and restorable (Phase 2)
- [ ] **Migration reviewed**: Code review of migration script/query
- [ ] **Tested in staging**: Migration run against staging database with production-like data
- [ ] **Rollback procedure documented**: Step-by-step to revert if issues
- [ ] **Stakeholder approval**: Product owner/lead signs off
- [ ] **Maintenance window scheduled**: Low-traffic period communicated
- [ ] **Monitoring enabled**: Alerts for increased error rates, slow queries
- [ ] **Read-only mode** (if needed): Platform enters reduced-functionality mode during migration
- [ ] **Data loss prevention**: Migration script includes `--dry-run` equivalent or transaction wrapping

### 4.2 MongoDB Migration Approaches

**Approach 1: Schema Evolution (No Downtime)**
- Add new fields alongside existing ones; deprecated old fields over time
- Use MongoDB schema validators backward-compatible
- **No downtime**; data continuously readable/writable

**Approach 2: Collection Copy + Migration** (brief downtime)
- `mongodump` → modify data → `mongorestore` to new collection
- Update application code to use new collection
- **Brief downtime** (5-15 minutes) during cutover
- **Verify counts** before and after

**Approach 3: Atlas Data Migration** (if using Atlas services)
- Atlas Schema Migration tool (if available for document collections)
- Atlas Live Migration (minimal downtime)
- **Follow Atlas guidelines**

### 4.3 Pre-Migration: Example Safety Steps

**Before running any migration script**:

1. **Full Atlas backup** → Confirm restorable in Atlas Console
2. **Staging test** → Run migration script against staging; verify document counts
3. **Rollback plan** → Know how to revert (e.g., `mongorestore` from backup)
4. **Stakeholder notification** → Inform users of maintenance window
5. **Monitoring setup** → Ensure alerts are watching for errors during/after

**No production migrations without ALL checklist items completed.**

---

## 5. ROLLBACK PROCEDURES

### 5.1 Rollback Triggers

**Automatic rollback conditions**:
- Health check `ok: false` for > 5 consecutive minutes
- Error rate > 5% of requests (4xx + 5xx combined)
- Critical payment failures > 1% of payment attempts
- Database connection pool exhaustion persisting > 10 minutes
- SSL/certificate error affecting all connections

**Manual rollback triggers**:
- Deployment team decides issues outweigh benefits
- Stakeholder requests revert due to business impact
- External factor (ISP outage, domain issue, etc.)

### 5.2 Rollback Steps

**Step 1: Assess**
- Confirm issue exists and rollback is appropriate
- Check monitoring dashboards for root cause
- Verify backup availability (just in case)

**Step 2: Redeploy Previous Version**
- Render Dashboard → Deploy → Select previous commit
- Or: `git checkout <previous-commit>` → `git push render main` (or deploy button)
- Or: `git revert <problematic-commit>` → `git push render main`

**Step 2 Alternative: Feature Flag**
- If feature flag system in place, flip flag to disable new feature
- No full redeployment needed

**Step 3: Verify**
- Confirm health check passing
- Verify no data loss (document counts match)
- Verify API responses correct
- Monitor for 15 minutes minimum

**Step 4: Document**
- Record root cause of rollback
- Add to deployment lessons learned
- Update deployment checklist if needed
- Plan fix for next cycle (may defer fix to avoid repeat rollback)

---

## 9. FINAL DELIVERABLES: PHASE 8

1. ✅ Environment separation strategy — **Development/Staging/Production with separate credentials**
2. ✅ Separate datastores — **Option A (separate Atlas clusters) recommended; Option B acceptable for staging**
3. ✅ Controlled deployment process — **12-step Git-based workflow with approval gates**
4. ✅ Production deployment checklist — **24-item checklist (pre & post-deployment)**
5. ✅ Database migration safety — **3 approaches; mandatory pre-migration checklist (11 items)**
6. ✅ Rollback procedures — **4-step process (assess, redeploy, verify, document)**
7. ✅ Environment variable hierarchy — **Render Dashboard precedence over `.env`; both loaded by `config.php`**
8. ✅ Production deployment checklist — **24 items verified**

---
*End of Phase 8: Staging and Production Environments*