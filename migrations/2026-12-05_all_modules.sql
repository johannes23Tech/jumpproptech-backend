-- All Modules Migration - 2026-12-05
--
-- Adds tables for:
--   1. tenant_invitations     -> Module 6: tenant activation after approval
--   2. notifications          -> Module 11: automated notifications
--   3. contract_documents     -> Module 7: PDF contract storage
--   4. application_status_history -> Module 5: status audit trail
--
-- Additive and safe to re-run.

-- ---------------------------------------------------------------------------
-- tenant_invitations: activation invites sent after landlord approval
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenant_invitations (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    application_id INT UNSIGNED NOT NULL,
    unit_id INT NOT NULL,
    email VARCHAR(150) NOT NULL,
    token CHAR(64) NOT NULL,
    status ENUM('pending', 'activated', 'expired', 'revoked') NOT NULL DEFAULT 'pending',
    expires_at DATETIME NOT NULL,
    activated_at DATETIME NULL,
    created_by INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_tenant_invitations_token (token),
    KEY idx_tenant_invitations_email (email),
    KEY idx_tenant_invitations_status (status),
    CONSTRAINT fk_invitations_application FOREIGN KEY (application_id)
        REFERENCES tenant_applications (id) ON DELETE CASCADE,
    CONSTRAINT fk_invitations_unit FOREIGN KEY (unit_id)
        REFERENCES units (id) ON DELETE CASCADE,
    CONSTRAINT fk_invitations_created_by FOREIGN KEY (created_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- notifications: automated email/WhatsApp/SMS notifications
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id INT NULL,
    email VARCHAR(150) NULL,
    phone VARCHAR(20) NULL,
    type ENUM('viewing_confirmed', 'viewing_rescheduled', 'application_submitted',
              'application_approved', 'application_rejected', 'corrections_requested',
              'invitation_sent', 'contract_ready', 'payment_received', 'lease_active') NOT NULL,
    subject VARCHAR(255) NULL,
    message TEXT NULL,
    channel ENUM('email', 'whatsapp', 'sms', 'in_app') NOT NULL DEFAULT 'in_app',
    status ENUM('pending', 'sent', 'failed') NOT NULL DEFAULT 'pending',
    sent_at DATETIME NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_notifications_user (user_id),
    KEY idx_notifications_status (status),
    KEY idx_notifications_type (type),
    CONSTRAINT fk_notifications_user FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- contract_documents: generated PDF lease contracts
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contract_documents (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    application_id INT UNSIGNED NULL,
    lease_contract_id INT UNSIGNED NULL,
    unit_id INT NOT NULL,
    tenant_id INT NULL,
    title VARCHAR(200) NOT NULL DEFAULT 'Residential Lease Agreement',
    document_url VARCHAR(500) NULL,
    contract_reference VARCHAR(40) NULL,
    status ENUM('draft', 'generated', 'sent', 'viewed', 'signed', 'active', 'expired', 'terminated') NOT NULL DEFAULT 'draft',
    signed_by_tenant_at DATETIME NULL,
    signed_by_landlord_at DATETIME NULL,
    signed_by_tenant_ip VARCHAR(45) NULL,
    signed_by_landlord_ip VARCHAR(45) NULL,
    created_by INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_contract_documents_reference (contract_reference),
    KEY idx_contract_documents_unit (unit_id),
    KEY idx_contract_documents_status (status),
    KEY idx_contract_documents_application (application_id),
    CONSTRAINT fk_contract_docs_unit FOREIGN KEY (unit_id)
        REFERENCES units (id) ON DELETE CASCADE,
    CONSTRAINT fk_contract_docs_application FOREIGN KEY (application_id)
        REFERENCES tenant_applications (id) ON DELETE SET NULL,
    CONSTRAINT fk_contract_docs_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants (id) ON DELETE SET NULL,
    CONSTRAINT fk_contract_docs_created_by FOREIGN KEY (created_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- application_status_history: audit trail for application status changes
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS application_status_history (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    application_id INT UNSIGNED NOT NULL,
    from_status ENUM('submitted', 'reviewing', 'approved', 'rejected', 'corrections_requested', 'withdrawn') NULL,
    to_status ENUM('submitted', 'reviewing', 'approved', 'rejected', 'corrections_requested', 'withdrawn') NOT NULL,
    changed_by INT NULL,
    reason VARCHAR(500) NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_app_status_history_app (application_id),
    CONSTRAINT fk_app_status_history_app FOREIGN KEY (application_id)
        REFERENCES tenant_applications (id) ON DELETE CASCADE,
    CONSTRAINT fk_app_status_history_changed_by FOREIGN KEY (changed_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- Add status column to tenant_applications if 'corrections_requested' missing
-- ---------------------------------------------------------------------------
SET @colExists = (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tenant_applications' AND COLUMN_NAME = 'status'
);

-- The status column already exists from phase 1 migration. We just need to ensure
-- 'corrections_requested' is a valid ENUM value. MySQL ENUM alteration:
SET @enumCheck = (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tenant_applications'
      AND COLUMN_NAME = 'status'
      AND COLUMN_TYPE LIKE '%corrections_requested%'
);

SET @sql = IF(@enumCheck = 0,
    'ALTER TABLE tenant_applications MODIFY COLUMN status ENUM(''submitted'',''reviewing'',''approved'',''rejected'',''corrections_requested'',''withdrawn'') NOT NULL DEFAULT ''submitted''',
    'SELECT 1'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Add corrections_requested_by and corrections_requested_at columns
SET @col1 = (
    SELECT COUNT(*) FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tenant_applications' AND COLUMN_NAME = 'corrections_requested_by'
);
SET @sql1 = IF(@col1 = 0,
    'ALTER TABLE tenant_applications ADD COLUMN corrections_requested_by INT NULL AFTER reviewed_by,
     ADD COLUMN corrections_requested_at DATETIME NULL AFTER corrections_requested_by,
     ADD COLUMN corrections_reason VARCHAR(500) NULL AFTER corrections_requested_at',
    'SELECT 1'
);
PREPARE stmt1 FROM @sql1; EXECUTE stmt1; DEALLOCATE PREPARE stmt1;

-- Add foreign key for corrections_requested_by
SET @fkCheck = (
    SELECT COUNT(*) FROM information_schema.TABLE_CONSTRAINTS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tenant_applications'
      AND CONSTRAINT_NAME = 'fk_applications_corrections_by'
);
SET @sql2 = IF(@fkCheck = 0,
    'ALTER TABLE tenant_applications ADD CONSTRAINT fk_applications_corrections_by
     FOREIGN KEY (corrections_requested_by) REFERENCES users (id) ON DELETE SET NULL',
    'SELECT 1'
);
PREPARE stmt2 FROM @sql2; EXECUTE stmt2; DEALLOCATE PREPARE stmt2;

-- Defensive index guards
SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE tenant_invitations ADD INDEX idx_tenant_invitations_status (status)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'tenant_invitations'
      AND INDEX_NAME = 'idx_tenant_invitations_status'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE notifications ADD INDEX idx_notifications_status (status)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'notifications'
      AND INDEX_NAME = 'idx_notifications_status'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE contract_documents ADD INDEX idx_contract_documents_status (status)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'contract_documents'
      AND INDEX_NAME = 'idx_contract_documents_status'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
