-- QR Code Onboarding Public Flow - 2026-12-04
--
-- Adds tables for the public-facing QR onboarding journey:
--   1. marketing_qr_codes   -> main poster/billboard QR (staff-managed)
--   2. viewing_slots        -> landlord-provided viewing dates/times
--   3. viewing_bookings     -> tenant booked viewings
--   4. contract_forms       -> Google Form digital contract per unit
--
-- Additive and safe to re-run.

-- ---------------------------------------------------------------------------
-- marketing_qr_codes: one main QR code per property for poster/billboard use
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS marketing_qr_codes (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    property_id INT NOT NULL,
    token CHAR(64) NOT NULL,
    url VARCHAR(500) NOT NULL,
    label VARCHAR(150) NOT NULL DEFAULT 'Main marketing poster',
    expires_at DATETIME NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_by INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_marketing_qr_token (token),
    KEY idx_marketing_qr_property (property_id),
    KEY idx_marketing_qr_active (is_active),
    CONSTRAINT fk_marketing_qr_property FOREIGN KEY (property_id)
        REFERENCES properties (id) ON DELETE CASCADE,
    CONSTRAINT fk_marketing_qr_created_by FOREIGN KEY (created_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- viewing_slots: available dates/times a landlord offers for unit viewings
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS viewing_slots (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    unit_id INT NOT NULL,
    slot_date DATE NOT NULL,
    start_time TIME NOT NULL,
    end_time TIME NOT NULL,
    is_available TINYINT(1) NOT NULL DEFAULT 1,
    created_by INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_viewing_slots_unit_date (unit_id, slot_date),
    KEY idx_viewing_slots_available (is_available),
    CONSTRAINT fk_viewing_slots_unit FOREIGN KEY (unit_id)
        REFERENCES units (id) ON DELETE CASCADE,
    CONSTRAINT fk_viewing_slots_created_by FOREIGN KEY (created_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- viewing_bookings: tenant bookings for a viewing slot
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS viewing_bookings (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    unit_id INT NOT NULL,
    slot_id INT UNSIGNED NOT NULL,
    tenant_name VARCHAR(100) NOT NULL,
    tenant_email VARCHAR(150) NOT NULL,
    tenant_phone VARCHAR(20) NOT NULL,
    status ENUM('pending', 'confirmed', 'cancelled', 'completed')
        NOT NULL DEFAULT 'pending',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_viewing_bookings_unit (unit_id),
    KEY idx_viewing_bookings_slot (slot_id),
    KEY idx_viewing_bookings_status (status),
    CONSTRAINT fk_viewing_bookings_unit FOREIGN KEY (unit_id)
        REFERENCES units (id) ON DELETE CASCADE,
    CONSTRAINT fk_viewing_bookings_slot FOREIGN KEY (slot_id)
        REFERENCES viewing_slots (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ---------------------------------------------------------------------------
-- contract_forms: digital contract (Google Form) linked to a unit / contract
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS contract_forms (
    id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    unit_id INT NOT NULL,
    lease_contract_id INT UNSIGNED NULL,
    google_form_url VARCHAR(500) NOT NULL,
    title VARCHAR(200) NOT NULL DEFAULT 'Residential Lease Agreement',
    description VARCHAR(500) NULL,
    contract_reference VARCHAR(40) NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_by INT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_contract_forms_unit (unit_id),
    KEY idx_contract_forms_lease (lease_contract_id),
    KEY idx_contract_forms_active (is_active),
    CONSTRAINT fk_contract_forms_unit FOREIGN KEY (unit_id)
        REFERENCES units (id) ON DELETE CASCADE,
    CONSTRAINT fk_contract_forms_lease FOREIGN KEY (lease_contract_id)
        REFERENCES lease_contracts (id) ON DELETE SET NULL,
    CONSTRAINT fk_contract_forms_created_by FOREIGN KEY (created_by)
        REFERENCES users (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Defensive index guards
SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE marketing_qr_codes ADD INDEX idx_marketing_qr_active (is_active)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'marketing_qr_codes'
      AND INDEX_NAME = 'idx_marketing_qr_active'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE viewing_slots ADD INDEX idx_viewing_slots_available (is_available)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'viewing_slots'
      AND INDEX_NAME = 'idx_viewing_slots_available'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE contract_forms ADD INDEX idx_contract_forms_active (is_active)',
        'SELECT 1')
    FROM information_schema.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'contract_forms'
      AND INDEX_NAME = 'idx_contract_forms_active'
);
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
