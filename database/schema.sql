-- PassShield: Smart & Encrypted Password Manager
-- Zero-Knowledge MySQL Schema
-- Note: Zero plaintext credentials, master passwords, or vault keys are stored.

CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    email VARCHAR(255) NOT NULL,
    role ENUM('student', 'admin') NOT NULL DEFAULT 'student',
    status ENUM('active', 'deactivated') NOT NULL DEFAULT 'active',
    auth_key_hash VARCHAR(255) NOT NULL,
    kdf_algorithm VARCHAR(32) NOT NULL DEFAULT 'argon2id',
    kdf_salt VARCHAR(64) NOT NULL,
    kdf_params JSON NOT NULL,
    wrapped_vault_key_mp TEXT NOT NULL,
    mp_wrap_iv VARCHAR(64) NOT NULL,
    wrapped_vault_key_rk TEXT NOT NULL,
    rk_salt VARCHAR(64) NOT NULL,
    rk_wrap_iv VARCHAR(64) NOT NULL,
    failed_login_attempts INT UNSIGNED NOT NULL DEFAULT 0,
    locked_until DATETIME NULL DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME NULL DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_role_status (role, status),
    KEY idx_users_locked_until (locked_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS vault_items (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    ciphertext LONGTEXT NOT NULL,
    salt VARCHAR(64) NOT NULL,
    iv VARCHAR(64) NOT NULL,
    format_version INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_vault_items_user_id (user_id),
    KEY idx_vault_items_user_updated (user_id, updated_at),
    CONSTRAINT fk_vault_items_user
        FOREIGN KEY (user_id) REFERENCES users (id)
        ON DELETE CASCADE
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    actor_user_id BIGINT UNSIGNED NULL DEFAULT NULL,
    event_type VARCHAR(64) NOT NULL,
    target_email VARCHAR(255) NULL DEFAULT NULL,
    details TEXT NULL DEFAULT NULL,
    ip_address VARCHAR(45) NULL DEFAULT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_audit_logs_created_at (created_at),
    KEY idx_audit_logs_event_type (event_type),
    KEY idx_audit_logs_actor_user_id (actor_user_id),
    CONSTRAINT fk_audit_logs_actor
        FOREIGN KEY (actor_user_id) REFERENCES users (id)
        ON DELETE SET NULL
        ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
