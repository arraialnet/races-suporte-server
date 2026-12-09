-- MariaDB 10.11. All application connections must use UTC.
CREATE TABLE races_support_technicians (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(254) NOT NULL UNIQUE,
    display_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    totp_encrypted VARBINARY(512) NULL,
    totp_last_step BIGINT NOT NULL DEFAULT -1,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;
CREATE TABLE races_support_tokens (
    token_hash BINARY(32) PRIMARY KEY,
    technician_id BIGINT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    INDEX ix_token_expiry (expires_at),
    FOREIGN KEY (technician_id) REFERENCES races_support_technicians(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE races_support_limits (
    bucket BINARY(32) NOT NULL,
    window_start BIGINT UNSIGNED NOT NULL,
    attempts INT UNSIGNED NOT NULL,
    PRIMARY KEY (bucket,window_start),
    INDEX ix_window (window_start)
) ENGINE=InnoDB;
