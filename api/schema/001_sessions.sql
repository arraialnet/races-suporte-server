-- MariaDB 10.11; application connections must use UTC.
-- Internal identifiers and code MACs are binary; no plaintext codes are stored.
CREATE TABLE races_support_sessions (
    id BINARY(16) PRIMARY KEY,
    technician_id BIGINT UNSIGNED NOT NULL,
    technician_key BINARY(32) NOT NULL,
    customer_key BINARY(32) NULL,
    state ENUM('pending','claimed','authorized','ended','revoked') NOT NULL DEFAULT 'pending',
    created_at DATETIME(6) NOT NULL,
    code_expires_at DATETIME(6) NOT NULL,
    claimed_at DATETIME(6) NULL,
    authorized_at DATETIME(6) NULL,
    session_expires_at DATETIME(6) NULL,
    ended_at DATETIME(6) NULL,
    INDEX ix_technician_state (technician_id,state),
    INDEX ix_expiry (state,code_expires_at)
) ENGINE=InnoDB;

CREATE TABLE races_support_codes (
    code_mac BINARY(32) PRIMARY KEY,
    session_id BINARY(16) NOT NULL UNIQUE,
    expires_at DATETIME(6) NOT NULL,
    INDEX ix_code_expiry (expires_at),
    FOREIGN KEY (session_id) REFERENCES races_support_sessions(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE races_support_events (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    session_id BINARY(16) NOT NULL,
    event_type VARCHAR(32) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    INDEX ix_session_events (session_id,id),
    FOREIGN KEY (session_id) REFERENCES races_support_sessions(id)
) ENGINE=InnoDB;
