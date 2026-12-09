CREATE TABLE races_support_challenges (
    nonce BINARY(32) PRIMARY KEY,
    action_name VARCHAR(24) NOT NULL,
    endpoint_key BINARY(32) NOT NULL,
    context_hash BINARY(32) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    INDEX ix_challenge_expiry (expires_at)
) ENGINE=InnoDB;
