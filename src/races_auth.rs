//! RACES V2 authorization primitives. Not yet wired into network handlers.
//! The issuer signs a short-lived, endpoint-specific grant. The endpoint
//! signs a fresh server challenge and the grant signature. The caller MUST
//! generate a random challenge per connection and consume it atomically.
use sodiumoxide::crypto::sign::ed25519::{self, PublicKey, Signature};
use serde::{Deserialize, Serialize};

pub const MAX_GRANT_SECONDS: u64 = 600;
const DOMAIN: &[u8] = b"RACES-SUPPORT-V2-PROOF\0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub version: u8,
    pub session: String,
    pub endpoint: String,
    pub peer: String,
    pub endpoint_key: [u8; 32],
    pub peer_key: [u8; 32],
    pub audience: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthError {
    Malformed,
    Signature,
    Expired,
    Scope,
    Proof,
}

/// Validate the exact signed payload, then its scope and endpoint proof.
/// Challenge freshness, session state, revocation and single-use consumption
/// are separate mandatory checks in the transport integration.
pub fn verify(
    issuer: &PublicKey,
    payload: &[u8],
    signature: &Signature,
    proof: &Signature,
    challenge: &[u8; 32],
    audience: &str,
    session: &str,
    endpoint: &str,
    peer: &str,
    now: u64,
) -> Result<Grant, AuthError> {
    if payload.len() > 4096 {
        return Err(AuthError::Malformed);
    }
    if !ed25519::verify_detached(signature, payload, issuer) {
        return Err(AuthError::Signature);
    }
    let grant: Grant = serde_json::from_slice(payload).map_err(|_| AuthError::Malformed)?;
    if grant.version != 2 || grant.session.is_empty() || grant.endpoint.is_empty()
        || grant.peer.is_empty() || grant.endpoint == grant.peer {
        return Err(AuthError::Malformed);
    }
    if grant.expires_at <= now || grant.issued_at > now
        || grant.expires_at <= grant.issued_at
        || grant.expires_at - grant.issued_at > MAX_GRANT_SECONDS {
        return Err(AuthError::Expired);
    }
    if grant.audience != audience || grant.session != session
        || grant.endpoint != endpoint || grant.peer != peer {
        return Err(AuthError::Scope);
    }
    let key = PublicKey::from_slice(&grant.endpoint_key).ok_or(AuthError::Malformed)?;
    if !ed25519::verify_detached(proof, &proof_message(signature, challenge), &key) {
        return Err(AuthError::Proof);
    }
    Ok(grant)
}

pub fn proof_message(signature: &Signature, challenge: &[u8; 32]) -> Vec<u8> {
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(&signature.to_bytes());
    msg.extend_from_slice(challenge);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_grant_and_rejects_wrong_scope_expiry_and_proof() {
        sodiumoxide::init().unwrap();
        let (issuer, issuer_secret) = ed25519::gen_keypair();
        let (endpoint_key, endpoint_secret) = ed25519::gen_keypair();
        let grant = Grant {
            version: 2, session: "session-1".into(), endpoint: "tech".into(),
            peer: "customer".into(), endpoint_key: endpoint_key.0, peer_key: [9;32],
            audience: "hbbs".into(), issued_at: 100, expires_at: 200,
        };
        let payload = serde_json::to_vec(&grant).unwrap();
        let sig = ed25519::sign_detached(&payload, &issuer_secret);
        let challenge = [7; 32];
        let proof = ed25519::sign_detached(&proof_message(&sig, &challenge), &endpoint_secret);
        let check = |audience: &str, peer: &str, now, nonce: &[u8;32]| {
            verify(&issuer, &payload, &sig, &proof, nonce, audience, "session-1", "tech", peer, now)
        };
        assert_eq!(check("hbbs", "customer", 150, &challenge), Ok(grant));
        assert_eq!(check("hbbr", "customer", 150, &challenge), Err(AuthError::Scope));
        assert_eq!(check("hbbs", "other", 150, &challenge), Err(AuthError::Scope));
        assert_eq!(check("hbbs", "customer", 200, &challenge), Err(AuthError::Expired));
        assert_eq!(check("hbbs", "customer", 150, &[8;32]), Err(AuthError::Proof));
        let mut tampered = payload.clone();
        tampered.push(b' ');
        assert_eq!(verify(&issuer, &tampered, &sig, &proof, &challenge, "hbbs", "session-1", "tech", "customer", 150), Err(AuthError::Signature));
    }
}


/// Connection-local challenge; the handler must consume it before verification.
pub struct Challenge {
    nonce: Option<[u8; 32]>,
    created: std::time::Instant,
}

impl Challenge {
    pub fn new() -> Result<Self, AuthError> {
        sodiumoxide::init().map_err(|_| AuthError::Malformed)?;
        let mut nonce = [0u8; 32];
        sodiumoxide::randombytes::randombytes_into(&mut nonce);
        Ok(Self { nonce: Some(nonce), created: std::time::Instant::now() })
    }

    pub fn nonce(&self) -> Option<[u8; 32]> {
        self.nonce
    }

    pub fn consume(&mut self) -> Result<[u8; 32], AuthError> {
        let nonce = self.nonce.take().ok_or(AuthError::Proof)?;
        if self.created.elapsed() >= std::time::Duration::from_secs(30) {
            return Err(AuthError::Expired);
        }
        Ok(nonce)
    }
}

#[cfg(test)]
mod challenge_tests {
    use super::*;
    #[test]
    fn challenge_is_random_and_single_use() {
        let mut first = Challenge::new().unwrap();
        let second = Challenge::new().unwrap();
        assert_ne!(first.nonce(), second.nonce());
        let expected = first.nonce().unwrap();
        assert_eq!(first.consume(), Ok(expected));
        assert_eq!(first.nonce(), None);
        assert_eq!(first.consume(), Err(AuthError::Proof));
    }

    #[test]
    fn expired_challenge_is_consumed_and_rejected() {
        let mut c = Challenge::new().unwrap();
        c.created -= std::time::Duration::from_secs(31);
        assert_eq!(c.consume(), Err(AuthError::Expired));
        assert_eq!(c.consume(), Err(AuthError::Proof));
    }
}


/// Only complementary grants for the same session may be paired.
/// Inputs must already have passed signature, proof, expiry and revocation
/// validation. The relay must consume the authorization for each leg once.
pub fn validate_relay_pair(first: &Grant, second: &Grant, now: u64) -> Result<(), AuthError> {
    if first.audience != "hbbr" || second.audience != "hbbr"
        || first.session != second.session
        || first.endpoint != second.peer || first.peer != second.endpoint
        || first.endpoint == second.endpoint || first.endpoint_key == second.endpoint_key
        || first.endpoint_key != second.peer_key || first.peer_key != second.endpoint_key {
        return Err(AuthError::Scope);
    }
    for grant in [first, second] {
        if grant.issued_at > now || grant.expires_at <= now {
            return Err(AuthError::Expired);
        }
    }
    Ok(())
}

/// Wire representation for the authenticated handshake, independent of
/// RustDesk's existing public license key. Binary values use standard base64.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthEnvelope {
    pub payload: String,
    pub signature: String,
    pub proof: String,
}

impl AuthEnvelope {
    /// Consume the connection challenge before decoding untrusted input.
    /// The expected identities must come from trusted session state, not
    /// from the envelope itself.
    pub fn authenticate(
        &self, challenge: &mut Challenge, issuer: &PublicKey,
        audience: &str, session: &str, endpoint: &str, peer: &str, now: u64,
    ) -> Result<Grant, AuthError> {
        let nonce = challenge.consume()?;
        if self.payload.len() > 5464 || self.signature.len() != 88 || self.proof.len() != 88 {
            return Err(AuthError::Malformed);
        }
        let payload = base64::decode(&self.payload).map_err(|_| AuthError::Malformed)?;
        let signature = base64::decode(&self.signature).map_err(|_| AuthError::Malformed)?;
        let proof = base64::decode(&self.proof).map_err(|_| AuthError::Malformed)?;
        let signature = Signature::from_bytes(&signature).map_err(|_| AuthError::Malformed)?;
        let proof = Signature::from_bytes(&proof).map_err(|_| AuthError::Malformed)?;
        verify(issuer, &payload, &signature, &proof, &nonce, audience, session, endpoint, peer, now)
    }
}

#[cfg(test)]
mod pairing_tests {
    use super::*;
    fn grant(endpoint: &str, peer: &str, key: u8) -> Grant {
        Grant { version: 2, session: "s".into(), endpoint: endpoint.into(),
            peer: peer.into(), endpoint_key: [key;32], peer_key: [if key == 1 {2} else {1};32], audience: "hbbr".into(),
            issued_at: 100, expires_at: 200 }
    }

    #[test]
    fn only_complementary_relay_legs_pair() {
        let a = grant("tech", "client", 1);
        let mut b = grant("client", "tech", 2);
        assert_eq!(validate_relay_pair(&a, &b, 150), Ok(()));
        assert_eq!(validate_relay_pair(&a, &a, 150), Err(AuthError::Scope));
        assert_eq!(validate_relay_pair(&a, &b, 200), Err(AuthError::Expired));
        b.session = "other".into();
        assert_eq!(validate_relay_pair(&a, &b, 150), Err(AuthError::Scope));
    }

    #[test]
    fn malformed_envelope_consumes_challenge() {
        sodiumoxide::init().unwrap();
        let (issuer, _) = ed25519::gen_keypair();
        let mut challenge = Challenge::new().unwrap();
        let envelope = AuthEnvelope { payload: "".into(), signature: "".into(), proof: "".into() };
        assert_eq!(envelope.authenticate(&mut challenge, &issuer, "hbbs", "s", "a", "b", 150), Err(AuthError::Malformed));
        assert_eq!(envelope.authenticate(&mut challenge, &issuer, "hbbs", "s", "a", "b", 150), Err(AuthError::Proof));
    }
}


/// Temporary development gate. Normal binaries reject all legacy transport
/// until authenticated handlers are available. Never deploy legacy-test builds.
pub fn legacy_test_mode() -> bool {
    cfg!(feature = "races-legacy-test")
}

#[cfg(all(test, not(feature = "races-legacy-test")))]
#[test]
fn legacy_transport_is_disabled_by_default() {
    assert!(!legacy_test_mode());
}


/// Parse candidate routing fields from bounded input. They are not trusted
/// until authenticate() verifies the signature and the internal API confirms
/// the endpoint key against the authorized session record.
pub fn relay_candidate(envelope: &AuthEnvelope) -> Result<Grant, AuthError> {
    if envelope.payload.len() > 5464 {
        return Err(AuthError::Malformed);
    }
    let payload = base64::decode(&envelope.payload).map_err(|_| AuthError::Malformed)?;
    if payload.len() > 4096 {
        return Err(AuthError::Malformed);
    }
    let grant: Grant = serde_json::from_slice(&payload).map_err(|_| AuthError::Malformed)?;
    if grant.session.len() != 32 || !grant.session.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || grant.audience != "hbbr"
        || !matches!((grant.endpoint.as_str(), grant.peer.as_str()), ("tech", "customer") | ("customer", "tech")) {
        return Err(AuthError::Scope);
    }
    Ok(grant)
}
