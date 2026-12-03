//! The presence record and its signature.
use serde::{Deserialize, Serialize};
use weirdnet_net::{Keypair, PublicKey};

/// The record layout version this crate writes and accepts.
pub const RECORD_VERSION: u8 = 1;

const DOMAIN: &[u8] = b"weirdnet-presence/1\0";

/// What a node says about itself. Base presence only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Here and available.
    Online,
    /// Here, not paying attention.
    Away,
    /// Here, do not disturb.
    Busy,
}

impl Status {
    fn code(self) -> u8 {
        match self {
            Status::Online => 0,
            Status::Away => 1,
            Status::Busy => 2,
        }
    }
}

/// A presence record, before signing.
///
/// `seq` only grows: a directory keeps the record with the highest `seq` per identity and app.
/// `withdrawn` with a higher `seq` is the tombstone (an identity that goes invisible).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Layout version, [`RECORD_VERSION`].
    pub v: u8,
    /// A free app tag, so one directory can serve several apps.
    pub app: String,
    /// The publisher's public key, protobuf-encoded (as `weirdnet-net` writes it).
    pub key: Vec<u8>,
    /// A display name.
    pub name: String,
    /// The base status.
    pub status: Status,
    /// Grows with every publish.
    pub seq: u64,
    /// When the record was made, milliseconds since the epoch.
    pub issued_ms: i64,
    /// When it stops being listed, milliseconds since the epoch.
    pub expires_ms: i64,
    /// A tombstone: the identity is no longer listed.
    pub withdrawn: bool,
}

/// Why a record could not be made or checked.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// The key could not sign.
    #[error("cannot sign: {0}")]
    Sign(String),
    /// A field is longer than the wire allows.
    #[error("{0} too long")]
    TooLong(&'static str),
}

fn push_lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

impl Record {
    /// The exact bytes that are signed: a domain tag, then the fields in a fixed order, each
    /// string or byte field with a 32-bit big-endian length, integers big-endian.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut v = DOMAIN.to_vec();
        v.push(self.v);
        push_lp(&mut v, self.app.as_bytes());
        push_lp(&mut v, &self.key);
        push_lp(&mut v, self.name.as_bytes());
        v.push(self.status.code());
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.issued_ms.to_be_bytes());
        v.extend_from_slice(&self.expires_ms.to_be_bytes());
        v.push(self.withdrawn as u8);
        v
    }
}

/// A record and its signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    /// The record.
    pub rec: Record,
    /// The publisher's signature over [`Record::signing_bytes`].
    pub sig: Vec<u8>,
}

impl Signed {
    /// A record made now, valid for `ttl_ms`, signed by `kp`.
    pub fn sign(kp: &Keypair, app: &str, name: &str, status: Status, seq: u64, ttl_ms: i64, withdrawn: bool) -> Result<Signed, RecordError> {
        Self::sign_at(kp, app, name, status, seq, crate::directory::now_ms(), ttl_ms, withdrawn)
    }

    /// [`Signed::sign`] with an explicit issue time.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_at(
        kp: &Keypair,
        app: &str,
        name: &str,
        status: Status,
        seq: u64,
        now_ms: i64,
        ttl_ms: i64,
        withdrawn: bool,
    ) -> Result<Signed, RecordError> {
        let rec = Record {
            v: RECORD_VERSION,
            app: app.into(),
            key: kp.public().encode_protobuf(),
            name: name.into(),
            status,
            seq,
            issued_ms: now_ms,
            expires_ms: now_ms + ttl_ms,
            withdrawn,
        };
        let sig = kp.sign(&rec.signing_bytes()).map_err(|e| RecordError::Sign(e.to_string()))?;
        Ok(Signed { rec, sig })
    }

    /// The publisher's peer id as text (what an operator sees in logs and abuse reports), or
    /// `None` if the key does not decode.
    pub fn peer_id(&self) -> Option<String> {
        PublicKey::try_decode_protobuf(&self.rec.key).ok().map(|pk| pk.to_peer_id().to_string())
    }

    /// Whether the signature is the key's signature over the record, and the layout is one this
    /// crate knows.
    pub fn verify(&self) -> bool {
        self.rec.v == RECORD_VERSION
            && PublicKey::try_decode_protobuf(&self.rec.key).map(|pk| pk.verify(&self.rec.signing_bytes(), &self.sig)).unwrap_or(false)
    }
}
