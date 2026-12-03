//! Publishing to a directory and reading its list.
use crate::record::{Record, Signed};
use crate::service::{Req, Resp, protocol};
use std::collections::HashSet;
use weirdnet_service::{Client, ServiceError, Session};

/// A session with the directory run by `directory_peer` (a peer id string). The client must
/// be able to dial it (see `weirdnet_service::net::NetDialer::hint`).
pub async fn open_session(client: &Client, directory_peer: &str) -> Result<Session<Req, Resp>, ServiceError> {
    client.session::<Req, Resp>(directory_peer, &protocol()).await
}

/// Publish a signed record. A refusal comes back as `ServiceError::App` with the code
/// (`bad-signature`, `rate-limited`, ...).
pub async fn publish(session: &Session<Req, Resp>, signed: Signed) -> Result<(), ServiceError> {
    session.call(&Req::Publish(signed)).await.map(|_| ())
}

/// The whole online list for `app`, paged `limit` at a time. Every record's signature is
/// checked here; records that fail, and repeats, are dropped, so a dishonest directory can hide
/// a record but cannot invent one. Records are returned in key order.
pub async fn list(session: &Session<Req, Resp>, app: &str, limit: u32) -> Result<Vec<Record>, ServiceError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut after = None;
    loop {
        let resp = session.call(&Req::Page { app: app.into(), after: after.clone(), limit }).await?;
        let Resp::Page { items, next } = resp else {
            return Err(ServiceError::App { code: "bad-response".into(), message: "not a page".into() });
        };
        for s in items {
            if s.rec.app == app && !s.rec.withdrawn && s.verify() && seen.insert(s.rec.key.clone()) {
                out.push(s.rec);
            }
        }
        match next {
            Some(n) if after.as_ref() != Some(&n) => after = Some(n),
            _ => break,
        }
    }
    Ok(out)
}
