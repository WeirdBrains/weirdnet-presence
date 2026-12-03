//! A presence directory for Weirdnet.
//!
//! A node signs a short-lived [`Record`] (who it is, whether it is online, away or busy) and
//! publishes it to a directory; anyone can page the list of who is online. The directory keeps
//! records in memory only, drops each one when it expires, and checks every publish: the
//! signature, the time window, a ban list and a rate limit per identity. Readers verify every
//! signature themselves ([`client::list`]), so a directory can drop or hide records but never
//! forge one.
//!
//! The crate is app-neutral: a record carries a free `app` tag, so one directory can serve
//! several apps, and nothing else about an app lives here. Detail fields (a status line, a
//! project name, last seen) are not part of a record; they travel between trusted nodes only.
//!
//! The wire is a [`weirdnet_service`] service ([`service::DirService`], protocol
//! [`service::PROTOCOL`] version [`service::VERSION`]). The signed bytes of a record are a fixed
//! binary layout, not the wire encoding ([`Record::signing_bytes`]), so a change of wire codec
//! never changes a signature.

pub mod client;
pub mod directory;
pub mod record;
pub mod service;

pub use client::{list, open_session, publish};
pub use directory::{Config, Directory, Stats};
pub use record::{Record, RecordError, Signed, Status};
pub use service::{DirService, Req, Resp, serve};
