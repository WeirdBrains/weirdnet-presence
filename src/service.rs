//! The directory as a [`weirdnet_service`] service.
use crate::directory::{Directory, Refusal};
use crate::record::Signed;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use weirdnet_net::{Message, Node};
use weirdnet_service::net::Server;
use weirdnet_service::{Access, Admitted, AllowAll, ProtocolId, Service, ServiceError, SessionOptions};

/// The protocol id.
pub const PROTOCOL: &str = "/weirdnet/presence";
/// The protocol version.
pub const VERSION: u32 = 1;

/// The protocol id as a [`ProtocolId`].
pub fn protocol() -> ProtocolId {
    ProtocolId::new(PROTOCOL, VERSION).expect("a valid protocol id")
}

/// A request to the directory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Req {
    /// Publish a signed record.
    Publish(Signed),
    /// One page of an app's online list, after the key `after` (the previous page's cursor).
    Page {
        /// The app tag.
        app: String,
        /// The cursor from the previous page.
        after: Option<Vec<u8>>,
        /// The most records wanted; the directory caps it.
        limit: u32,
    },
    /// How many an app has listed.
    Count {
        /// The app tag.
        app: String,
    },
}

/// A directory's answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Resp {
    /// The publish was kept.
    Ok,
    /// A page and the cursor for the next, if there is one.
    Page {
        /// The records.
        items: Vec<Signed>,
        /// The cursor for the next page.
        next: Option<Vec<u8>>,
    },
    /// A count.
    Count(usize),
}

/// The service over a [`Directory`].
pub struct DirService(pub Arc<Directory>);

fn refuse(r: Refusal) -> ServiceError {
    ServiceError::App { code: r.code().into(), message: r.code().into() }
}

impl Service for DirService {
    type Request = Req;
    type Response = Resp;

    fn access(&self, request: &Req) -> Access {
        Access::new(match request {
            Req::Publish(_) => "presence.publish",
            _ => "presence.read",
        })
    }

    async fn call(&self, _who: Admitted, request: Req) -> Result<Resp, ServiceError> {
        match request {
            Req::Publish(s) => self.0.publish(s).map(|_| Resp::Ok).map_err(refuse),
            Req::Page { app, after, limit } => {
                let (items, next) = self.0.page(&app, after, limit);
                Ok(Resp::Page { items, next })
            }
            Req::Count { app } => Ok(Resp::Count(self.0.count(&app))),
        }
    }
}

/// Serve `dir` on `node` at [`protocol`], open to every peer (the signature, ban list and rate
/// limit are the controls). Dropping the returned [`Server`] stops serving.
pub fn serve<Q: Message, R: Message>(node: &Arc<Node<Q, R>>, dir: Arc<Directory>) -> Result<Server, ServiceError> {
    let opts = SessionOptions::default().with_max_in_flight(256).with_max_queued(8192);
    Server::builder(node).service(&protocol(), Arc::new(DirService(dir)), Arc::new(AllowAll), opts).start()
}
