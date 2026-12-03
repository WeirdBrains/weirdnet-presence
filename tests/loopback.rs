//! A directory and clients over real TCP on 127.0.0.1 with real weirdnet-net nodes.
use std::sync::Arc;
use weirdnet_net::{DiscoveryMode, Handler, Keypair, Multiaddr, Node, NodeConfig, PeerId, WEIRDNET};
use weirdnet_presence::{Config, Directory, Signed, Status, client, serve};
use weirdnet_service::net::NetDialer;
use weirdnet_service::{Client, ServiceError};

type Q = String;
type R = String;
struct H;
impl Handler<Q, R> for H {
    fn request(&self, _: &PeerId, q: Q) -> R {
        q
    }
}
type N = Arc<Node<Q, R>>;

fn start_node() -> N {
    let cfg = NodeConfig { listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()], discovery: DiscoveryMode::Disabled, ..Default::default() };
    Arc::new(Node::start(&WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).unwrap())
}

fn local_addr(n: &N) -> Multiaddr {
    n.reachable_addrs().iter().find(|a| a.contains("/127.0.0.1/") && !a.contains("p2p-circuit")).expect("a loopback address").parse().unwrap()
}

fn code(e: &ServiceError) -> String {
    match e {
        ServiceError::App { code, .. } => code.clone(),
        other => other.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn publish_list_refuse_ban_and_withdraw_over_the_network() {
    let server = start_node();
    let dir = Arc::new(Directory::new(Config::default()));
    let _svc = serve(&server, dir.clone()).unwrap();
    let addr = local_addr(&server);

    let cn = start_node();
    let d = NetDialer::new(cn.clone());
    d.hint(server.peer_id(), vec![addr]);
    let s = client::open_session(&Client::new(Arc::new(d)), &server.peer_id().to_string()).await.unwrap();

    let a = Keypair::generate_ed25519();
    client::publish(&s, Signed::sign(&a, "demo", "anna", Status::Online, 1, 60_000, false).unwrap()).await.unwrap();
    let b = Keypair::generate_ed25519();
    client::publish(&s, Signed::sign(&b, "other", "bo", Status::Away, 1, 60_000, false).unwrap()).await.unwrap();

    let list = client::list(&s, "demo", 10).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "anna");
    assert_eq!(list[0].key, a.public().encode_protobuf());

    let mut forged = Signed::sign(&b, "demo", "evil", Status::Online, 1, 60_000, false).unwrap();
    forged.rec.key = a.public().encode_protobuf();
    assert_eq!(code(&client::publish(&s, forged).await.unwrap_err()), "bad-signature");

    dir.ban(&a.public().encode_protobuf());
    assert_eq!(code(&client::publish(&s, Signed::sign(&a, "demo", "anna", Status::Online, 2, 60_000, false).unwrap()).await.unwrap_err()), "banned");
    assert!(client::list(&s, "demo", 10).await.unwrap().is_empty());

    client::publish(&s, Signed::sign(&b, "other", "bo", Status::Online, 2, 60_000, true).unwrap()).await.unwrap();
    assert!(client::list(&s, "other", 10).await.unwrap().is_empty(), "withdrawn");
    assert_eq!(dir.stats().banned, 1);
}
