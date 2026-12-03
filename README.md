# weirdnet-presence

[![crates.io](https://img.shields.io/crates/v/weirdnet-presence.svg)](https://crates.io/crates/weirdnet-presence)
[![docs.rs](https://docs.rs/weirdnet-presence/badge.svg)](https://docs.rs/weirdnet-presence)

A presence directory for Weirdnet: signed, short-lived presence records, a paged online list, abuse controls (signature, ban list, rate limit) and a client, served over [weirdnet-service](https://crates.io/crates/weirdnet-service). Records live in memory only.

A node signs a record that says who it is and whether it is online, away or busy, and refreshes it before it expires (60 seconds, refreshed every 30). Anyone can page the list of who is online for an app. The directory checks every publish and holds nothing on disk; a node that goes quiet drops off when its record expires. Readers check every signature themselves, so a directory can hide a record but cannot forge one.

## Use

Run a directory on a node:

```rust,ignore
let dir = std::sync::Arc::new(weirdnet_presence::Directory::new(Default::default()));
let _server = weirdnet_presence::serve(&node, dir.clone())?;
```

Publish and read from another node:

```rust,ignore
let session = weirdnet_presence::open_session(&client, &directory_peer).await?;
let signed = weirdnet_presence::Signed::sign(&keypair, "my-app", "anna", weirdnet_presence::Status::Online, seq, 60_000, false)?;
weirdnet_presence::publish(&session, signed).await?;
let online = weirdnet_presence::list(&session, "my-app", 100).await?;
```

A record has no status line, project or last-seen time: those go node to node between trusted contacts and never reach a directory.

Part of [Weirdnet](https://net.weirdbrains.com) by [Weird Brains](https://weirdbrains.com). BSD-3-Clause.
