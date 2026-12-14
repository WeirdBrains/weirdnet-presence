# Changelog

## [Unreleased]

## [0.2.0] - 2026-12-14

### Changed

- Moves to weirdnet-net 0.9 and weirdnet-service 0.2 (from weirdnet-net 0.8 and weirdnet-service 0.1). Their types in this crate's API are the new ones, so code that also depends on them needs those versions as well.

## [0.1.1] - 2026-12-02

### Added

- `Directory::ban_peer` and `unban_peer`: ban by peer id as text, and `Signed::peer_id`.

## [0.1.0] - 2026-12-02

### Added

- `Record` and `Signed`: a presence record (app tag, identity key, name, Online / Away / Busy, `seq`, issue and expiry times, a withdrawn tombstone) signed over a fixed binary layout (`Record::signing_bytes`), so the signature does not depend on the wire codec.
- `Directory`: records in memory only, paged reads in key order, a sweep of expired records, and the publish checks in a fixed order: size, time window, signature, ban list, per-identity rate limit, `seq`. A record cap and a ban list with `ban` and `unban`.
- `DirService` and `serve`: the directory as a `weirdnet-service` service at `/weirdnet/presence` version 1, open to every peer.
- `client::open_session`, `client::publish` and `client::list`; `list` verifies every signature and drops repeats.
