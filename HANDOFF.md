# Handoff

Running log for [weirdnet-presence](https://github.com/WeirdBrains/weirdnet-presence), newest first. Shared rules: the collective `AGENTS.md` and this repo's [AGENTS.md](AGENTS.md).

## 2026-12-14: v0.2.0 released

- What changed: released v0.2.0 with the release tool from [4d64215](https://github.com/WeirdBrains/weirdnet-presence/commit/4d64215ef3cb6944431e3fc4acefb71d302294cb): release commit [d14707d](https://github.com/WeirdBrains/weirdnet-presence/commit/d14707d9923ba2537ab051118f26f52ce21c8d5f), tag [v0.2.0](https://github.com/WeirdBrains/weirdnet-presence/releases/tag/v0.2.0), on [crates.io](https://crates.io/crates/weirdnet-presence/0.2.0) and [docs.rs](https://docs.rs/weirdnet-presence/0.2.0).
- Checks run: the release tool checks before the commit; CI on the release commit passed (CI run 49364831601).
- Not tested: live networks and devices.
- What's left and next: nothing for this release; the Weirdnet site lists v0.2.0.

## 2026-12-14: weirdnet-net 0.9 (release 0.2.0)

- What changed: weirdnet-net 0.8.2 → 0.9.0 and weirdnet-service 0.1 → 0.2.0; no code changes were needed. Commit: the one that adds this entry.
- Checks run: `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo test --locked --all-features` and `cargo test --locked`, against the published weirdnet-net 0.9.0.
- Not tested: live networks and devices.
- What's left and next: release v0.2.0 with the release tool from this commit once CI is green, then update the version on the Weirdnet site.

## 2026-12-02: released 0.1.1

- Tag [v0.1.1](https://github.com/WeirdBrains/weirdnet-presence/releases/tag/v0.1.1), on [crates.io](https://crates.io/crates/weirdnet-presence/0.1.1), cut on green CI of 4fae6a5.
- Next: the relay uses it.

## 2026-12-02: ban by peer id

- Added `Directory::ban_peer` / `unban_peer` and `Signed::peer_id`, so an operator can ban from a peer id in a log. 13 unit tests and the loopback test pass; fmt, clippy and doc clean. Needed by the relay's `ban-identity` command.
- Next: release 0.1.1.

## 2026-12-02: released 0.1.0

- Tag [v0.1.0](https://github.com/WeirdBrains/weirdnet-presence/releases/tag/v0.1.0), published to [crates.io](https://crates.io/crates/weirdnet-presence/0.1.0) (release commit 1bc40c3, cut on green CI of 5bf5137). docs.rs builds [0.1.0](https://docs.rs/weirdnet-presence/0.1.0) from the upload.
- The crate package leaves out `tests/loopback.rs` (cargo's own notice); it runs in this repo's CI.
- Next: the relay's `[presence]` section.

## 2026-12-02: the crate

- Added the presence directory: signed records over a fixed binary layout, the `Directory` (in memory, paged, sweep of expired records, checks in the order size, time, signature, ban list, rate limit, `seq`), the `weirdnet-service` service at `/weirdnet/presence` version 1, and the client (`open_session`, `publish`, `list`). Commit [3f59d59](https://github.com/WeirdBrains/weirdnet-presence/commit/3f59d59); hosted CI green on it.
- Checks run: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (12 unit tests, one loopback test with real nodes over TCP on 127.0.0.1), `cargo doc` with warnings denied.
- Not tested: many publishers at load, a directory behind a relay, an identity banned while a session is open.
- Depends on `weirdnet-net` 0.8.2 or later so the relay, which pins 0.8.2, can use it.
- Next: wire it into weirdnet-relay as an optional `[presence]` section, off by default, with a `ban-identity` command.
