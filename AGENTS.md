# weirdnet-presence agents

The collective `AGENTS.md` in `WeirdBrains/agent-rules` is mandatory and wins on conflict.
- App-agnostic: no SongNotes (or other app) types or names. Apps add their own on top.
- Public repo: the public-content rules apply (no host names, home paths or IPs; the owner is m3talsmith; clickable links).
- Build outside the source checkout, with `CARGO_TARGET_DIR` on a scratch disk; clean targets afterwards.
