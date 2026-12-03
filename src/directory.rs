//! The directory: signed records in memory, paged reads, abuse controls.
use crate::record::Signed;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Limits for a directory. The defaults are starting values.
#[derive(Clone, Debug)]
pub struct Config {
    /// The longest accepted `expires_ms - issued_ms`.
    pub max_ttl_ms: i64,
    /// How far in the future `issued_ms` may be.
    pub max_skew_ms: i64,
    /// Publishes accepted per identity per minute.
    pub publishes_per_minute: usize,
    /// The longest display name, in bytes.
    pub max_name_bytes: usize,
    /// The longest app tag, in bytes.
    pub max_app_bytes: usize,
    /// The most records held. At the cap, expired records go first, then a publish from a new
    /// identity is refused with `busy`.
    pub max_records: usize,
    /// The most records in one page.
    pub max_page: u32,
    /// The least time between sweeps of expired records.
    pub sweep_ms: i64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_ttl_ms: 120_000,
            max_skew_ms: 30_000,
            publishes_per_minute: 6,
            max_name_bytes: 64,
            max_app_bytes: 32,
            max_records: 20_000,
            max_page: 500,
            sweep_ms: 5_000,
        }
    }
}

/// Counters for an operator's info page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Records held now (expired ones not yet swept included).
    pub records: usize,
    /// Publishes accepted since start.
    pub accepted: u64,
    /// Publishes refused since start.
    pub refused: u64,
    /// Identities on the ban list.
    pub banned: usize,
}

/// Why a publish was refused. The `code` is what the wire carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A field is too long or the record is malformed.
    TooLarge,
    /// The record is expired, expires too far ahead, or was issued in the future.
    BadTime,
    /// The signature does not match the key, or the layout version is unknown.
    BadSignature,
    /// The identity is on the ban list.
    Banned,
    /// The identity published too often.
    RateLimited,
    /// A record with the same or a higher `seq` is held.
    StaleSeq,
    /// The directory is full.
    Busy,
}

impl Refusal {
    /// The short code sent to the publisher.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::TooLarge => "too-large",
            Refusal::BadTime => "bad-time",
            Refusal::BadSignature => "bad-signature",
            Refusal::Banned => "banned",
            Refusal::RateLimited => "rate-limited",
            Refusal::StaleSeq => "stale-seq",
            Refusal::Busy => "busy",
        }
    }
}

#[derive(Default)]
struct Inner {
    recs: BTreeMap<(String, Vec<u8>), Signed>,
    bans: HashSet<Vec<u8>>,
    peer_bans: HashSet<String>,
    hits: HashMap<Vec<u8>, VecDeque<i64>>,
    last_sweep: i64,
    accepted: u64,
    refused: u64,
}

/// The directory.
pub struct Directory {
    cfg: Config,
    inner: Mutex<Inner>,
}

impl Directory {
    /// An empty directory.
    pub fn new(cfg: Config) -> Self {
        Directory { cfg, inner: Mutex::new(Inner::default()) }
    }

    /// The limits in force.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Refuse an identity from now on and drop its records. `key` is the protobuf-encoded
    /// public key, as in [`crate::Record::key`].
    pub fn ban(&self, key: &[u8]) {
        let mut i = self.lock();
        i.bans.insert(key.to_vec());
        i.recs.retain(|(_, k), _| k != key);
        i.hits.remove(key);
    }

    /// Take an identity off the ban list.
    pub fn unban(&self, key: &[u8]) {
        self.lock().bans.remove(key);
    }

    /// [`Directory::ban`] by peer id as text, the form an operator has from a log or an abuse
    /// report.
    pub fn ban_peer(&self, peer_id: &str) {
        let mut i = self.lock();
        i.peer_bans.insert(peer_id.to_string());
        let gone: Vec<Vec<u8>> = i.recs.values().filter(|s| s.peer_id().as_deref() == Some(peer_id)).map(|s| s.rec.key.clone()).collect();
        i.recs.retain(|(_, k), _| !gone.contains(k));
        for k in gone {
            i.hits.remove(&k);
        }
    }

    /// Take a peer id off the ban list.
    pub fn unban_peer(&self, peer_id: &str) {
        self.lock().peer_bans.remove(peer_id);
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        let i = self.lock();
        Stats { records: i.recs.len(), accepted: i.accepted, refused: i.refused, banned: i.bans.len() + i.peer_bans.len() }
    }

    fn sweep(&self, i: &mut Inner, now: i64, force: bool) {
        if !force && now - i.last_sweep < self.cfg.sweep_ms {
            return;
        }
        i.last_sweep = now;
        i.recs.retain(|_, s| s.rec.expires_ms > now);
        i.hits.retain(|_, h| h.back().is_some_and(|t| now - t < 60_000));
    }

    /// Check and keep a signed record. The checks run in this order: size, time window,
    /// signature (before anything keyed by the identity, so a forger cannot spend someone
    /// else's rate limit), ban list, rate limit, `seq`.
    pub fn publish(&self, s: Signed) -> Result<(), Refusal> {
        self.publish_at(s, now_ms())
    }

    /// [`Directory::publish`] at an explicit time (tests).
    pub fn publish_at(&self, s: Signed, now: i64) -> Result<(), Refusal> {
        let r = self.publish_inner(s, now);
        let mut i = self.lock();
        match r {
            Ok(()) => i.accepted += 1,
            Err(_) => i.refused += 1,
        }
        r
    }

    fn publish_inner(&self, s: Signed, now: i64) -> Result<(), Refusal> {
        let r = &s.rec;
        if r.name.len() > self.cfg.max_name_bytes || r.app.len() > self.cfg.max_app_bytes || r.app.is_empty() || r.key.len() > 80 || s.sig.len() > 80
        {
            return Err(Refusal::TooLarge);
        }
        if r.expires_ms <= now || r.expires_ms - r.issued_ms > self.cfg.max_ttl_ms || r.issued_ms > now + self.cfg.max_skew_ms {
            return Err(Refusal::BadTime);
        }
        if !s.verify() {
            return Err(Refusal::BadSignature);
        }
        let mut i = self.lock();
        if i.bans.contains(&r.key) || (!i.peer_bans.is_empty() && s.peer_id().is_some_and(|p| i.peer_bans.contains(&p))) {
            return Err(Refusal::Banned);
        }
        let hits = i.hits.entry(r.key.clone()).or_default();
        while hits.front().is_some_and(|t| now - t > 60_000) {
            hits.pop_front();
        }
        if hits.len() >= self.cfg.publishes_per_minute {
            return Err(Refusal::RateLimited);
        }
        let slot = (r.app.clone(), r.key.clone());
        if i.recs.get(&slot).is_some_and(|old| old.rec.seq >= r.seq) {
            return Err(Refusal::StaleSeq);
        }
        if !i.recs.contains_key(&slot) && i.recs.len() >= self.cfg.max_records {
            self.sweep(&mut i, now, true);
            if i.recs.len() >= self.cfg.max_records {
                return Err(Refusal::Busy);
            }
        }
        // Counted only once the publish is going to be kept.
        i.hits.entry(slot.1.clone()).or_default().push_back(now);
        i.recs.insert(slot, s);
        self.sweep(&mut i, now, false);
        Ok(())
    }

    /// One page of an app's online list in key order: expired and withdrawn records are
    /// skipped. Returns the records and the cursor for the next page, if there is one.
    pub fn page(&self, app: &str, after: Option<Vec<u8>>, limit: u32) -> (Vec<Signed>, Option<Vec<u8>>) {
        self.page_at(app, after, limit, now_ms())
    }

    /// [`Directory::page`] at an explicit time (tests).
    pub fn page_at(&self, app: &str, after: Option<Vec<u8>>, limit: u32, now: i64) -> (Vec<Signed>, Option<Vec<u8>>) {
        let limit = limit.clamp(1, self.cfg.max_page) as usize;
        let mut i = self.lock();
        self.sweep(&mut i, now, false);
        let from = match after {
            Some(k) => Bound::Excluded((app.to_string(), k)),
            None => Bound::Included((app.to_string(), Vec::new())),
        };
        let mut items = Vec::new();
        let mut more = false;
        for ((a, _), s) in i.recs.range((from, Bound::Unbounded)) {
            if a != app {
                break;
            }
            if s.rec.withdrawn || s.rec.expires_ms <= now {
                continue;
            }
            if items.len() == limit {
                more = true;
                break;
            }
            items.push(s.clone());
        }
        let next = if more { items.last().map(|s| s.rec.key.clone()) } else { None };
        (items, next)
    }

    /// How many records an app has listed now.
    pub fn count(&self, app: &str) -> usize {
        self.count_at(app, now_ms())
    }

    /// [`Directory::count`] at an explicit time (tests).
    pub fn count_at(&self, app: &str, now: i64) -> usize {
        self.lock().recs.iter().filter(|((a, _), s)| a == app && !s.rec.withdrawn && s.rec.expires_ms > now).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Status;
    use weirdnet_net::Keypair;

    const T0: i64 = 1_800_000_000_000;

    fn rec(kp: &Keypair, app: &str, seq: u64, now: i64, ttl: i64, withdrawn: bool) -> Signed {
        Signed::sign_at(kp, app, "anna", Status::Online, seq, now, ttl, withdrawn).unwrap()
    }

    fn listed(d: &Directory, app: &str, kp: &Keypair, now: i64) -> bool {
        let k = kp.public().encode_protobuf();
        d.page_at(app, None, 500, now).0.iter().any(|s| s.rec.key == k)
    }

    #[test]
    fn publish_and_list_verifies() {
        let d = Directory::new(Config::default());
        let a = Keypair::generate_ed25519();
        d.publish_at(rec(&a, "app", 1, T0, 60_000, false), T0).unwrap();
        let (items, next) = d.page_at("app", None, 10, T0);
        assert_eq!(items.len(), 1);
        assert!(next.is_none());
        assert!(items[0].verify());
        assert_eq!(d.count_at("app", T0), 1);
    }

    #[test]
    fn forged_and_tampered_records_are_refused() {
        let d = Directory::new(Config::default());
        let victim = Keypair::generate_ed25519();
        let attacker = Keypair::generate_ed25519();
        let mut forged = rec(&attacker, "app", 1, T0, 60_000, false);
        forged.rec.key = victim.public().encode_protobuf();
        assert_eq!(d.publish_at(forged, T0), Err(Refusal::BadSignature));
        let a = Keypair::generate_ed25519();
        let mut t = rec(&a, "app", 1, T0, 60_000, false);
        t.rec.status = Status::Busy;
        assert_eq!(d.publish_at(t, T0), Err(Refusal::BadSignature));
        let mut v2 = rec(&a, "app", 1, T0, 60_000, false);
        v2.rec.v = 2;
        assert_eq!(d.publish_at(v2, T0), Err(Refusal::BadSignature));
        assert!(!listed(&d, "app", &victim, T0));
    }

    #[test]
    fn a_forger_cannot_spend_the_rate_limit_of_another_identity() {
        let d = Directory::new(Config { publishes_per_minute: 2, ..Config::default() });
        let victim = Keypair::generate_ed25519();
        let attacker = Keypair::generate_ed25519();
        for seq in 1..=5 {
            let mut f = rec(&attacker, "app", seq, T0, 60_000, false);
            f.rec.key = victim.public().encode_protobuf();
            assert_eq!(d.publish_at(f, T0), Err(Refusal::BadSignature));
        }
        d.publish_at(rec(&victim, "app", 1, T0, 60_000, false), T0).unwrap();
    }

    #[test]
    fn banned_identity_is_refused_and_removed() {
        let d = Directory::new(Config::default());
        let b = Keypair::generate_ed25519();
        d.publish_at(rec(&b, "app", 1, T0, 60_000, false), T0).unwrap();
        d.ban(&b.public().encode_protobuf());
        assert!(!listed(&d, "app", &b, T0));
        assert_eq!(d.publish_at(rec(&b, "app", 2, T0, 60_000, false), T0), Err(Refusal::Banned));
        d.unban(&b.public().encode_protobuf());
        d.publish_at(rec(&b, "app", 3, T0, 60_000, false), T0).unwrap();
    }

    #[test]
    fn a_peer_id_ban_refuses_and_removes() {
        let d = Directory::new(Config::default());
        let b = Keypair::generate_ed25519();
        let pid = b.public().to_peer_id().to_string();
        d.publish_at(rec(&b, "app", 1, T0, 60_000, false), T0).unwrap();
        d.ban_peer(&pid);
        assert!(!listed(&d, "app", &b, T0));
        assert_eq!(d.publish_at(rec(&b, "app", 2, T0, 60_000, false), T0), Err(Refusal::Banned));
        assert_eq!(d.stats().banned, 1);
        d.unban_peer(&pid);
        d.publish_at(rec(&b, "app", 3, T0, 60_000, false), T0).unwrap();
    }

    #[test]
    fn rate_limit_is_per_identity_and_recovers() {
        let d = Directory::new(Config::default());
        let f = Keypair::generate_ed25519();
        let mut ok = 0;
        let mut limited = 0;
        for seq in 1..=10 {
            match d.publish_at(rec(&f, "app", seq, T0, 60_000, false), T0) {
                Ok(()) => ok += 1,
                Err(Refusal::RateLimited) => limited += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!((ok, limited), (6, 4));
        let other = Keypair::generate_ed25519();
        d.publish_at(rec(&other, "app", 1, T0, 60_000, false), T0).unwrap();
        let later = T0 + 61_000;
        d.publish_at(rec(&f, "app", 11, later, 60_000, false), later).unwrap();
    }

    #[test]
    fn a_refused_record_does_not_count_against_the_rate_limit() {
        let d = Directory::new(Config { publishes_per_minute: 2, ..Config::default() });
        let a = Keypair::generate_ed25519();
        d.publish_at(rec(&a, "app", 5, T0, 60_000, false), T0).unwrap();
        for _ in 0..4 {
            assert_eq!(d.publish_at(rec(&a, "app", 3, T0, 60_000, false), T0), Err(Refusal::StaleSeq));
        }
        d.publish_at(rec(&a, "app", 6, T0, 60_000, false), T0).unwrap();
    }

    #[test]
    fn stale_seq_replay_and_withdrawal() {
        let d = Directory::new(Config::default());
        let a = Keypair::generate_ed25519();
        let online = rec(&a, "app", 5, T0, 60_000, false);
        d.publish_at(online.clone(), T0).unwrap();
        assert_eq!(d.publish_at(rec(&a, "app", 4, T0, 60_000, false), T0), Err(Refusal::StaleSeq));
        d.publish_at(rec(&a, "app", 6, T0, 60_000, true), T0).unwrap();
        assert!(!listed(&d, "app", &a, T0));
        assert_eq!(d.publish_at(online, T0), Err(Refusal::StaleSeq));
    }

    #[test]
    fn time_and_size_checks() {
        let d = Directory::new(Config::default());
        let a = Keypair::generate_ed25519();
        assert_eq!(d.publish_at(rec(&a, "app", 1, T0 + 3_600_000, 60_000, false), T0), Err(Refusal::BadTime));
        assert_eq!(d.publish_at(rec(&a, "app", 1, T0, 3_600_000, false), T0), Err(Refusal::BadTime));
        assert_eq!(d.publish_at(rec(&a, "app", 1, T0 - 120_000, 60_000, false), T0), Err(Refusal::BadTime));
        let long = Signed::sign_at(&a, "app", &"x".repeat(500), Status::Online, 1, T0, 60_000, false).unwrap();
        assert_eq!(d.publish_at(long, T0), Err(Refusal::TooLarge));
        assert_eq!(d.publish_at(rec(&a, "", 1, T0, 60_000, false), T0), Err(Refusal::TooLarge));
    }

    #[test]
    fn a_quiet_node_expires_without_a_goodbye() {
        let d = Directory::new(Config::default());
        let a = Keypair::generate_ed25519();
        d.publish_at(rec(&a, "app", 1, T0, 60_000, false), T0).unwrap();
        assert!(listed(&d, "app", &a, T0 + 55_000));
        assert!(!listed(&d, "app", &a, T0 + 61_000));
        assert_eq!(d.count_at("app", T0 + 61_000), 0);
        assert_eq!(d.stats().records, 0, "swept");
    }

    #[test]
    fn paging_has_no_duplicates_and_apps_are_separate() {
        let d = Directory::new(Config::default());
        let keys: Vec<Keypair> = (0..25).map(|_| Keypair::generate_ed25519()).collect();
        for k in &keys {
            d.publish_at(rec(k, "one", 1, T0, 60_000, false), T0).unwrap();
        }
        let other = Keypair::generate_ed25519();
        d.publish_at(rec(&other, "two", 1, T0, 60_000, false), T0).unwrap();
        let mut seen = HashSet::new();
        let mut after = None;
        let mut pages = 0;
        loop {
            let (items, next) = d.page_at("one", after.clone(), 10, T0);
            for s in &items {
                assert!(seen.insert(s.rec.key.clone()), "duplicate");
            }
            pages += 1;
            match next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!((seen.len(), pages), (25, 3));
        assert_eq!(d.count_at("two", T0), 1);
        assert!(!listed(&d, "one", &other, T0));
    }

    #[test]
    fn page_limit_is_capped() {
        let d = Directory::new(Config { max_page: 3, ..Config::default() });
        for _ in 0..8 {
            d.publish_at(rec(&Keypair::generate_ed25519(), "app", 1, T0, 60_000, false), T0).unwrap();
        }
        assert_eq!(d.page_at("app", None, 1000, T0).0.len(), 3);
    }

    #[test]
    fn the_cap_refuses_new_identities_after_sweeping_expired_ones() {
        let d = Directory::new(Config { max_records: 2, ..Config::default() });
        let (a, b, c) = (Keypair::generate_ed25519(), Keypair::generate_ed25519(), Keypair::generate_ed25519());
        d.publish_at(rec(&a, "app", 1, T0, 10_000, false), T0).unwrap();
        d.publish_at(rec(&b, "app", 1, T0, 60_000, false), T0).unwrap();
        assert_eq!(d.publish_at(rec(&c, "app", 1, T0 + 5_000, 60_000, false), T0 + 5_000), Err(Refusal::Busy));
        let later = T0 + 20_000;
        d.publish_at(rec(&c, "app", 1, later, 60_000, false), later).unwrap();
        d.publish_at(rec(&b, "app", 2, later, 60_000, false), later).unwrap();
    }
}
