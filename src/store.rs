//! Gateway state: opaque handle → device push token (never disclosed to
//! triggers or the VTA) + the controller VTA + the VTA-provisioned trigger
//! allowlist.
//!
//! In-memory by default; **optionally durable** via a JSON snapshot file
//! ([`Store::open`]): the map is loaded on boot and rewritten by a background
//! flusher. Persistence is best-effort — a write failure is logged but never
//! fails the in-flight request (a device can always re-register). Suited to the
//! gateway's small registry; an embedded DB would be over-built here.
//!
//! **The snapshot is a secret file.** It holds raw APNs/FCM device tokens and
//! Web Push endpoints with their `p256dh`/`auth` subscription secrets. Those are
//! bearer credentials: whoever reads them can wake those devices, and — because
//! `push/register` is anonymous — can re-register them under a controller DID of
//! their own choosing. So the snapshot is **encrypted at rest** (AES-256-GCM
//! under a separately supplied key, see [`crate::storecrypt`]), written through
//! a private temporary file (mode 0600, unpredictable name, `O_EXCL`), flushed
//! with `sync_all`, then renamed into place; and a snapshot found readable
//! beyond its owner is tightened when it is opened.
//!
//! Opening fails closed: a snapshot that fails authentication (wrong key,
//! tampering), an encrypted snapshot with no key, or a cleartext snapshot when
//! cleartext is not explicitly accepted is an error, never "start empty" — an
//! empty start would overwrite the real registry on the next flush.
//!
//! ## Why this file is more than a `HashMap`
//!
//! `push/register` is anonymous, so everything here is reachable by an
//! unauthenticated caller and the map is the thing a flood grows. Three
//! properties keep that bounded:
//!
//! - **Unprovisioned handles expire.** A freshly registered handle is inert
//!   until its VTA provisions a trigger, so a handle whose allowlist is still
//!   empty after [`StoreLimits::unprovisioned_ttl_secs`] is junk and is swept.
//!   This is the root-cause fix: anonymous growth becomes bounded churn rather
//!   than a monotonic leak.
//! - **Caps.** A total handle ceiling, and a per-push-token ceiling so one device
//!   token (or one stolen one) cannot occupy the registry on its own. The
//!   per-token count is maintained as an index rather than recomputed, so the
//!   check stays O(1) under exactly the flood it exists to stop.
//! - **Writes are debounced.** Every mutation used to reserialise the whole map
//!   under the write lock, which made the snapshot cost O(n) per anonymous
//!   request. Mutations now set a dirty flag and a background flusher writes at
//!   most once per interval, keeping temp-file + fsync + rename.
//!
//! ## did:scid version floors (VTI-KEY-162)
//!
//! The snapshot also carries the DID resolver's record — sources and latest
//! verified version — of every `did:scid` identity a live handle names as its
//! controller or on its allowlist, so a restart does not reset the floor below
//! which the resolver refuses a log ([`crate::scid_sources`]). The records sit
//! in the same sealed file as the handles that make them worth keeping: one
//! is dropped when no live handle names its DID any more. A snapshot that
//! cannot be read fails the open, floors included — the gateway never starts
//! on an empty floor in place of one it could not read.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_did_common::scid::{same_reference, strip_scid_src};
use affinidi_did_resolver_cache_sdk::network_resolvers::ScidSourceRecord;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use zeroize::Zeroizing;

use crate::egress::EgressPolicy;
use crate::secretfile;
use crate::storecrypt::{self, Protection, StoreKey};
use crate::types::{PushRegistration, WakeTriggerPolicy, is_bounded_did};

/// Unix seconds, or 0 if the clock is before the epoch.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Everything the gateway holds for one registered push channel.
#[derive(Serialize, Deserialize)]
pub struct HandleRecord {
    /// The raw platform push token. Never returned to triggers or the VTA; sent
    /// only to the platform push service, and written AEAD-encrypted to the
    /// owner-only snapshot file when persistence is enabled.
    pub registration: PushRegistration,
    /// The DID of the VTA allowed to provision this handle's allowlist.
    pub controller_vta_did: String,
    /// DIDs allowed to trigger a wake. Empty until the VTA provisions it, so a
    /// freshly-registered handle wakes no one until its VTA opts triggers in.
    pub allowed_triggers: Vec<String>,
    /// Unix seconds when the handle was issued, for the unprovisioned sweep.
    ///
    /// `#[serde(default)]` keeps snapshots written before this field existed
    /// loadable. Those records read as `created_at = 0`, so a legacy handle that
    /// was never provisioned is swept on the first pass — which is the intended
    /// outcome, not a quirk: it is exactly the junk the sweep is for. A legacy
    /// handle that *was* provisioned has a non-empty allowlist and survives.
    #[serde(default)]
    pub created_at: u64,
}

/// The snapshot format that carries did:scid floors. A snapshot written before
/// it is the bare handle map, which still loads (with no floors).
const SNAPSHOT_FORMAT: u32 = 2;

/// The largest serialised did:scid source record kept. A record holds a DID,
/// at most `ScidSourceBook::MAX_SOURCES` sources and one version, so a
/// genuine one is far smaller.
pub const MAX_SCID_RECORD_BYTES: usize = 4096;

/// The on-disk snapshot, read side.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotIn {
    format: u32,
    handles: HashMap<String, HandleRecord>,
    #[serde(default, rename = "scidSources")]
    scid_sources: Vec<ScidSourceRecord>,
}

/// The on-disk snapshot, write side.
#[derive(Serialize)]
struct SnapshotOut<'a> {
    format: u32,
    handles: &'a HashMap<String, HandleRecord>,
    #[serde(rename = "scidSources")]
    scid_sources: Vec<&'a ScidSourceRecord>,
}

/// Parse a snapshot: the current format, or the legacy bare handle map.
fn parse_snapshot(
    plain: &[u8],
) -> Result<(HashMap<String, HandleRecord>, Vec<ScidSourceRecord>), serde_json::Error> {
    match serde_json::from_slice::<SnapshotIn>(plain) {
        Ok(snap) if snap.format == SNAPSHOT_FORMAT => Ok((snap.handles, snap.scid_sources)),
        Ok(snap) => Err(serde::de::Error::custom(format!(
            "unknown snapshot format {}",
            snap.format
        ))),
        Err(current) => serde_json::from_slice::<HashMap<String, HandleRecord>>(plain)
            .map(|handles| (handles, Vec::new()))
            .map_err(|_| current),
    }
}

/// The resolver's key for a did:scid DID: the DID without `src` or fragment.
fn scid_key(did: &str) -> Option<String> {
    let did = strip_scid_src(did);
    let did = did.split('#').next().unwrap_or(&did);
    did.starts_with("did:scid:").then(|| did.to_string())
}

/// Whether a did:scid record is one the store may keep.
fn scid_record_ok(record: &ScidSourceRecord) -> Result<(), &'static str> {
    if scid_key(&record.did).as_deref() != Some(record.did.as_str()) {
        return Err("not a bare did:scid DID");
    }
    match serde_json::to_vec(record) {
        Ok(json) if json.len() <= MAX_SCID_RECORD_BYTES => Ok(()),
        Ok(_) => Err("record too large"),
        Err(_) => Err("record does not serialise"),
    }
}

/// Every did:scid identity the live handles authorise: controllers and
/// allowlisted triggers, by resolver key.
fn referenced_scids(handles: &HashMap<String, HandleRecord>) -> HashSet<String> {
    handles
        .values()
        .flat_map(|r| std::iter::once(&r.controller_vta_did).chain(&r.allowed_triggers))
        .filter_map(|d| scid_key(d))
        .collect()
}

/// Bounds on the registry. Anonymous callers can reach every one of these.
#[derive(Debug, Clone, Copy)]
pub struct StoreLimits {
    /// Total live handles before `register` is refused.
    pub max_handles: usize,
    /// Live handles sharing one push token / Web Push endpoint.
    pub max_per_token: usize,
    /// How long a handle may stay unprovisioned before it is swept.
    pub unprovisioned_ttl_secs: u64,
    /// Live handles naming one controller VTA DID. `register` is anonymous
    /// and names its controller freely, so this bounds what one invented
    /// controller can hold.
    pub max_per_controller: usize,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_handles: 100_000,
            max_per_token: 4,
            // A handle is provisioned by its VTA straight after the device
            // registers it (`device/set-wake`); one that is not within an
            // hour is not going to be.
            unprovisioned_ttl_secs: 60 * 60,
            max_per_controller: 4_096,
        }
    }
}

/// Why a registration was not stored. Both map to a caller-safe message.
#[derive(Debug, PartialEq, Eq)]
pub enum InsertError {
    /// The registry is full ([`StoreLimits::max_handles`]).
    AtCapacity,
    /// This push token already has [`StoreLimits::max_per_token`] live handles.
    TooManyForToken,
    /// The named controller already has [`StoreLimits::max_per_controller`].
    TooManyForController,
}

impl InsertError {
    /// A reason safe to return to an anonymous caller.
    pub fn reason(&self) -> &'static str {
        match self {
            InsertError::AtCapacity => "gateway at capacity",
            InsertError::TooManyForToken => "too many handles for this push token",
            InsertError::TooManyForController => "too many handles for this controller",
        }
    }
}

/// The guarded state: the handle map plus the per-token index, under one lock so
/// they cannot drift apart.
#[derive(Default)]
struct State {
    handles: HashMap<String, HandleRecord>,
    /// Digest of a push token/endpoint → the handles registered against it.
    by_token: HashMap<String, Vec<String>>,
}

impl State {
    /// Add a record and index it. Callers check the caps first.
    fn add(&mut self, handle: String, record: HandleRecord) {
        let digest = token_digest(&record.registration);
        self.by_token
            .entry(digest)
            .or_default()
            .push(handle.clone());
        self.handles.insert(handle, record);
    }

    /// Remove a handle and de-index it.
    fn drop_handle(&mut self, handle: &str) -> bool {
        let Some(record) = self.handles.remove(handle) else {
            return false;
        };
        let digest = token_digest(&record.registration);
        if let Some(list) = self.by_token.get_mut(&digest) {
            list.retain(|h| h != handle);
            if list.is_empty() {
                self.by_token.remove(&digest);
            }
        }
        true
    }

    /// Rebuild `by_token` from `handles` — used after loading a snapshot.
    fn reindex(&mut self) {
        self.by_token.clear();
        for (handle, record) in &self.handles {
            self.by_token
                .entry(token_digest(&record.registration))
                .or_default()
                .push(handle.clone());
        }
    }
}

/// An opaque, stable key for "the same push destination".
///
/// A digest rather than the token itself: this is only ever compared, so there is
/// no reason to keep a second copy of a bearer credential in another map (and in
/// the keys of one, where it is easy to log by accident). SHA-256 truncated to
/// 128 bits — collision resistance well beyond what a counting index needs.
fn token_digest(registration: &PushRegistration) -> String {
    use base64::Engine;

    let material = match registration {
        PushRegistration::Apns { token, .. } => format!("apns:{token}"),
        PushRegistration::Fcm { token } => format!("fcm:{token}"),
        // The endpoint *is* the destination for Web Push; the keys only encrypt.
        PushRegistration::Webpush { endpoint, .. } => format!("webpush:{endpoint}"),
    };
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, material.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&digest.as_ref()[..16])
}

pub struct Store {
    state: RwLock<State>,
    /// The resolver's did:scid records for identities the handles authorise
    /// (VTI-KEY-162), keyed by bare DID. Durable stores only.
    scid: RwLock<HashMap<String, ScidSourceRecord>>,
    /// JSON snapshot path; `None` = in-memory only (no durability).
    path: Option<PathBuf>,
    /// Snapshot encryption key; `None` writes cleartext, which only
    /// [`Protection::InsecurePlaintext`] (or an in-memory store) allows.
    key: Option<StoreKey>,
    limits: StoreLimits,
    /// Set by every mutation, cleared by a snapshot write.
    dirty: AtomicBool,
    /// Snapshot writes performed. Lets a test assert the debounce actually
    /// collapses writes instead of trusting the timer.
    writes: AtomicU64,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            state: RwLock::new(State::default()),
            scid: RwLock::new(HashMap::new()),
            path: None,
            key: None,
            limits: StoreLimits::default(),
            dirty: AtomicBool::new(false),
            writes: AtomicU64::new(0),
        }
    }
}

/// Outcome of a provision attempt — distinguishes "no such handle" from "caller
/// is not this handle's controller VTA" so the API can return the right status.
pub enum ProvisionOutcome {
    Ok,
    UnknownHandle,
    NotController,
}

/// Outcome of resolving a wake request against the allowlist.
pub enum WakeAuthz {
    /// Allowed — carries a clone of the token to push to.
    Allowed(PushRegistration),
    UnknownHandle,
    /// The trigger DID is not on this handle's allowlist.
    NotAllowed,
}

impl Store {
    /// In-memory store (no persistence), default limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// In-memory store with explicit limits.
    ///
    /// Spelled out rather than `..Self::default()`: `Store` implements [`Drop`]
    /// (to flush a pending snapshot on shutdown), and struct-update syntax would
    /// have to move the other fields out of a `Drop` type, which Rust forbids.
    pub fn with_limits(limits: StoreLimits) -> Self {
        Self {
            state: RwLock::new(State::default()),
            scid: RwLock::new(HashMap::new()),
            path: None,
            key: None,
            limits,
            dirty: AtomicBool::new(false),
            writes: AtomicU64::new(0),
        }
    }

    /// Open a **durable** store backed by the snapshot at `path`, protected as
    /// `protection` says. Loads the existing snapshot if present; a missing file
    /// starts empty.
    ///
    /// Fails closed (returns `Err`, so the gateway refuses to start) when the
    /// snapshot cannot be read, fails authentication (wrong key or modified),
    /// is encrypted but no key is configured, has an unknown format version, or
    /// is cleartext and `protection` does not accept cleartext. A cleartext
    /// snapshot that *is* accepted under a key (migration) is rewritten
    /// encrypted before this returns; if that write fails, so does the open.
    ///
    /// Records that fail current registration validation under `policy` (e.g.
    /// stored before endpoint validation existed) are dropped with a warning;
    /// the next snapshot write removes them from disk.
    ///
    /// A snapshot left group- or world-readable by an older build (which wrote it
    /// at the umask default) is tightened to 0600 here, with a warning. The
    /// warning matters as much as the fix: the tokens in it have already been
    /// readable, so they should be treated as exposed and the devices
    /// re-registered.
    pub fn open(
        path: PathBuf,
        policy: &EgressPolicy,
        protection: &Protection,
    ) -> Result<Self, String> {
        Self::open_with_limits(path, policy, StoreLimits::default(), protection)
    }

    /// [`Store::open`] with explicit limits.
    ///
    /// The tightening happens here rather than in [`Store::open`] so that every
    /// durable open gets it, and before the snapshot is read.
    pub fn open_with_limits(
        path: PathBuf,
        policy: &EgressPolicy,
        limits: StoreLimits,
        protection: &Protection,
    ) -> Result<Self, String> {
        secretfile::tighten_to_owner_only(&path);
        let snap = storecrypt::Snapshot::HandleRegistry;
        let loaded = storecrypt::load(&path, protection, snap)?;
        let rewrite = loaded.rewrite;
        let (mut handles, scid_records) = match loaded.plaintext {
            None => (HashMap::new(), Vec::new()),
            Some(plain) if loaded.was_cleartext => parse_snapshot(&plain).unwrap_or_else(|e| {
                tracing::error!(error = %e, path = %path.display(),
                        "gateway store snapshot is unparseable; starting empty");
                (HashMap::new(), Vec::new())
            }),
            Some(plain) => parse_snapshot(&plain).map_err(|e| {
                format!(
                    "gateway store snapshot {} authenticated but does not parse: {e}",
                    path.display()
                )
            })?,
        };
        handles.retain(|_, rec| {
            let verdict = rec.registration.validate(policy).and_then(|()| {
                if is_bounded_did(&rec.controller_vta_did) {
                    Ok(())
                } else {
                    Err("controllerVtaDid must be a DID of at most 512 bytes")
                }
            });
            match verdict {
                Ok(()) => true,
                Err(reason) => {
                    tracing::warn!(
                        platform = rec.registration.platform(),
                        reason,
                        "dropping stored handle that fails registration validation"
                    );
                    false
                }
            }
        });
        // A snapshot over the cap is loaded rather than truncated: dropping live
        // devices' handles because a limit was lowered would be worse than being
        // temporarily over it. The cap then refuses new registrations until the
        // sweep brings the count down.
        if handles.len() > limits.max_handles {
            tracing::warn!(
                handles = handles.len(),
                max_handles = limits.max_handles,
                "snapshot holds more handles than the configured cap; \
                 registrations are refused until it drains"
            );
        }
        // Floors for identities no loaded handle names are not kept; a record
        // the store would not have written is dropped, loudly.
        let referenced = referenced_scids(&handles);
        let mut scid = HashMap::new();
        for record in scid_records {
            match scid_record_ok(&record) {
                Err(reason) => tracing::warn!(
                    reason,
                    "dropping stored did:scid source record that fails validation"
                ),
                Ok(()) if referenced.contains(&record.did) => {
                    scid.insert(record.did.clone(), record);
                }
                Ok(()) => {}
            }
        }
        tracing::info!(handles = handles.len(), scid_floors = scid.len(), path = %path.display(),
            "gateway store loaded from snapshot");
        let mut state = State {
            handles,
            by_token: HashMap::new(),
        };
        state.reindex();
        let store = Self {
            state: RwLock::new(state),
            scid: RwLock::new(scid),
            path: Some(path),
            key: protection.key().cloned(),
            limits,
            dirty: AtomicBool::new(rewrite),
            writes: AtomicU64::new(0),
        };
        if rewrite && !store.flush() {
            // Don't run on with cleartext (or an old-key file) still on disk
            // believing it replaced.
            store.dirty.store(false, Ordering::Release);
            return Err(
                "could not rewrite the gateway store snapshot under the current key".into(),
            );
        }
        Ok(store)
    }

    /// The configured limits.
    pub fn limits(&self) -> StoreLimits {
        self.limits
    }

    /// Live handle count.
    pub fn len(&self) -> usize {
        self.state.read().unwrap().handles.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot writes performed so far.
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    /// Mark the map as changed; the background flusher picks it up.
    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Write the snapshot if anything changed since the last write. Returns
    /// whether a write happened. Safe to call from anywhere; no-op in memory.
    pub fn flush(&self) -> bool {
        if self.path.is_none() {
            // Nothing to write, but don't leave the flag set forever.
            self.dirty.store(false, Ordering::Release);
            return false;
        }
        // Claim the work: if another flush already took it, don't write twice.
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return false;
        }
        let path = self.path.as_ref().expect("checked above");
        let json = {
            let state = self.state.read().unwrap();
            // Only floors a live handle still needs are written (and kept).
            let referenced = referenced_scids(&state.handles);
            let mut scid = self.scid.write().unwrap();
            scid.retain(|did, _| referenced.contains(did));
            let snapshot = SnapshotOut {
                format: SNAPSHOT_FORMAT,
                handles: &state.handles,
                scid_sources: scid.values().collect(),
            };
            match serde_json::to_vec(&snapshot) {
                Ok(j) => Zeroizing::new(j),
                Err(e) => {
                    tracing::error!(error = %e, "serialize gateway store snapshot");
                    return false;
                }
            }
        };
        let sealed;
        let bytes: &[u8] = match &self.key {
            Some(key) => match storecrypt::seal(key, storecrypt::Snapshot::HandleRegistry, &json) {
                Ok(b) => {
                    sealed = b;
                    &sealed
                }
                Err(e) => {
                    self.dirty.store(true, Ordering::Release);
                    tracing::error!(error = %e, "encrypt gateway store snapshot; not written");
                    return false;
                }
            },
            // Only `Protection::InsecurePlaintext` gets here.
            None => &json,
        };
        match secretfile::write_owner_only_atomic(path, bytes) {
            Ok(()) => {
                self.writes.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                // Put the flag back so the next tick retries.
                self.dirty.store(true, Ordering::Release);
                tracing::warn!(error = %e, path = %path.display(),
                    "persist gateway store snapshot (in-memory state updated; change not durable)");
                false
            }
        }
    }

    /// The did:scid records held, for seeding the resolver at startup
    /// ([`crate::scid_sources::seed`]).
    pub fn scid_sources(&self) -> Vec<ScidSourceRecord> {
        self.scid.read().unwrap().values().cloned().collect()
    }

    /// Keep the resolver's records for every did:scid identity a live handle
    /// names (VTI-KEY-162). A record for any other DID, or one that fails
    /// validation, is ignored. A record's version never lowers the one held.
    /// Returns how many records changed. A no-op for an in-memory store, which
    /// keeps no handles across a restart either.
    pub fn remember_scid_sources(&self, records: &[ScidSourceRecord]) -> usize {
        if self.path.is_none() || records.is_empty() {
            return 0;
        }
        let referenced = referenced_scids(&self.state.read().unwrap().handles);
        let mut changed = 0;
        {
            let mut scid = self.scid.write().unwrap();
            for record in records {
                if !referenced.contains(&record.did) {
                    continue;
                }
                if let Err(reason) = scid_record_ok(record) {
                    tracing::warn!(reason, "did:scid source record not persisted");
                    continue;
                }
                let mut merged = record.clone();
                if let Some(held) = scid.get(&record.did) {
                    let held_number = held.version.as_ref().map(|v| v.number);
                    if held_number > merged.version.as_ref().map(|v| v.number) {
                        merged.version = held.version.clone();
                    }
                    if *held == merged {
                        continue;
                    }
                }
                scid.insert(merged.did.clone(), merged);
                changed += 1;
            }
        }
        if changed > 0 {
            self.mark_dirty();
        }
        changed
    }

    /// Record a freshly-issued handle, subject to the caps. Allowlist starts
    /// empty (the VTA opts triggers in via `provision`).
    pub fn insert(
        &self,
        handle: String,
        registration: PushRegistration,
        controller_vta_did: String,
    ) -> Result<(), InsertError> {
        self.insert_at(handle, registration, controller_vta_did, now_secs())
    }

    /// [`Store::insert`] with an explicit creation time, for tests and for the
    /// sweep's benefit.
    pub fn insert_at(
        &self,
        handle: String,
        registration: PushRegistration,
        controller_vta_did: String,
        created_at: u64,
    ) -> Result<(), InsertError> {
        // Stored by identity: a did:scid controller's `?src=` locator is not
        // part of who it is (VTI-KEY-160), and the proven caller it is later
        // compared with is the bare DID.
        let controller_vta_did = strip_scid_src(&controller_vta_did).into_owned();
        let mut state = self.state.write().unwrap();
        if state.handles.len() >= self.limits.max_handles {
            return Err(InsertError::AtCapacity);
        }
        if state
            .handles
            .values()
            .filter(|r| r.controller_vta_did == controller_vta_did)
            .count()
            >= self.limits.max_per_controller
        {
            return Err(InsertError::TooManyForController);
        }
        let digest = token_digest(&registration);
        if state
            .by_token
            .get(&digest)
            .is_some_and(|l| l.len() >= self.limits.max_per_token)
        {
            return Err(InsertError::TooManyForToken);
        }
        state.add(
            handle,
            HandleRecord {
                registration,
                controller_vta_did,
                allowed_triggers: Vec::new(),
                created_at,
            },
        );
        drop(state);
        self.mark_dirty();
        Ok(())
    }

    /// Set a handle's allowlist — only the handle's controller VTA may do so.
    pub fn provision(
        &self,
        handle: &str,
        caller_did: &str,
        policy: WakeTriggerPolicy,
    ) -> ProvisionOutcome {
        let mut state = self.state.write().unwrap();
        let outcome = match state.handles.get_mut(handle) {
            None => ProvisionOutcome::UnknownHandle,
            Some(rec) if !same_reference(&rec.controller_vta_did, caller_did) => {
                ProvisionOutcome::NotController
            }
            Some(rec) => {
                rec.allowed_triggers = policy.allowed_triggers;
                ProvisionOutcome::Ok
            }
        };
        drop(state);
        if matches!(outcome, ProvisionOutcome::Ok) {
            self.mark_dirty();
        }
        outcome
    }

    /// Whether `handle`'s stored allowlist is already exactly `triggers` — a
    /// provision that would change nothing.
    pub fn allowlist_is(&self, handle: &str, triggers: &[String]) -> bool {
        let state = self.state.read().unwrap();
        state
            .handles
            .get(handle)
            .is_some_and(|rec| rec.allowed_triggers == triggers)
    }

    /// Whether `caller_did` is `handle`'s controller VTA — the authorisation
    /// half of [`Self::provision`], without applying anything. `Ok` when it is.
    pub fn check_controller(&self, handle: &str, caller_did: &str) -> ProvisionOutcome {
        let state = self.state.read().unwrap();
        match state.handles.get(handle) {
            None => ProvisionOutcome::UnknownHandle,
            Some(rec) if !same_reference(&rec.controller_vta_did, caller_did) => {
                ProvisionOutcome::NotController
            }
            Some(_) => ProvisionOutcome::Ok,
        }
    }

    /// Whether `did` is `handle`'s controller VTA or on its allowlist.
    pub fn names(&self, handle: &str, did: &str) -> bool {
        let state = self.state.read().unwrap();
        state.handles.get(handle).is_some_and(|rec| {
            same_reference(&rec.controller_vta_did, did)
                || rec.allowed_triggers.iter().any(|t| same_reference(t, did))
        })
    }

    /// Resolve a wake: the trigger DID must be on the handle's allowlist.
    pub fn authorize_wake(&self, handle: &str, trigger_did: &str) -> WakeAuthz {
        let state = self.state.read().unwrap();
        match state.handles.get(handle) {
            None => WakeAuthz::UnknownHandle,
            Some(rec) if rec.allowed_triggers.iter().any(|d| d == trigger_did) => {
                WakeAuthz::Allowed(rec.registration.clone())
            }
            Some(_) => WakeAuthz::NotAllowed,
        }
    }

    /// Drop a handle whose token the push service reported permanently
    /// unregistered (binding §3.2 dead-token rule).
    pub fn remove(&self, handle: &str) {
        let mut state = self.state.write().unwrap();
        let removed = state.drop_handle(handle);
        drop(state);
        if removed {
            self.mark_dirty();
        }
    }

    /// Remove handles that are still unprovisioned `ttl_secs` after they were
    /// issued. Returns how many were dropped.
    ///
    /// Only ever removes handles with an **empty** allowlist: a provisioned
    /// handle is in real use and is never swept, however old it is.
    pub fn sweep_unprovisioned(&self, ttl_secs: u64, now: u64) -> usize {
        let mut state = self.state.write().unwrap();
        let stale: Vec<String> = state
            .handles
            .iter()
            .filter(|(_, rec)| {
                rec.allowed_triggers.is_empty() && now.saturating_sub(rec.created_at) >= ttl_secs
            })
            .map(|(h, _)| h.clone())
            .collect();
        for handle in &stale {
            state.drop_handle(handle);
        }
        let dropped = stale.len();
        drop(state);
        if dropped > 0 {
            self.mark_dirty();
            tracing::info!(
                dropped,
                ttl_secs,
                "swept handles that were never provisioned"
            );
        }
        dropped
    }

    /// Background sweeper: drop never-provisioned handles every `every`.
    pub async fn sweep_loop(self: Arc<Self>, every: Duration, shutdown: CancellationToken) {
        let ttl = self.limits.unprovisioned_ttl_secs;
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => { self.sweep_unprovisioned(ttl, now_secs()); }
                _ = shutdown.cancelled() => return,
            }
        }
    }

    /// Background flusher: write the snapshot at most once per `every`.
    pub async fn flush_loop(self: Arc<Self>, every: Duration, shutdown: CancellationToken) {
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => { self.flush(); }
                _ = shutdown.cancelled() => {
                    // Last write on the way out, so a clean shutdown is durable.
                    self.flush();
                    return;
                }
            }
        }
    }
}

impl Drop for Store {
    /// A dropped store flushes any pending change, so a shutdown (or a test that
    /// drops and reopens) does not lose the last mutations.
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::WebPushKeys;

    /// A syntactically valid APNs registration: the two-character hex `pair`
    /// repeated into a 64-character device token.
    fn apns(pair: &str) -> PushRegistration {
        PushRegistration::Apns {
            token: pair.repeat(32),
            topic: "org.openvtc.vta.agent".to_string(),
            environment: None,
        }
    }

    /// A distinct APNs registration per index, for cap tests.
    fn apns_n(n: usize) -> PushRegistration {
        PushRegistration::Apns {
            token: format!("{n:064x}"),
            topic: "org.openvtc.vta.agent".to_string(),
            environment: None,
        }
    }

    /// The key every test store is sealed under.
    fn key() -> StoreKey {
        storecrypt::test_key(0x42)
    }

    /// A durable, encrypted store that refuses cleartext (the production shape).
    fn open(path: PathBuf) -> Store {
        try_open(path, Protection::encrypted(key())).expect("open test store")
    }

    fn try_open(path: PathBuf, protection: Protection) -> Result<Store, String> {
        Store::open(path, &EgressPolicy::default(), &protection)
    }

    /// Decrypt the snapshot on disk with the test key.
    fn decrypt_snapshot(path: &std::path::Path) -> String {
        let bytes = std::fs::read(path).unwrap();
        let plain = storecrypt::open(&key(), storecrypt::Snapshot::HandleRegistry, &bytes)
            .expect("snapshot decrypts");
        String::from_utf8(plain.to_vec()).unwrap()
    }

    /// The controller DID `provision_self` acts as. Handles it provisions must
    /// have been inserted under this DID.
    const CONTROLLER: &str = "did:web:vta.example";

    fn provision_self(store: &Store, handle: &str) {
        let outcome = store.provision(
            handle,
            CONTROLLER,
            WakeTriggerPolicy {
                allowed_triggers: vec!["did:key:zT".into()],
            },
        );
        // Asserted so a controller-DID mismatch fails here, naming the cause,
        // rather than surfacing as a confusing count three assertions later.
        assert!(
            matches!(outcome, ProvisionOutcome::Ok),
            "provision_self: {handle} must be registered under {CONTROLLER}"
        );
    }

    /// Records written before registration validation existed are dropped on
    /// open; valid records survive.
    #[test]
    fn open_drops_records_that_fail_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let keys = WebPushKeys {
            p256dh:
                "BHTHkS5TN8hSA9_AzgRusH55jqrZjomGJ42mYrmFNIKH1cc0JnR6ZzwjcWQljvhdjlapl3nOtq2P6e9IMjMoWrY"
                    .into(),
            auth: "-8GwtL6MnCVPpyjEYoad2A".into(),
        };
        {
            // `insert` does not validate, so it can write legacy-shaped records.
            let store = open(path.clone());
            let legacy = [
                (
                    "ok-webpush",
                    PushRegistration::Webpush {
                        endpoint: "https://fcm.googleapis.com/fcm/send/x".into(),
                        keys: keys.clone(),
                    },
                ),
                ("ok-apns", apns("ab")),
                (
                    "bad-loopback",
                    PushRegistration::Webpush {
                        endpoint: "http://127.0.0.1:9099/x".into(),
                        keys: keys.clone(),
                    },
                ),
                (
                    "bad-keys",
                    PushRegistration::Webpush {
                        endpoint: "https://fcm.googleapis.com/fcm/send/y".into(),
                        keys: WebPushKeys {
                            p256dh: "k".into(),
                            auth: "a".into(),
                        },
                    },
                ),
                (
                    "bad-apns-token",
                    PushRegistration::Apns {
                        token: "../x".into(),
                        topic: "org.openvtc.vta.agent".into(),
                        environment: None,
                    },
                ),
            ];
            for (h, reg) in legacy {
                store
                    .insert(h.into(), reg, "did:web:vta.example".into())
                    .unwrap();
                provision_self(&store, h);
            }
        }

        let reopened = open(path);
        for h in ["ok-webpush", "ok-apns"] {
            assert!(
                matches!(
                    reopened.authorize_wake(h, "did:key:zT"),
                    WakeAuthz::Allowed(_)
                ),
                "{h} should survive reopen"
            );
        }
        for h in ["bad-loopback", "bad-keys", "bad-apns-token"] {
            assert!(
                matches!(
                    reopened.authorize_wake(h, "did:key:zT"),
                    WakeAuthz::UnknownHandle
                ),
                "{h} should be dropped on reopen"
            );
        }
    }

    /// A durable store reloads its handles, allowlists, and tokens after a
    /// "restart" (drop + reopen the same snapshot), and a removed handle stays
    /// gone. The drop is what flushes.
    #[test]
    fn snapshot_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");

        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), "did:web:vta.example".into())
                .unwrap();
            store
                .insert("h2".into(), apns("b2"), "did:web:vta.example".into())
                .unwrap();
            store.provision(
                "h1",
                "did:web:vta.example",
                WakeTriggerPolicy {
                    allowed_triggers: vec!["did:key:zTrigger".into()],
                },
            );
            store.remove("h2");
        } // drop → flush → "restart"

        let reopened = open(path);
        // h1 persisted with its token + provisioned allowlist.
        match reopened.authorize_wake("h1", "did:key:zTrigger") {
            WakeAuthz::Allowed(PushRegistration::Apns { token, .. }) => {
                assert_eq!(token, "a1".repeat(32))
            }
            _ => panic!("h1 should be allowed for the provisioned trigger after reopen"),
        }
        // A non-allowlisted trigger is still rejected.
        assert!(matches!(
            reopened.authorize_wake("h1", "did:key:zStranger"),
            WakeAuthz::NotAllowed
        ));
        // h2 was removed before the restart → gone.
        assert!(matches!(
            reopened.authorize_wake("h2", "did:key:zTrigger"),
            WakeAuthz::UnknownHandle
        ));
    }

    /// A missing snapshot file starts empty (fresh gateway), not an error.
    #[test]
    fn missing_snapshot_starts_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path().join("does-not-exist.json"));
        assert!(matches!(
            store.authorize_wake("h1", "did:key:zTrigger"),
            WakeAuthz::UnknownHandle
        ));
    }

    /// An existing world-readable snapshot (written by a pre-fix build) is
    /// tightened when the store is opened, and its contents still load.
    #[test]
    #[cfg(unix)]
    fn open_tightens_a_world_readable_snapshot() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), "did:web:vta.example".into())
                .unwrap();
            store.provision(
                "h1",
                "did:web:vta.example",
                WakeTriggerPolicy {
                    allowed_triggers: vec!["did:key:zT".into()],
                },
            );
        }
        // Simulate the pre-fix umask-default snapshot.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let reopened = open(path.clone());
        assert_eq!(
            std::fs::metadata(&path).unwrap().mode() & 0o777,
            0o600,
            "open must tighten a group/world-readable snapshot"
        );
        assert!(
            matches!(
                reopened.authorize_wake("h1", "did:key:zT"),
                WakeAuthz::Allowed(_)
            ),
            "tightening must not disturb the contents"
        );
    }

    /// A symlink pre-planted at the old, predictable temp path is not followed:
    /// the tokens go to the snapshot, never through the attacker's link.
    #[test]
    #[cfg(unix)]
    fn predictable_temp_path_symlink_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");

        // The pre-fix code wrote exactly here.
        let planted = path.with_extension("json.tmp");
        let sentinel = dir.path().join("sentinel");
        std::fs::write(&sentinel, b"untouched").unwrap();
        std::os::unix::fs::symlink(&sentinel, &planted).unwrap();

        let store = open(path.clone());
        store
            .insert("h1".into(), apns("a1"), "did:web:vta.example".into())
            .unwrap();
        // Nothing reaches disk until a flush now that writes are debounced.
        assert!(store.flush(), "the registration is written");

        // The sentinel is unchanged: nothing was written through the symlink.
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
        // The planted link is still just a dangling-free symlink, not a snapshot.
        assert!(
            std::fs::symlink_metadata(&planted)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // And the real snapshot has the token (inside the ciphertext).
        let snapshot = decrypt_snapshot(&path);
        assert!(snapshot.contains(&"a1".repeat(32)));
    }

    /// An in-memory store (no path) works and writes no file.
    #[test]
    fn in_memory_store_persists_nothing() {
        let store = Store::new();
        store
            .insert("h1".into(), apns("c3"), "did:web:vta.example".into())
            .unwrap();
        provision_self(&store, "h1");
        assert!(matches!(
            store.authorize_wake("h1", "did:key:zT"),
            WakeAuthz::Allowed(_)
        ));
        assert_eq!(store.writes(), 0, "in-memory store must not write");
    }

    /// A snapshot written before `created_at` existed still loads, and its
    /// unprovisioned records are swept on the first pass while provisioned ones
    /// survive.
    #[test]
    fn legacy_snapshot_without_created_at_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        // Hand-written in the pre-`created_at` shape.
        let legacy = serde_json::json!({
            "old-provisioned": {
                "registration": { "platform": "apns", "token": "ab".repeat(32),
                                  "topic": "org.openvtc.vta.agent" },
                "controller_vta_did": "did:web:vta.example",
                "allowed_triggers": ["did:key:zT"],
            },
            "old-unprovisioned": {
                "registration": { "platform": "apns", "token": "cd".repeat(32),
                                  "topic": "org.openvtc.vta.agent" },
                "controller_vta_did": "did:web:vta.example",
                "allowed_triggers": [],
            },
        });
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();

        let store = try_open(
            path,
            Protection::from_parts(Some(key()), None, true, false).unwrap(),
        )
        .unwrap();
        assert_eq!(store.len(), 2, "both legacy records load");
        // created_at defaulted to 0 → the unprovisioned one is already stale.
        assert_eq!(store.sweep_unprovisioned(86_400, now_secs()), 1);
        assert!(matches!(
            store.authorize_wake("old-provisioned", "did:key:zT"),
            WakeAuthz::Allowed(_)
        ));
        assert!(matches!(
            store.authorize_wake("old-unprovisioned", "did:key:zT"),
            WakeAuthz::UnknownHandle
        ));
    }

    /// A did:scid controller is stored and matched by its DID: the `?src=` it
    /// was named with at registration says where to fetch it, not who it is.
    #[test]
    fn a_did_scid_controller_is_matched_by_its_did() {
        let store = Store::default();
        let named = "did:scid:vh:1:QmScid?src=vta.example/a";
        store.insert("h".into(), apns("ab"), named.into()).unwrap();
        for caller in [
            "did:scid:vh:1:QmScid",
            named,
            "did:scid:vh:1:QmScid?src=moved.example",
        ] {
            assert!(
                matches!(store.check_controller("h", caller), ProvisionOutcome::Ok),
                "{caller}"
            );
        }
        assert!(matches!(
            store.check_controller("h", "did:webvh:QmScid:vta.example:a"),
            ProvisionOutcome::NotController
        ));
    }

    /// An unprovisioned handle disappears once the TTL has passed; a provisioned
    /// One controller DID holds at most `max_per_controller` handles.
    #[test]
    fn registrations_per_controller_are_bounded() {
        let store = Store::with_limits(StoreLimits {
            max_per_controller: 2,
            ..StoreLimits::default()
        });
        store
            .insert("a".into(), apns_n(1), CONTROLLER.into())
            .unwrap();
        store
            .insert("b".into(), apns_n(2), CONTROLLER.into())
            .unwrap();
        assert_eq!(
            store.insert("c".into(), apns_n(3), CONTROLLER.into()),
            Err(InsertError::TooManyForController)
        );
        store
            .insert("d".into(), apns_n(4), "did:web:other.example".into())
            .unwrap();
    }

    /// one is never swept, however old.
    #[test]
    fn sweep_drops_only_stale_unprovisioned_handles() {
        let store = Store::new();
        let ttl = 86_400;
        let t0 = 1_000_000;

        store
            .insert_at("fresh".into(), apns_n(1), CONTROLLER.into(), t0)
            .unwrap();
        store
            .insert_at("stale".into(), apns_n(2), CONTROLLER.into(), t0)
            .unwrap();
        store
            .insert_at("provisioned".into(), apns_n(3), CONTROLLER.into(), t0)
            .unwrap();
        provision_self(&store, "provisioned");

        // Just before the TTL: nothing is stale.
        assert_eq!(store.sweep_unprovisioned(ttl, t0 + ttl - 1), 0);
        assert_eq!(store.len(), 3);

        // At the TTL: both unprovisioned handles go, the provisioned one stays.
        assert_eq!(store.sweep_unprovisioned(ttl, t0 + ttl), 2);
        assert_eq!(store.len(), 1);
        assert!(matches!(
            store.authorize_wake("provisioned", "did:key:zT"),
            WakeAuthz::Allowed(_)
        ));
    }

    /// The sweeper task runs on its interval under a paused clock.
    #[tokio::test(start_paused = true)]
    async fn sweep_loop_runs_on_its_interval() {
        let store = Arc::new(Store::with_limits(StoreLimits {
            unprovisioned_ttl_secs: 1,
            ..StoreLimits::default()
        }));
        // created_at 0 → stale against any wall-clock now.
        store
            .insert_at("stale".into(), apns_n(1), "did:web:vta".into(), 0)
            .unwrap();
        assert_eq!(store.len(), 1);

        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(
            store
                .clone()
                .sweep_loop(Duration::from_secs(60), shutdown.clone()),
        );

        // The first tick of `interval` fires immediately; advance past a second.
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert_eq!(store.len(), 0, "the sweeper dropped the stale handle");

        shutdown.cancel();
        handle.await.unwrap();
    }

    /// The total cap refuses the handle that would exceed it, and says why.
    #[test]
    fn max_handles_refuses_the_eleventh() {
        let store = Store::with_limits(StoreLimits {
            max_handles: 10,
            ..StoreLimits::default()
        });
        for i in 0..10 {
            store
                .insert(format!("h{i}"), apns_n(i), "did:web:vta".into())
                .expect("within the cap");
        }
        assert_eq!(
            store.insert("h10".into(), apns_n(10), "did:web:vta".into()),
            Err(InsertError::AtCapacity)
        );
        assert_eq!(store.len(), 10, "the refused handle was not stored");

        // Freeing one lets a registration through again.
        store.remove("h0");
        store
            .insert("h10".into(), apns_n(10), "did:web:vta".into())
            .expect("space was freed");
    }

    /// One push token cannot occupy the registry: the per-token cap counts live
    /// handles sharing a destination, and frees up as they are removed.
    #[test]
    fn per_token_cap_limits_one_destination() {
        let store = Store::with_limits(StoreLimits {
            max_per_token: 2,
            ..StoreLimits::default()
        });
        let same = || apns("aa");

        store
            .insert("a".into(), same(), "did:web:vta".into())
            .unwrap();
        store
            .insert("b".into(), same(), "did:web:vta".into())
            .unwrap();
        assert_eq!(
            store.insert("c".into(), same(), "did:web:vta".into()),
            Err(InsertError::TooManyForToken)
        );
        // A different token is unaffected.
        store
            .insert("d".into(), apns("bb"), "did:web:vta".into())
            .unwrap();
        // Removing one frees a slot.
        store.remove("a");
        store
            .insert("c".into(), same(), "did:web:vta".into())
            .unwrap();
        assert_eq!(store.len(), 3);
    }

    /// A Web Push registration is keyed by its endpoint, so the same
    /// subscription re-registered with fresh keys still counts as one
    /// destination.
    #[test]
    fn per_token_cap_keys_webpush_on_the_endpoint() {
        let store = Store::with_limits(StoreLimits {
            max_per_token: 1,
            ..StoreLimits::default()
        });
        let sub = |auth: &str| {
            PushRegistration::Webpush {
            endpoint: "https://fcm.googleapis.com/fcm/send/same".into(),
            keys: WebPushKeys {
                p256dh: "BHTHkS5TN8hSA9_AzgRusH55jqrZjomGJ42mYrmFNIKH1cc0JnR6ZzwjcWQljvhdjlapl3nOtq2P6e9IMjMoWrY".into(),
                auth: auth.into(),
            },
        }
        };
        store
            .insert(
                "a".into(),
                sub("-8GwtL6MnCVPpyjEYoad2A"),
                "did:web:vta".into(),
            )
            .unwrap();
        assert_eq!(
            store.insert(
                "b".into(),
                sub("differentauthvalue00"),
                "did:web:vta".into()
            ),
            Err(InsertError::TooManyForToken),
            "the endpoint is the destination; new keys do not buy a new slot"
        );
    }

    /// 1,000 inserts cause no snapshot write on their own, and one flush after
    /// them writes exactly once — the debounce, rather than an O(n) rewrite per
    /// anonymous request.
    #[test]
    fn inserts_are_debounced_into_few_snapshot_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let store = open(path.clone());

        for i in 0..1_000 {
            store
                .insert(format!("h{i}"), apns_n(i), "did:web:vta.example".into())
                .unwrap();
        }
        assert_eq!(
            store.writes(),
            0,
            "mutations must not write the snapshot themselves"
        );

        assert!(store.flush(), "the pending change is written");
        assert_eq!(store.writes(), 1);
        // Nothing changed since → no second write.
        assert!(!store.flush());
        assert_eq!(store.writes(), 1, "a clean store does not rewrite");

        // And the single write holds all 1,000 handles.
        let reopened = open(path);
        assert_eq!(reopened.len(), 1_000);
    }

    /// The snapshot holds bearer push credentials, so it must be owner-only —
    /// both when freshly created and after a rewrite.
    #[test]
    #[cfg(unix)]
    fn snapshot_is_owner_only() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let store = open(path.clone());
        store
            .insert("h1".into(), apns("a1"), "did:web:vta.example".into())
            .unwrap();
        assert!(store.flush(), "the pending registration is written");
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "fresh snapshot must be 0600, was {mode:04o}");

        // A rewrite keeps it owner-only (the rename brings the temp file's mode).
        store
            .insert("h2".into(), apns("b2"), "did:web:vta.example".into())
            .unwrap();
        assert!(store.flush(), "the second registration is written");
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "rewritten snapshot must stay 0600");
    }

    /// The snapshot's mode across the whole lifecycle, for every way an older
    /// build could have left it loose — not only the 0644 that a umask of 022
    /// happens to produce, which is all `open_tightens_a_world_readable_snapshot`
    /// covers.
    ///
    /// `05_plaintext_store_snapshot.json` is the PoC's copy of this file: raw
    /// APNs device tokens and Web Push subscription secrets in cleartext. Those
    /// are bearer credentials and `push/register` is anonymous, so the file mode
    /// is what stands between them and every other account on the host. The
    /// lifecycle is: a loose file on disk → `open` tightens it → the records
    /// still load → a mutation rewrites it → it is still owner-only. A fix that
    /// tightened on open but let the rewrite path reintroduce the umask default
    /// would pass the existing gates and fail this one.
    #[test]
    #[cfg(unix)]
    fn every_loose_snapshot_mode_is_tightened_for_the_whole_lifecycle() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let token = "a1".repeat(32);
        for loose in [0o604, 0o620, 0o640, 0o644, 0o660, 0o664, 0o666, 0o777] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gateway-store.json");
            {
                let store = open(path.clone());
                store
                    .insert("h1".into(), apns("a1"), CONTROLLER.into())
                    .unwrap();
                provision_self(&store, "h1");
            } // drop → flush

            // Stand in for the pre-fix write, which landed at the umask default.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(loose)).unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().mode() & 0o777,
                loose,
                "the fixture itself must start loose"
            );

            let reopened = open(path.clone());
            assert_eq!(
                std::fs::metadata(&path).unwrap().mode() & 0o777,
                0o600,
                "open must tighten a snapshot left at {loose:04o}"
            );
            // The tokens really are in there (encrypted), so the mode is
            // protecting something rather than guarding an empty file.
            assert!(
                decrypt_snapshot(&path).contains(&token),
                "the snapshot holds the raw token, so it is a secret file"
            );
            assert!(
                matches!(
                    reopened.authorize_wake("h1", "did:key:zT"),
                    WakeAuthz::Allowed(_)
                ),
                "tightening {loose:04o} must not disturb the contents"
            );

            // And the rewrite that follows the next mutation stays owner-only.
            reopened
                .insert("h2".into(), apns("b2"), CONTROLLER.into())
                .unwrap();
            assert!(reopened.flush(), "the second registration is written");
            assert_eq!(
                std::fs::metadata(&path).unwrap().mode() & 0o777,
                0o600,
                "the rewrite after tightening {loose:04o} must stay 0600"
            );
        }
    }

    // ── Encryption at rest (SEC-4254) ──────────────────────────────────────

    /// The snapshot on disk never contains the raw token or subscription
    /// secret, and it round-trips through a reopen with the same key.
    #[test]
    fn snapshot_is_encrypted_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let token = "a1".repeat(32);
        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
            provision_self(&store, "h1");
        }
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(storecrypt::kind(&raw), storecrypt::Kind::Sealed);
        assert!(
            !raw.windows(token.len()).any(|w| w == token.as_bytes()),
            "the raw token must not appear on disk"
        );
        assert!(
            !raw.windows(CONTROLLER.len())
                .any(|w| w == CONTROLLER.as_bytes()),
            "no record field appears on disk in cleartext"
        );
        let reopened = open(path);
        assert!(matches!(
            reopened.authorize_wake("h1", "did:key:zT"),
            WakeAuthz::Allowed(_)
        ));
    }

    /// A modified snapshot is refused (fail closed), not started empty — an
    /// empty start would overwrite the real registry on the next flush.
    #[test]
    fn tampered_snapshot_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
        }
        let mut raw = std::fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x80;
        std::fs::write(&path, &raw).unwrap();
        let err = try_open(path.clone(), Protection::encrypted(key()))
            .err()
            .expect("tampered snapshot must be refused");
        assert!(err.contains("failed authentication"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), raw, "file left untouched");
    }

    /// A snapshot sealed under one key does not open under another.
    #[test]
    fn wrong_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        let err = try_open(
            path.clone(),
            Protection::encrypted(storecrypt::test_key(0x43)),
        )
        .err()
        .expect("wrong key must be refused");
        assert!(err.contains("failed authentication"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "file left untouched");
    }

    /// An encrypted snapshot with no key configured is refused, even under the
    /// insecure plaintext flag.
    #[test]
    fn encrypted_snapshot_without_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        {
            let store = open(path.clone());
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
        }
        assert!(try_open(path, Protection::InsecurePlaintext).is_err());
    }

    /// Migration: a cleartext snapshot is loaded once under the migration flag,
    /// rewritten encrypted immediately, and refused as cleartext afterwards.
    #[test]
    fn cleartext_snapshot_is_migrated_once_then_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let token = "a1".repeat(32);
        // An old build's cleartext snapshot.
        {
            let store = try_open(path.clone(), Protection::InsecurePlaintext).unwrap();
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
            provision_self(&store, "h1");
        }
        let cleartext = std::fs::read(&path).unwrap();
        assert_eq!(storecrypt::kind(&cleartext), storecrypt::Kind::Cleartext);
        assert!(String::from_utf8_lossy(&cleartext).contains(&token));

        // Without the migration flag, a configured key refuses it.
        let err = try_open(path.clone(), Protection::encrypted(key()))
            .err()
            .expect("cleartext must be refused without the migration flag");
        assert!(
            err.contains(storecrypt::ENV_STORE_MIGRATE_CLEARTEXT),
            "{err}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), cleartext, "left untouched");

        // With it: loaded, and rewritten encrypted before `open` returns.
        let migrating = Protection::from_parts(Some(key()), None, true, false).unwrap();
        let store = try_open(path.clone(), migrating).unwrap();
        assert_eq!(store.writes(), 1, "the migration rewrite happened in open");
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(storecrypt::kind(&raw), storecrypt::Kind::Sealed);
        assert!(!raw.windows(token.len()).any(|w| w == token.as_bytes()));
        assert!(matches!(
            store.authorize_wake("h1", "did:key:zT"),
            WakeAuthz::Allowed(_)
        ));
        drop(store);

        // Afterwards the encrypted file opens without the flag...
        assert_eq!(open(path.clone()).len(), 1);
        // ...and a cleartext file swapped back in is refused again.
        std::fs::write(&path, &cleartext).unwrap();
        assert!(try_open(path, Protection::encrypted(key())).is_err());
    }

    /// The insecure dev mode keeps the pre-SEC-4254 cleartext behaviour.
    #[test]
    fn insecure_plaintext_mode_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        {
            let store = try_open(path.clone(), Protection::InsecurePlaintext).unwrap();
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
        }
        assert_eq!(
            try_open(path, Protection::InsecurePlaintext).unwrap().len(),
            1
        );
    }

    /// Key rotation: a snapshot sealed under the old key opens with the new key
    /// plus the old one as `previous`, is rewritten under the new key before
    /// `open` returns, and afterwards opens with the new key alone (and no
    /// longer with the old one).
    #[test]
    fn key_rotation_rewrites_under_the_current_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway-store.json");
        let old = storecrypt::test_key(0x11);
        {
            let store = try_open(path.clone(), Protection::encrypted(old.clone())).unwrap();
            store
                .insert("h1".into(), apns("a1"), CONTROLLER.into())
                .unwrap();
        }
        // New key alone: refused, file untouched.
        let before = std::fs::read(&path).unwrap();
        assert!(try_open(path.clone(), Protection::encrypted(key())).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);

        let rotating =
            Protection::from_parts(Some(key()), Some(old.clone()), false, false).unwrap();
        let store = try_open(path.clone(), rotating).unwrap();
        assert_eq!(store.writes(), 1, "rewritten under the new key in open");
        assert_eq!(store.len(), 1);
        drop(store);

        assert_eq!(open(path.clone()).len(), 1, "opens with the new key alone");
        assert!(
            try_open(path, Protection::encrypted(old)).is_err(),
            "the old key no longer opens it"
        );
    }
}
