//! Durable storage for the gateway's TSP relationship state.
//!
//! A TSP peer opens a relationship with an invite before it sends application
//! messages ([`crate::tsp`]), and the SDK's §7.2.2 gate silently drops every
//! application frame from a VID the gateway holds no relationship with. The
//! SDK's default [`RelationshipStore`](affinidi_tdk::messaging::RelationshipStore)
//! is in-memory and wiped on restart, so a restarted gateway forgot every peer
//! and dropped its traffic until each re-invited — this module is what fixes
//! that (mirrors `vti_common::relationship_store` in
//! `verifiable-trust-infrastructure`, adapted to the gateway's own on-disk
//! storage rather than its keyspace store, which the gateway does not have).
//!
//! [`RelationshipFileKv`] is a
//! [`RelationshipKv`](affinidi_tdk::messaging::RelationshipKv) over the same
//! JSON-snapshot mechanism [`crate::store::Store`] uses for the push registry:
//! in-memory map, debounced background flush, owner-only atomic writes via
//! [`crate::secretfile::write_owner_only_atomic`]. The SDK's
//! `PersistentRelationshipStore` layers the per-facet key encoding and
//! defaults on top, so this module only has to be the three-method byte store.
//! That one wrapper type persists every facet the trait keeps — relationship
//! state, thread digests, reply path and learned peer capability (including the
//! peer's mediator DID) — because they all go through the same `get`/`put`
//! calls here; there is no separate capability store to forget.
//!
//! **The snapshot holds no bearer secrets** (unlike the push registry's), but it
//! does record which peers this gateway talks to, through which mediators — and
//! its contents decide which peers' traffic the §7.2.2 gate admits. So it is
//! encrypted at rest with the same key and mechanism as the push registry
//! ([`crate::storecrypt`], under its own AAD context so the two files cannot be
//! swapped), fails closed on a bad key or a modified file, and is written
//! owner-only.
//!
//! ## Bounding growth
//!
//! `push/register` already has caps and a TTL sweep because it is anonymous;
//! the TSP relationship gate is reachable the same way (any peer that can speak
//! TSP to this gateway's mediator can send an invite, no `push/*` proof
//! required). Rather than a second, independent cap, this reuses the SDK's own
//! answer to the same problem (design note `tsp-relationship-recovery.md`,
//! D5/D6): [`maintenance_loop`] runs a periodic idle-eviction sweep
//! (`EvictionPolicy`, 7-day default) over every stored relationship, so an
//! invite that is never followed up and never answered again ages out rather
//! than accumulating forever. [`crate::tsp`] stamps activity (`touch`) on every
//! inbound frame it admits, so a live relationship never goes idle and only an
//! abandoned one is swept.
//!
//! The gateway only ever **accepts** inbound invites and replies within the
//! same socket session ([`crate::tsp::TspIntake`]); it never calls
//! `ATM::send_to` or forms an outbound relationship of its own, so it never
//! needs to route a message cross-mediator. The learned peer-mediator mapping
//! is still persisted (see above) in case that changes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use affinidi_tdk::messaging::errors::ATMError;
use affinidi_tdk::messaging::{EvictionPolicy, PersistentRelationshipStore, RelationshipKv};
use base64::Engine;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::storecrypt::{self, Protection, StoreKey};

/// The concrete durable relationship store the gateway builds — the type the
/// maintenance loop needs (`evict_idle` / `established_relationships` are on
/// `PersistentRelationshipStore`, not the `RelationshipStore` trait the
/// DIDComm/TSP listener is handed).
pub type GatewayRelationshipStore = PersistentRelationshipStore<SharedRelationshipKv>;

/// A cheaply-cloned handle to a [`RelationshipFileKv`] — a local newtype
/// around `Arc<RelationshipFileKv>` rather than the bare `Arc`, because the
/// orphan rules forbid implementing the SDK's (foreign) `RelationshipKv` for
/// `Arc` (foreign) of anything, `Arc` not being a fundamental type.
///
/// Letting the backend be a shared handle rather than an owned
/// `RelationshipFileKv` (which `PersistentRelationshipStore` would otherwise
/// hold exclusively) is what lets the caller keep a second handle to it
/// ([`Self::file_store`]) to spawn [`RelationshipFileKv::flush_loop`]
/// independently of the store wrapper.
#[derive(Clone)]
pub struct SharedRelationshipKv(Arc<RelationshipFileKv>);

impl SharedRelationshipKv {
    /// A second, owned handle to the underlying file store — for spawning
    /// [`RelationshipFileKv::flush_loop`] independently of the
    /// `PersistentRelationshipStore` that otherwise holds this exclusively.
    pub fn file_store(&self) -> Arc<RelationshipFileKv> {
        self.0.clone()
    }

    /// Write the snapshot now if anything changed since the last write — see
    /// [`RelationshipFileKv::flush`].
    pub fn flush(&self) -> bool {
        self.0.flush()
    }
}

/// A `RelationshipKv` backed by an in-memory map, **optionally** durable via a
/// JSON snapshot file — the same shape as [`crate::store::Store`].
///
/// Keys and values are opaque bytes the SDK constructs; this stores them
/// verbatim and knows nothing about the facets (state, digests, reply path,
/// capability) they encode.
pub struct RelationshipFileKv {
    map: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
    /// JSON snapshot path; `None` = in-memory only (no durability).
    path: Option<PathBuf>,
    /// Snapshot encryption key; `None` writes cleartext, which only
    /// [`Protection::InsecurePlaintext`] (or an in-memory store) allows.
    key: Option<StoreKey>,
    /// Set by every mutation, cleared by a snapshot write.
    dirty: AtomicBool,
    /// Snapshot writes performed, for tests.
    writes: AtomicU64,
}

/// On-disk snapshot shape: raw byte keys/values aren't valid JSON object keys,
/// so both are base64-encoded. Opaque to everything but this module.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Snapshot(HashMap<String, String>);

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

impl RelationshipFileKv {
    /// In-memory only (no persistence) — relationships are lost on restart,
    /// same as the SDK's own default.
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
            path: None,
            key: None,
            dirty: AtomicBool::new(false),
            writes: AtomicU64::new(0),
        }
    }

    /// Open a **durable** store backed by the snapshot at `path`, protected as
    /// `protection` says. Loads the existing snapshot if present; a missing
    /// file starts empty.
    ///
    /// Fails closed exactly like [`crate::store::Store::open`]: a snapshot that
    /// fails authentication under the current (and any previous) key, an
    /// encrypted one with no key, or a cleartext one that is not explicitly
    /// accepted is an error. A cleartext snapshot accepted for migration, or one
    /// opened by the previous key, is rewritten under the current key before
    /// this returns. A legacy cleartext snapshot that does not parse is logged
    /// and started empty, as before (peers just re-invite).
    ///
    /// A snapshot left group- or world-readable by an older build is tightened
    /// to 0600 here, before it is read.
    pub fn open(path: PathBuf, protection: &Protection) -> Result<Self, String> {
        crate::secretfile::tighten_to_owner_only(&path);
        let loaded = storecrypt::load(&path, protection, storecrypt::Snapshot::TspRelationships)?;
        let snap = match loaded.plaintext {
            None => Snapshot::default(),
            Some(plain) if loaded.was_cleartext => serde_json::from_slice::<Snapshot>(&plain)
                .unwrap_or_else(|e| {
                    tracing::error!(error = %e, path = %path.display(),
                        "TSP relationship snapshot is unparseable; starting empty");
                    Snapshot::default()
                }),
            Some(plain) => serde_json::from_slice::<Snapshot>(&plain).map_err(|e| {
                format!(
                    "TSP relationship snapshot {} authenticated but does not parse: {e}",
                    path.display()
                )
            })?,
        };
        let map: HashMap<Vec<u8>, Vec<u8>> = snap
            .0
            .iter()
            .filter_map(|(k, v)| Some((unb64(k)?, unb64(v)?)))
            .collect();
        tracing::info!(entries = map.len(), path = %path.display(),
            "TSP relationship store loaded from snapshot");
        let kv = Self {
            map: RwLock::new(map),
            path: Some(path),
            key: protection.key().cloned(),
            dirty: AtomicBool::new(loaded.rewrite),
            writes: AtomicU64::new(0),
        };
        if loaded.rewrite && !kv.flush() {
            kv.dirty.store(false, Ordering::Release);
            return Err(
                "could not rewrite the TSP relationship snapshot under the current key".into(),
            );
        }
        Ok(kv)
    }

    /// Snapshot writes performed so far (tests).
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Write the snapshot if anything changed since the last write. Safe to
    /// call from anywhere; a no-op in memory.
    pub fn flush(&self) -> bool {
        let Some(path) = self.path.as_ref() else {
            self.dirty.store(false, Ordering::Release);
            return false;
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return false;
        }
        let json = {
            let map = self.map.read().unwrap();
            let snap = Snapshot(
                map.iter()
                    .map(|(k, v)| (b64(k), b64(v)))
                    .collect::<HashMap<_, _>>(),
            );
            match serde_json::to_vec(&snap) {
                Ok(j) => Zeroizing::new(j),
                Err(e) => {
                    tracing::error!(error = %e, "serialize TSP relationship snapshot");
                    return false;
                }
            }
        };
        let sealed;
        let bytes: &[u8] = match &self.key {
            Some(key) => {
                match storecrypt::seal(key, storecrypt::Snapshot::TspRelationships, &json) {
                    Ok(b) => {
                        sealed = b;
                        &sealed
                    }
                    Err(e) => {
                        self.dirty.store(true, Ordering::Release);
                        tracing::error!(error = %e,
                            "encrypt TSP relationship snapshot; not written");
                        return false;
                    }
                }
            }
            // Only `Protection::InsecurePlaintext` gets here.
            None => &json,
        };
        match crate::secretfile::write_owner_only_atomic(path, bytes) {
            Ok(()) => {
                self.writes.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                self.dirty.store(true, Ordering::Release);
                tracing::warn!(error = %e, path = %path.display(),
                    "persist TSP relationship snapshot (in-memory state updated; change not durable)");
                false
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
                    self.flush();
                    return;
                }
            }
        }
    }
}

impl Default for RelationshipFileKv {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RelationshipFileKv {
    /// A dropped store flushes any pending change, so a shutdown (or a test
    /// that drops and reopens) does not lose the last mutations.
    fn drop(&mut self) {
        self.flush();
    }
}

#[async_trait::async_trait]
impl RelationshipKv for SharedRelationshipKv {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, ATMError> {
        Ok(self.0.map.read().unwrap().get(key).cloned())
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), ATMError> {
        self.0
            .map
            .write()
            .unwrap()
            .insert(key.to_vec(), value.to_vec());
        self.0.mark_dirty();
        Ok(())
    }

    async fn delete(&self, key: &[u8]) -> Result<(), ATMError> {
        let removed = self.0.map.write().unwrap().remove(key).is_some();
        if removed {
            self.0.mark_dirty();
        }
        Ok(())
    }

    async fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ATMError> {
        Ok(self
            .0
            .map
            .read()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

/// Build the gateway's durable relationship store: a JSON snapshot at `path`
/// when given, in-memory otherwise (relationships are then lost on restart,
/// same as the SDK's default, with a warning the caller is expected to log).
pub fn build_relationship_store(
    durable: Option<(PathBuf, &Protection)>,
) -> Result<Arc<GatewayRelationshipStore>, String> {
    let kv = match durable {
        Some((path, protection)) => RelationshipFileKv::open(path, protection)?,
        None => RelationshipFileKv::new(),
    };
    Ok(Arc::new(PersistentRelationshipStore::new(
        SharedRelationshipKv(Arc::new(kv)),
    )))
}

/// How often the idle-eviction sweep runs (matches
/// `vti_common::relationship_store`'s interval).
const SWEEP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Background maintenance for the durable TSP relationship store (design note
/// `tsp-relationship-recovery.md`, D6/D9): logs how many relationships
/// survived a restart, then periodically evicts ones idle past
/// [`EvictionPolicy::default`] (7 days).
///
/// Spawn this once at gateway startup — it holds the store and does not depend
/// on the mediator socket, so it must not be tied to the mediator-connect path
/// (which can retry independently of this).
pub async fn maintenance_loop(store: Arc<GatewayRelationshipStore>, shutdown: CancellationToken) {
    match store.established_relationships().await {
        Ok(established) => info!(
            count = established.len(),
            "TSP relationships restored from the durable store"
        ),
        Err(e) => warn!(error = %e, "could not enumerate restored TSP relationships"),
    }

    let policy = EvictionPolicy::default();
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let Some(now_ms) = unix_millis() else { continue };
                match store.evict_idle(now_ms, &policy).await {
                    Ok(evicted) if !evicted.is_empty() => {
                        info!(count = evicted.len(), "evicted idle TSP relationships")
                    }
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "TSP relationship eviction sweep failed"),
                }
            }
            _ = shutdown.cancelled() => return,
        }
    }
}

pub(crate) fn unix_millis() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_tdk::messaging::RelationshipStore;
    use affinidi_tdk::tsp::RelationshipState;

    fn prot() -> Protection {
        Protection::encrypted(storecrypt::test_key(0x42))
    }

    fn tmp_path() -> PathBuf {
        let dir = std::env::temp_dir();
        dir.join(format!(
            "vti-push-gateway-relationships-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ))
    }

    /// A relationship formed, then the store reopened over the same file (a
    /// new instance, as a gateway restart would build) — the state is still
    /// `Bidirectional` and still admits an application payload. This is the
    /// failure the SDK's §7.2.2 gate otherwise causes: an in-memory store wiped
    /// by a restart would drop every peer's traffic until it re-invited.
    #[tokio::test]
    async fn relationship_survives_a_restart_and_admits_a_payload() {
        let path = tmp_path();
        {
            let store = build_relationship_store(Some((path.clone(), &prot()))).unwrap();
            store
                .set(
                    "did:example:us",
                    "did:example:peer",
                    RelationshipState::Bidirectional,
                )
                .await
                .unwrap();
            store.backend().flush();
        }
        // A fresh store instance over the same on-disk snapshot — what a
        // restarted process builds.
        let store = build_relationship_store(Some((path.clone(), &prot()))).unwrap();
        let state = store
            .get("did:example:us", "did:example:peer")
            .await
            .unwrap();
        assert_eq!(state, RelationshipState::Bidirectional);
        assert!(
            state.admits_application_message(),
            "a restored Bidirectional relationship must still admit application traffic"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Without a path, nothing survives a rebuild — matches the SDK's own
    /// ephemeral default and documents the in-memory fallback.
    #[tokio::test]
    async fn without_a_path_nothing_persists() {
        let store = build_relationship_store(None).unwrap();
        store
            .set(
                "did:example:us",
                "did:example:peer",
                RelationshipState::Bidirectional,
            )
            .await
            .unwrap();
        drop(store);
        let store = build_relationship_store(None).unwrap();
        assert_eq!(
            store
                .get("did:example:us", "did:example:peer")
                .await
                .unwrap(),
            RelationshipState::None
        );
    }

    /// A snapshot written group-readable by an older build is tightened to
    /// 0600 on open.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_loose_snapshot_is_tightened_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let path = tmp_path();
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let migrating =
            Protection::from_parts(Some(storecrypt::test_key(0x42)), None, true, false).unwrap();
        let _store = build_relationship_store(Some((path.clone(), &migrating))).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_file(&path);
    }

    async fn write_one(path: &std::path::Path, protection: &Protection) {
        let store = build_relationship_store(Some((path.to_path_buf(), protection))).unwrap();
        store
            .set(
                "did:example:us",
                "did:example:peer",
                RelationshipState::Bidirectional,
            )
            .await
            .unwrap();
        store.backend().flush();
    }

    /// The snapshot on disk is sealed: no DID appears in it.
    #[tokio::test]
    async fn snapshot_is_encrypted_at_rest() {
        let path = tmp_path();
        write_one(&path, &prot()).await;
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(storecrypt::kind(&raw), storecrypt::Kind::Sealed);
        assert!(!raw.windows(11).any(|w| w == b"did:example"));
        assert!(!String::from_utf8_lossy(&raw).contains("peer"));
        let _ = std::fs::remove_file(&path);
    }

    /// Tampering, a wrong key, and the registry snapshot's ciphertext swapped
    /// in (same key, other AAD context) are all refused, file untouched.
    #[tokio::test]
    async fn tampered_wrong_key_or_swapped_snapshot_is_refused() {
        let path = tmp_path();
        write_one(&path, &prot()).await;
        let good = std::fs::read(&path).unwrap();

        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(&path, &bad).unwrap();
        assert!(RelationshipFileKv::open(path.clone(), &prot()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bad);

        std::fs::write(&path, &good).unwrap();
        let wrong = Protection::encrypted(storecrypt::test_key(0x43));
        assert!(RelationshipFileKv::open(path.clone(), &wrong).is_err());

        let registry = storecrypt::seal(
            &storecrypt::test_key(0x42),
            storecrypt::Snapshot::HandleRegistry,
            b"{}",
        )
        .unwrap();
        std::fs::write(&path, &registry).unwrap();
        assert!(RelationshipFileKv::open(path.clone(), &prot()).is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// Cleartext: refused without the migration flag; with it, migrated
    /// (rewritten sealed in open) and the relationship kept.
    #[tokio::test]
    async fn cleartext_snapshot_is_migrated_only_when_asked() {
        let path = tmp_path();
        write_one(&path, &Protection::InsecurePlaintext).await;
        let clear = std::fs::read(&path).unwrap();
        assert_eq!(storecrypt::kind(&clear), storecrypt::Kind::Cleartext);

        let err = RelationshipFileKv::open(path.clone(), &prot())
            .err()
            .unwrap();
        assert!(
            err.contains(storecrypt::ENV_STORE_MIGRATE_CLEARTEXT),
            "{err}"
        );

        let migrating =
            Protection::from_parts(Some(storecrypt::test_key(0x42)), None, true, false).unwrap();
        let kv = RelationshipFileKv::open(path.clone(), &migrating).unwrap();
        assert_eq!(kv.writes(), 1);
        drop(kv);
        assert_eq!(
            storecrypt::kind(&std::fs::read(&path).unwrap()),
            storecrypt::Kind::Sealed
        );
        let store = build_relationship_store(Some((path.clone(), &prot()))).unwrap();
        assert_eq!(
            store
                .get("did:example:us", "did:example:peer")
                .await
                .unwrap(),
            RelationshipState::Bidirectional
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Rotation: opened via the previous key, rewritten under the current one.
    #[tokio::test]
    async fn key_rotation_rewrites_under_the_current_key() {
        let path = tmp_path();
        let old = storecrypt::test_key(0x11);
        write_one(&path, &Protection::encrypted(old.clone())).await;
        assert!(RelationshipFileKv::open(path.clone(), &prot()).is_err());
        let rotating = Protection::from_parts(
            Some(storecrypt::test_key(0x42)),
            Some(old.clone()),
            false,
            false,
        )
        .unwrap();
        let kv = RelationshipFileKv::open(path.clone(), &rotating).unwrap();
        assert_eq!(kv.writes(), 1);
        drop(kv);
        assert!(RelationshipFileKv::open(path.clone(), &prot()).is_ok());
        assert!(RelationshipFileKv::open(path.clone(), &Protection::encrypted(old)).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
