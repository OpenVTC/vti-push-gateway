//! did:scid version floors that survive a restart (VTI-KEY-162).
//!
//! A did:scid controller or trigger is known by its bare DID; the `?src=` a
//! party presents is its own choice. The proof resolver refuses a log older
//! than one it has verified for that SCID, and checks an unknown source against
//! the known ones — but it keeps that in memory. A portable log that has moved
//! still names its former host in its early entries, so after a restart that
//! host could serve the pre-move log (with keys its controller has since
//! rotated away) to an empty resolver, and a provision or wake signed with a
//! retired key would verify.
//!
//! So the gateway keeps, in its sealed handle-registry snapshot
//! ([`crate::store::Store`]), the resolver's record of every did:scid identity
//! a live handle authorises — its controller and the triggers on its allowlist
//! — and seeds them back at boot:
//!
//! - [`seed`] loads the stored records into the resolver before any request is
//!   served. The snapshot they come from fails closed when it cannot be read,
//!   so the gateway never starts on an empty floor in place of a real one; a
//!   record the resolver will not take stops startup too.
//! - [`persist`] hooks the resolver so a newer version or a new source for a
//!   did:scid is handed to the store as it is verified, and sweeps the
//!   resolver's records every [`SWEEP_INTERVAL`], so a change the listener
//!   dropped, or one verified before a handle named its DID, is kept too.
//!
//! The store keeps a record only while a live handle names its DID, so the
//! floors are bounded by the registry's own caps.

use std::{collections::HashMap, sync::Arc, time::Duration};

use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient,
    network_resolvers::{ScidSourceBook, ScidSourceRecord},
};
use tokio::{sync::mpsc, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::store::Store;

/// Records waiting to be handed to the store. The resolver's listener runs on
/// the resolving task and must not block, so it queues records here and drops
/// one (with a warning) when the writer is this far behind; the sweep makes
/// it good.
const PENDING_WRITES: usize = 1024;

/// How often the writer re-reads every record the resolver holds.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(300);

/// Seeds every record `store` holds into `resolver`. Returns how many.
///
/// An error means a record the store holds could not be seeded; the gateway
/// must not start, since serving without that floor would accept the very
/// logs it refuses.
pub fn seed(store: &Store, resolver: &DIDCacheClient) -> Result<usize, String> {
    let records = store.scid_sources();
    for record in &records {
        if !resolver.scid_sources().seed(record) {
            return Err(format!(
                "did:scid source record for {} could not be seeded into the resolver",
                record.did
            ));
        }
    }
    tracing::info!(
        seeded = records.len(),
        "did:scid version floors seeded (VTI-KEY-162)"
    );
    Ok(records.len())
}

/// Hooks `resolver` so every change to a did:scid record is handed to `store`
/// (which keeps it while a live handle names the DID), and sweeps the
/// resolver's records every [`SWEEP_INTERVAL`]. Stops on `shutdown`.
pub fn persist(
    store: Arc<Store>,
    resolver: &DIDCacheClient,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    persist_every(store, resolver, shutdown, SWEEP_INTERVAL)
}

fn persist_every(
    store: Arc<Store>,
    resolver: &DIDCacheClient,
    shutdown: CancellationToken,
    sweep_interval: Duration,
) -> JoinHandle<()> {
    let (tx, mut rx) = mpsc::channel::<ScidSourceRecord>(PENDING_WRITES);
    resolver
        .scid_sources()
        .set_listener(Arc::new(move |record: &ScidSourceRecord| {
            if tx.try_send(record.clone()).is_err() {
                tracing::warn!(did = %record.did,
                    "did:scid source record deferred to the next sweep: the writer is behind");
            }
        }));
    let resolver = resolver.clone();
    tokio::spawn(async move {
        // The last record handed over per DID, so a sweep only passes on what
        // changed. Cleared when it outgrows the resolver's own book.
        let mut handled: HashMap<String, ScidSourceRecord> = HashMap::new();
        let mut sweep = tokio::time::interval(sweep_interval);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sweep.tick().await;
        loop {
            let (records, swept) = tokio::select! {
                _ = shutdown.cancelled() => break,
                record = rx.recv() => match record {
                    Some(record) => (vec![record], false),
                    None => break,
                },
                _ = sweep.tick() => (resolver.scid_sources().records(), true),
            };
            // A sweep hands over everything: a record verified before a handle
            // named its DID was ignored then and is wanted now. The store only
            // marks itself dirty on a real change.
            let fresh: Vec<ScidSourceRecord> = records
                .into_iter()
                .filter(|r| swept || handled.get(&r.did) != Some(r))
                .collect();
            store.remember_scid_sources(&fresh);
            for record in fresh {
                handled.insert(record.did.clone(), record);
            }
            if handled.len() > ScidSourceBook::CAPACITY {
                handled.clear();
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::EgressPolicy;
    use crate::storecrypt::{self, Protection};
    use crate::types::{PushRegistration, WakeTriggerPolicy};
    use affinidi_did_resolver_cache_sdk::{
        config::DIDCacheConfigBuilder, network_resolvers::ScidVersion,
    };
    use std::path::Path;

    const CONTROLLER: &str = "did:scid:vh:1:QmController";
    const TRIGGER: &str = "did:scid:vh:1:QmTrigger";
    const STRANGER: &str = "did:scid:vh:1:QmStranger";

    fn record(did: &str, number: u32) -> ScidSourceRecord {
        ScidSourceRecord {
            did: did.to_string(),
            sources: vec!["example.com/alice".to_string()],
            version: Some(ScidVersion {
                number,
                id: format!("{number}-Qm"),
            }),
        }
    }

    async fn resolver() -> DIDCacheClient {
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver")
    }

    fn open(path: &Path) -> Store {
        Store::open(
            path.to_path_buf(),
            &EgressPolicy::default(),
            &Protection::encrypted(storecrypt::test_key(0x42)),
        )
        .expect("open store")
    }

    /// A durable store with one handle controlled by [`CONTROLLER`] (named
    /// with a `src`) whose allowlist holds [`TRIGGER`].
    fn store_with_handle(path: &Path) -> Store {
        let store = open(path);
        store
            .insert(
                "h1".into(),
                PushRegistration::Apns {
                    token: "ab".repeat(32),
                    topic: "org.openvtc.vta.agent".into(),
                    environment: None,
                },
                format!("{CONTROLLER}?src=example.com/alice"),
            )
            .unwrap();
        store.provision(
            "h1",
            CONTROLLER,
            WakeTriggerPolicy {
                allowed_triggers: vec![TRIGGER.into()],
            },
        );
        store
    }

    /// The regression: a floor the resolver verified before a restart is in
    /// force in the restarted gateway's resolver.
    #[tokio::test]
    async fn a_floor_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        {
            let store = store_with_handle(&path);
            let changed = store.remember_scid_sources(&[
                record(CONTROLLER, 7),
                record(TRIGGER, 3),
                record(STRANGER, 9),
            ]);
            assert_eq!(changed, 2, "only DIDs a handle names are kept");
            assert!(store.flush());
        }

        // The restart: a store reopened from disk and a resolver that has
        // verified nothing.
        let store = open(&path);
        let fresh = resolver().await;
        assert!(fresh.scid_sources().record(CONTROLLER).is_none());
        assert_eq!(seed(&store, &fresh).unwrap(), 2);
        let seeded = fresh.scid_sources().record(CONTROLLER).expect("seeded");
        assert_eq!(seeded.version.map(|v| v.number), Some(7));
        assert_eq!(seeded.sources, vec!["example.com/alice".to_string()]);
        assert_eq!(
            fresh
                .scid_sources()
                .record(TRIGGER)
                .and_then(|r| r.version)
                .map(|v| v.number),
            Some(3)
        );
        assert!(fresh.scid_sources().record(STRANGER).is_none());
    }

    #[tokio::test]
    async fn a_held_floor_is_never_lowered() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_with_handle(&dir.path().join("store.json"));
        assert_eq!(store.remember_scid_sources(&[record(CONTROLLER, 7)]), 1);
        assert_eq!(store.remember_scid_sources(&[record(CONTROLLER, 2)]), 0);
        let held = store.scid_sources();
        assert_eq!(held[0].version.as_ref().map(|v| v.number), Some(7));
    }

    #[tokio::test]
    async fn a_floor_goes_with_the_last_handle_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        {
            let store = store_with_handle(&path);
            store.remember_scid_sources(&[record(CONTROLLER, 7)]);
            store.remove("h1");
            store.flush();
            assert!(store.scid_sources().is_empty());
        }
        assert!(open(&path).scid_sources().is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_snapshot_does_not_start_on_an_empty_floor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        {
            let store = store_with_handle(&path);
            store.remember_scid_sources(&[record(CONTROLLER, 7)]);
            store.flush();
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(
            Store::open(
                path,
                &EgressPolicy::default(),
                &Protection::encrypted(storecrypt::test_key(0x42)),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn an_in_memory_store_keeps_no_floors() {
        let store = Store::new();
        assert_eq!(store.remember_scid_sources(&[record(CONTROLLER, 7)]), 0);
        assert!(store.scid_sources().is_empty());
    }

    #[tokio::test]
    async fn a_change_the_resolver_reports_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(store_with_handle(&dir.path().join("store.json")));
        let resolver = resolver().await;
        let shutdown = CancellationToken::new();
        let writer = persist(store.clone(), &resolver, shutdown.clone());

        assert!(
            resolver
                .scid_sources()
                .add_source(&format!("{CONTROLLER}?src=example.com/alice"))
        );
        assert!(
            resolver
                .scid_sources()
                .add_source(&format!("{STRANGER}?src=example.com/bob"))
        );

        let mut held = Vec::new();
        for _ in 0..50 {
            held = store.scid_sources();
            if !held.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].did, CONTROLLER);

        shutdown.cancel();
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn a_change_the_listener_missed_is_kept_by_the_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(store_with_handle(&dir.path().join("store.json")));
        let resolver = resolver().await;
        let shutdown = CancellationToken::new();
        let writer = persist_every(
            store.clone(),
            &resolver,
            shutdown.clone(),
            Duration::from_millis(20),
        );

        // Seeding raises the floor without notifying the listener — standing
        // in for a record the listener dropped.
        resolver.scid_sources().seed(&record(TRIGGER, 9));

        let mut held = Vec::new();
        for _ in 0..50 {
            held = store.scid_sources();
            if !held.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].version.as_ref().map(|v| v.number), Some(9));

        shutdown.cancel();
        writer.await.unwrap();
    }
}
