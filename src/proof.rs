//! Document-level authentication for `push/provision` and `push/wake`, on
//! every transport: a Data Integrity proof on the Trust Task document, or a
//! set of them, bound to the document's `issuer`.
//!
//! These are a service's own operational messages, not attestations, so the
//! proof is made with the issuer's **operational** key and carries
//! `proofPurpose: authentication` (VTI-KEY-106); `assertionMethod` is reserved
//! for attestation artefacts and is refused here. An `authentication` proof
//! carries no challenge, so what binds it to one delivery is the document's
//! recipient, time of issue and identifier — checked by the caller
//! ([`crate::intake`], VTI-KEY-107).
//!
//! The proof travels in the document, so it authenticates the same way
//! whichever transport carried it: the controller VTA (or trigger) signs the
//! Trust Task document, and the gateway authorises on the DID that proof
//! establishes. No transport's own claim about its sender — a DIDComm
//! envelope's `from`, an HTTP header — is an authorising identity; a document
//! whose only claim to a sender is its transport gets `proofRequired`.
//!
//! [`ProofVerifier::verify_issuer`] returns the proven issuer DID after checking,
//! in order:
//!
//! 1. the document carries a string `issuer` and a `proof`;
//! 2. the proof is of an accepted suite ([`ACCEPTED_SUITES`]: Ed25519 or
//!    ML-DSA over JCS) with `proofPurpose: authentication` (parsed as
//!    a [`ProofPurpose`]; any other purpose is refused);
//! 3. the DID part of `proof.verificationMethod` **is** the `issuer` (exact
//!    string equality, no normalisation);
//! 4. the issuer's DID document lists that verification method, the method's
//!    `controller` **is** the issuer, and the method is referenced (or
//!    embedded) under `authentication` — a key the DID lists only for key
//!    agreement or for attestations does not authenticate its messages;
//! 5. the signature verifies over the document with `proof` removed, against
//!    the key from step 4.
//!
//! A `proof` that is an array is a proof set (Trust Tasks SPEC §4.7.4): a
//! service whose DID lists an Ed25519 and an ML-DSA key sends one proof by
//! each. Every member must pass steps 2 to 5, over the document with the whole
//! `proof` removed; one that does not refuses the document. A set holds one to
//! [`MAX_PROOF_SET`] members, none of them chained to another
//! (`previousProof`). Its members do not sign one another, so a document that
//! arrives with a single proof may once have had two; the gateway publishes no
//! post-quantum posture of its own and accepts it.
//!
//! Steps 4 and 5 run through trust-tasks-proof's [`PurposeBound`]: the
//! gateway's [`IssuerKeys`] is a [`ProofPurposeResolver`], so the key is only
//! released for the relationship the proof declares.
//!
//! The resolver's cached DID document may be older than a key the issuer has
//! added, or given its role, since. So before a document is refused only because
//! the cached copy does not list a proof's method (step 4), the DID document is
//! fetched once more, past the cache, and every proof is checked against the new
//! one. Anyone can name a method that does not exist, so that happens at most
//! once an interval for one DID
//! ([`ResolverTuning::refresh_interval_secs`]), for all requests and transports
//! together, and a fetch that fails leaves the cached document in place. A
//! revoked or expired method, a bad signature or any other fault causes none.
//!
//! When the issuer's DID document cannot be fetched at the moment, the proof was
//! not checked: [`ProofError::Unavailable`], so that the caller tries again.
//!
//! Verification runs over the raw JSON body, not a typed round-trip, so it is
//! faithful to what the issuer signed, unknown members included.
//!
//! What the caller then does with the DID is authorisation, not this module's
//! concern: `push/provision` requires it to be the handle's controller VTA,
//! `push/wake` requires it to be on the handle's trigger allowlist.

use std::sync::Arc;
use std::time::Duration;

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof, ResolvedKey, VerifyOptions};
use affinidi_did_common::scid::{same_reference, strip_scid_src};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, errors::DIDCacheError};
use affinidi_encoding::{Codec, decode_multikey_checked};
use affinidi_secrets_resolver::secrets::KeyType;
use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use trust_tasks_proof::affinidi::{
    CachedDidResolver, ProofPurpose, ProofPurposeResolver, PurposeBound,
    is_verification_method_not_listed, verification_method_not_listed,
};

use crate::resolver::ResolverTuning;

/// The only proof purpose accepted on a `push/*` document: these are the
/// issuer's own operational messages, not attestations.
pub const PROOF_PURPOSE: ProofPurpose = ProofPurpose::Authentication;

/// The cryptosuites accepted on a `push/*` document.
pub const ACCEPTED_SUITES: [CryptoSuite; 4] = [
    CryptoSuite::EddsaJcs2022,
    CryptoSuite::MlDsa44Jcs2024,
    CryptoSuite::MlDsa65Jcs2024,
    CryptoSuite::MlDsa87Jcs2024,
];

/// The most members a proof set may have. A service signs with one key per
/// algorithm; each member costs the gateway a signature check.
pub const MAX_PROOF_SET: usize = 4;

/// Documents by issuers the gateway does not know that are verified at once,
/// on all transports together. Most of the messaging service's handlers stay
/// free for issuers it does know.
pub const MAX_UNKNOWN_ISSUERS: usize = 16;

/// Why a document's proof did not establish its issuer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProofError {
    /// The document carries no `proof` member at all.
    #[error("document carries no proof")]
    Missing,
    /// A proof is present but does not establish the issuer.
    #[error("{0}")]
    Invalid(String),
    /// The issuer's DID document could not be fetched now, so the proof was not
    /// checked. Says nothing about the proof or the DID: try again later.
    #[error("the issuer's DID document could not be fetched at the moment")]
    Unavailable,
}

fn invalid(reason: impl Into<String>) -> ProofError {
    ProofError::Invalid(reason.into())
}

/// Why one proof was refused.
#[derive(Debug)]
pub(crate) struct Refusal {
    error: ProofError,
    /// All that is wrong is that the DID document does not list the proof's
    /// method for its purpose: a newer document may.
    not_listed: bool,
}

impl From<ProofError> for Refusal {
    fn from(error: ProofError) -> Self {
        Self {
            error,
            not_listed: false,
        }
    }
}

fn not_listed(reason: impl Into<String>) -> Refusal {
    Refusal {
        error: invalid(reason),
        not_listed: true,
    }
}

/// Resolves the DID documents a proof names and verifies the proof against
/// them. Cheap to clone; share one per process: its clones share the limit on
/// how often one DID's document is fetched again.
#[derive(Clone)]
pub struct ProofVerifier {
    keys: IssuerKeys,
    /// One permit per document by an issuer the gateway does not know.
    unknown: Arc<Semaphore>,
}

/// Leave to verify one document ([`ProofVerifier::look_up_for`]).
pub struct LookUp(#[allow(dead_code)] Option<OwnedSemaphorePermit>);

impl ProofVerifier {
    /// Wrap a configured DID resolver. It should be built with the gateway's
    /// host policy (see [`crate::resolver`]), since the DIDs it resolves are
    /// chosen by whoever sends the gateway a document.
    ///
    /// Documents are fetched again as [`ResolverTuning::default`] says; see
    /// [`Self::with_tuning`].
    pub fn new(client: Arc<DIDCacheClient>) -> Self {
        Self::with_tuning(client, &ResolverTuning::default())
    }

    /// [`Self::new`], with `tuning` for fetching a document again past the
    /// cache: how often for one DID, for how long, and from which hosts.
    pub fn with_tuning(client: Arc<DIDCacheClient>, tuning: &ResolverTuning) -> Self {
        let again = CachedDidResolver::new(client.clone())
            .with_timeout(Duration::from_millis(tuning.network_timeout_ms.into()))
            .allow_private_hosts(tuning.allow_private_did_hosts)
            .with_refresh(Duration::from_secs(tuning.refresh_interval_secs.into()));
        Self {
            keys: IssuerKeys { client, again },
            unknown: Arc::new(Semaphore::new(MAX_UNKNOWN_ISSUERS)),
        }
    }

    /// The permit to hold while `raw` is verified, or `None` when too many
    /// documents by unknown issuers are. One whose issuer is `known`, or whose
    /// DID carries its keys, needs none.
    pub fn look_up_for(&self, raw: &Value, known: impl Fn(&str) -> bool) -> Option<LookUp> {
        let issuer = raw.get("issuer").and_then(Value::as_str);
        let free = !Self::has_proof(raw)
            || issuer.is_none_or(|i| {
                i.starts_with("did:key:") || i.starts_with("did:peer:") || known(i)
            });
        if free {
            return Some(LookUp(None));
        }
        let permit = Arc::clone(&self.unknown).try_acquire_owned().ok()?;
        Some(LookUp(Some(permit)))
    }

    /// Whether `raw` carries a `proof` member.
    pub fn has_proof(raw: &Value) -> bool {
        raw.get("proof").is_some_and(|p| !p.is_null())
    }

    /// Verify `raw`'s Data Integrity proof, or every member of its proof set,
    /// and return the issuer DID it proves.
    /// See the module docs for the checks, in order.
    pub async fn verify_issuer(&self, raw: &Value) -> Result<String, ProofError> {
        let proof_value = match raw.get("proof") {
            None | Some(Value::Null) => return Err(ProofError::Missing),
            Some(p) => p,
        };
        let issuer = raw
            .get("issuer")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("document carries a proof but no issuer to bind it to"))?;

        let members = match proof_value {
            Value::Array(members) => members.as_slice(),
            single => std::slice::from_ref(single),
        };
        if members.is_empty() || members.len() > MAX_PROOF_SET {
            return Err(invalid(format!(
                "a proof set must have one to {MAX_PROOF_SET} members"
            )));
        }

        let mut unsigned = raw.clone();
        if let Some(obj) = unsigned.as_object_mut() {
            obj.remove("proof");
        }
        if let Err(refused) = self.verify_members(members, issuer, &unsigned).await {
            // Every member's method is the issuer's (step 3).
            if !refused.not_listed || !self.keys.refresh(issuer).await {
                return Err(refused.error);
            }
            // All of them again: the new document may have dropped a key that
            // another member was just verified with.
            self.verify_members(members, issuer, &unsigned)
                .await
                .map_err(|refused| refused.error)?;
        }
        // The issuer's identity: a did:scid issuer may present its DID with a
        // `?src=` locator so the gateway can resolve it, but it is known by
        // the bare DID (VTI-KEY-160).
        Ok(strip_scid_src(issuer).into_owned())
    }
}

impl ProofVerifier {
    /// Every proof of the document. A fault that a newer DID document cannot
    /// mend is reported before one it may.
    async fn verify_members(
        &self,
        members: &[Value],
        issuer: &str,
        unsigned: &Value,
    ) -> Result<(), Refusal> {
        let mut unlisted = None;
        for member in members {
            match self.verify_member(member, issuer, unsigned).await {
                Ok(()) => {}
                Err(refused) if refused.not_listed => {
                    unlisted.get_or_insert(refused);
                }
                Err(refused) => return Err(refused),
            }
        }
        unlisted.map_or(Ok(()), Err)
    }

    /// Steps 2 to 5 for one proof of `issuer`'s over `unsigned`, the document
    /// without its `proof`.
    async fn verify_member(
        &self,
        member: &Value,
        issuer: &str,
        unsigned: &Value,
    ) -> Result<(), Refusal> {
        if member.get("previousProof").is_some_and(|p| !p.is_null()) {
            return Err(invalid("a proof may not be chained to another").into());
        }
        let proof: DataIntegrityProof = serde_json::from_value(member.clone())
            .map_err(|_| invalid("proof is not a Data Integrity proof"))?;
        if !ACCEPTED_SUITES.contains(&proof.cryptosuite) {
            return Err(invalid(
                "proof cryptosuite must be eddsa-jcs-2022 or an mldsa*-jcs-2024 suite",
            )
            .into());
        }
        match ProofPurpose::parse(&proof.proof_purpose) {
            Ok(PROOF_PURPOSE) => {}
            _ => return Err(invalid("proof purpose must be authentication").into()),
        }

        let vm = proof.verification_method.as_str();
        let (vm_did, fragment) = vm
            .split_once('#')
            .ok_or_else(|| invalid("proof verificationMethod is not a DID URL with a fragment"))?;
        // Exact (Trust Tasks SPEC §4.8): a did:scid producer writes its issuer
        // and its method in the same form (VTI-KEY-163).
        if vm_did != issuer || fragment.is_empty() {
            return Err(invalid(
                "proof verificationMethod is not controlled by the document issuer",
            )
            .into());
        }

        proof
            .verify(
                unsigned,
                &PurposeBound::new(&self.keys, PROOF_PURPOSE),
                VerifyOptions::new().with_allowed_suites(ACCEPTED_SUITES.to_vec()),
            )
            .await
            .map_err(|e| {
                tracing::debug!(error = %e, issuer, "push/* proof failed to verify");
                let marked = is_verification_method_not_listed(&e);
                match e {
                    DataIntegrityError::Resolver(reason) if marked => not_listed(unmarked(&reason)),
                    // The key lookup's own reason says what was wrong with the
                    // issuer's key; anything else is the signature.
                    DataIntegrityError::Resolver(reason)
                        if reason == ProofError::Unavailable.to_string() =>
                    {
                        ProofError::Unavailable.into()
                    }
                    DataIntegrityError::Resolver(reason) => invalid(reason).into(),
                    _ => invalid("proof signature does not verify").into(),
                }
            })?;
        Ok(())
    }
}

/// The reason in a [`verification_method_not_listed`] error, without the marker
/// trust-tasks-proof puts before it.
fn unmarked(reason: &str) -> &str {
    match verification_method_not_listed("") {
        DataIntegrityError::Resolver(marker) => reason.strip_prefix(&marker).unwrap_or(reason),
        _ => reason,
    }
}

/// Whether a failed resolution is an answer about the DID: it is malformed,
/// deactivated, of an unsupported method or does not verify, or its host says
/// that there is no such document (404, 410). Anything else, a kind of error
/// not known here included, is about reaching it.
///
/// With a resolver service (`GATEWAY_DID_RESOLVER_URL`), every error of that
/// service is a `TransportError`, whatever it says about the DID, so none is
/// taken for an answer here.
fn says_did_is_unusable(e: &DIDCacheError) -> bool {
    match e {
        DIDCacheError::NetworkFetch(fetch) => matches!(fetch.status, Some(404 | 410)),
        DIDCacheError::DIDError(_)
        | DIDCacheError::Deactivated(_)
        | DIDCacheError::UnsupportedMethod(_)
        | DIDCacheError::ParsingError(_) => true,
        _ => false,
    }
}

/// The gateway's [`ProofPurposeResolver`]: releases a verification method's
/// key only when the issuer's DID document authorises it for the proof's
/// purpose, and only while the method is neither revoked nor expired.
#[derive(Clone)]
pub struct IssuerKeys {
    client: Arc<DIDCacheClient>,
    /// Over the same client: fetches a document again, and holds the limit.
    again: CachedDidResolver,
}

#[async_trait]
impl ProofPurposeResolver for IssuerKeys {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        let refuse = |e: ProofError| DataIntegrityError::Resolver(e.to_string());
        let (did, _) = vm
            .split_once('#')
            .ok_or_else(|| refuse(invalid("verificationMethod is not a DID URL")))?;
        let resolved = self.client.resolve(did).await.map_err(|e| {
            // The DID's host may have written part of it: one line, and not long.
            let error: String = e.to_string().chars().take(300).collect();
            tracing::debug!(?error, did, "could not resolve the proof issuer");
            refuse(if says_did_is_unusable(&e) {
                invalid("could not resolve the proof issuer's DID document")
            } else {
                ProofError::Unavailable
            })
        })?;
        let doc = serde_json::to_value(&resolved.doc)
            .map_err(|_| refuse(invalid("issuer DID document did not serialise")))?;
        check_document_size(&doc).map_err(refuse)?;
        key_for_purpose_in(&doc, did, vm, purpose, chrono::Utc::now()).map_err(|refused| {
            // A document that was just fetched is not behind.
            if refused.not_listed && resolved.cache_hit {
                verification_method_not_listed(refused.error)
            } else {
                refuse(refused.error)
            }
        })
    }

    async fn refresh(&self, did: &str) -> bool {
        let found = self.again.refresh(did).await;
        tracing::debug!(
            issuer = did,
            found,
            "a push/* proof names a method the cached DID document does not list"
        );
        found
    }
}

/// Largest issuer DID document the verifier will walk. A `push/*` caller's
/// document names a handful of keys and services; anything this size is not
/// one, and walking it costs the gateway for a document the sender chose.
pub const MAX_DID_DOCUMENT_BYTES: usize = 64 * 1024;

/// Refuse a resolved DID document larger than [`MAX_DID_DOCUMENT_BYTES`].
///
/// This bounds what verification processes after resolution. The download
/// itself is bounded by the resolver's network timeout; the resolver exposes
/// no response-size limit of its own.
pub(crate) fn check_document_size(doc: &Value) -> Result<(), ProofError> {
    let size = serde_json::to_vec(doc)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if size > MAX_DID_DOCUMENT_BYTES {
        return Err(invalid("issuer DID document is too large"));
    }
    Ok(())
}

/// Step 4 over an already-resolved DID document (split out for testing).
#[cfg(test)]
pub(crate) fn authentication_key_in(
    doc: &Value,
    issuer: &str,
    vm: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ResolvedKey, ProofError> {
    key_for_purpose_in(doc, issuer, vm, PROOF_PURPOSE, now).map_err(|refused| refused.error)
}

/// Step 4 for any signing `purpose`: the relationship the purpose names is the
/// DID-document property the method must be listed (or embedded) under.
pub(crate) fn key_for_purpose_in(
    doc: &Value,
    issuer: &str,
    vm: &str,
    purpose: ProofPurpose,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<ResolvedKey, Refusal> {
    let relationship = purpose.as_str();
    // A did:scid issuer's document lists itself, and its keys, under the bare
    // DID, while `issuer` and `vm` may carry the `?src=` locator it was
    // resolved through; they are compared by DID (VTI-KEY-163).
    if !doc
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| same_reference(id, issuer))
    {
        return Err(invalid("resolved DID document is not the issuer's").into());
    }
    let same_vm = |id: &str| same_reference(&absolute(issuer, id), vm);

    let method = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            // An `authentication` entry may embed its method rather than
            // reference one from `verificationMethod`.
            doc.get(relationship)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|e| e.is_object()),
        )
        .find(|m| m.get("id").and_then(Value::as_str).is_some_and(same_vm))
        .ok_or_else(|| {
            not_listed("issuer DID document does not list the proof's verificationMethod")
        })?;

    if !method
        .get("controller")
        .and_then(Value::as_str)
        .is_some_and(|controller| same_reference(controller, issuer))
    {
        return Err(
            invalid("the proof's verificationMethod is not controlled by the issuer").into(),
        );
    }

    // A revoked method signs nothing, whenever it was revoked; an expired one
    // signs nothing once `expires` has passed. A value that does not parse is
    // treated as the restrictive reading.
    if method.get("revoked").is_some_and(|v| !v.is_null()) {
        return Err(invalid("the proof's verificationMethod is revoked").into());
    }
    if let Some(expires) = method.get("expires").filter(|v| !v.is_null()) {
        let still_valid = expires
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .is_some_and(|t| t > now);
        if !still_valid {
            return Err(invalid("the proof's verificationMethod has expired").into());
        }
    }

    let is_listed = doc
        .get(relationship)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|entry| match entry {
            Value::String(r) => same_vm(r),
            Value::Object(o) => o.get("id").and_then(Value::as_str).is_some_and(same_vm),
            _ => false,
        });
    if !is_listed {
        return Err(not_listed(format!(
            "the proof's verificationMethod is not an {relationship} method of the issuer"
        )));
    }

    let multibase = method
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("verificationMethod carries no publicKeyMultibase"))?;
    // Checks the length of the key against the type it names.
    let (codec, key) = decode_multikey_checked(multibase)
        .map_err(|_| invalid("verificationMethod key is not a Multikey"))?;
    let key_type = match codec {
        Codec::Ed25519Pub => KeyType::Ed25519,
        Codec::MlDsa44Pub => KeyType::MlDsa44,
        Codec::MlDsa65Pub => KeyType::MlDsa65,
        Codec::MlDsa87Pub => KeyType::MlDsa87,
        _ => {
            return Err(invalid("verificationMethod key is not an Ed25519 or ML-DSA key").into());
        }
    };
    Ok(ResolvedKey::new(key_type, key))
}

/// Resolve a possibly-relative DID URL (`#key-0`) against `did`.
fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:scid:vta.example";
    const KEY_MB: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn doc(vm: Value, relationship: Value) -> Value {
        json!({ "id": DID, "verificationMethod": [vm], "authentication": relationship })
    }

    fn vm(controller: &str) -> Value {
        json!({ "id": format!("{DID}#key-0"), "type": "Multikey",
                "controller": controller, "publicKeyMultibase": KEY_MB })
    }

    #[test]
    fn accepts_an_authentication_method_controlled_by_the_issuer() {
        let d = doc(vm(DID), json!([format!("{DID}#key-0")]));
        assert!(
            authentication_key_in(&d, DID, &format!("{DID}#key-0"), chrono::Utc::now()).is_ok()
        );
        // Relative references resolve against the issuer.
        let d = doc(vm(DID), json!(["#key-0"]));
        assert!(
            authentication_key_in(&d, DID, &format!("{DID}#key-0"), chrono::Utc::now()).is_ok()
        );
    }

    /// A did:scid issuer's document is its own: the id and keys are under the
    /// bare DID, while the issuer and the proof's method may carry the `?src=`
    /// locator they were resolved through.
    #[test]
    fn accepts_a_did_scid_issuer_with_or_without_its_locator() {
        let bare = "did:scid:vh:1:QmScid";
        let d = json!({
            "id": bare,
            "verificationMethod": [{ "id": format!("{bare}#key-0"), "type": "Multikey",
                "controller": bare, "publicKeyMultibase": KEY_MB }],
            "authentication": [format!("{bare}#key-0")],
        });
        for issuer in [bare, "did:scid:vh:1:QmScid?src=vta.example"] {
            let vm = format!("{issuer}#key-0");
            assert!(
                authentication_key_in(&d, issuer, &vm, chrono::Utc::now()).is_ok(),
                "{issuer}"
            );
        }
    }

    /// The did:webvh document that verifies a did:scid is not the did:scid's:
    /// a resolver that returned it has not resolved the issuer.
    #[test]
    fn refuses_a_did_scid_issuer_whose_document_is_the_did_webvh() {
        let d = doc(vm(DID), json!([format!("{DID}#key-0")]));
        let issuer = "did:scid:vh:1:scid?src=vta.example";
        assert!(
            authentication_key_in(&d, issuer, &format!("{issuer}#key-0"), chrono::Utc::now())
                .is_err()
        );
    }

    #[test]
    fn refuses_a_method_controlled_by_someone_else() {
        let d = doc(vm("did:key:zOther"), json!([format!("{DID}#key-0")]));
        assert!(matches!(
            authentication_key_in(&d, DID, &format!("{DID}#key-0"), chrono::Utc::now()),
            Err(ProofError::Invalid(r)) if r.contains("not controlled")
        ));
    }

    #[test]
    fn refuses_a_method_listed_only_for_attestation() {
        // An attestation key does not authenticate the issuer's messages.
        let d = json!({ "id": DID, "verificationMethod": [vm(DID)],
                        "assertionMethod": [format!("{DID}#key-0")] });
        assert!(matches!(
            authentication_key_in(&d, DID, &format!("{DID}#key-0"), chrono::Utc::now()),
            Err(ProofError::Invalid(r)) if r.contains("authentication method")
        ));
    }

    #[test]
    fn refuses_a_document_for_another_did() {
        let mut d = doc(vm(DID), json!([format!("{DID}#key-0")]));
        d["id"] = json!("did:webvh:scid:elsewhere.example");
        assert!(
            authentication_key_in(&d, DID, &format!("{DID}#key-0"), chrono::Utc::now()).is_err()
        );
    }

    #[test]
    fn refuses_a_revoked_or_expired_method() {
        let now = chrono::Utc::now();
        let vm_id = format!("{DID}#key-0");
        let with = |k: &str, v: Value| {
            let mut m = vm(DID);
            m[k] = v;
            doc(m, json!([vm_id.clone()]))
        };
        let revoked = with("revoked", json!("2026-01-01T00:00:00Z"));
        assert!(matches!(authentication_key_in(&revoked, DID, &vm_id, now),
            Err(ProofError::Invalid(r)) if r.contains("revoked")));
        let expired = with(
            "expires",
            json!((now - chrono::TimeDelta::seconds(1)).to_rfc3339()),
        );
        assert!(matches!(authentication_key_in(&expired, DID, &vm_id, now),
            Err(ProofError::Invalid(r)) if r.contains("expired")));
        let garbled = with("expires", json!("not a time"));
        assert!(authentication_key_in(&garbled, DID, &vm_id, now).is_err());
        let current = with(
            "expires",
            json!((now + chrono::TimeDelta::days(1)).to_rfc3339()),
        );
        assert!(authentication_key_in(&current, DID, &vm_id, now).is_ok());
    }

    #[test]
    fn refuses_an_oversized_document() {
        let small = doc(vm(DID), json!([format!("{DID}#key-0")]));
        assert!(check_document_size(&small).is_ok());
        let mut big = small.clone();
        big["service"] = json!(["x".repeat(MAX_DID_DOCUMENT_BYTES)]);
        assert!(check_document_size(&big).is_err());
    }

    #[test]
    fn refuses_an_unlisted_method() {
        let d = doc(vm(DID), json!([format!("{DID}#key-0")]));
        assert!(
            authentication_key_in(&d, DID, &format!("{DID}#key-9"), chrono::Utc::now()).is_err()
        );
    }
}
