//! `push/provision` and `push/wake` are authorised on the issuer a document's
//! Data Integrity proof establishes — never on a transport's claim about its
//! sender — and identically on every transport the gateway serves.
//!
//! Most tests drive [`intake::receive`] directly: it is everything a transport
//! adapter does after unpacking (the DIDComm handler passes the envelope's
//! `from` as the transport sender). The `every_transport` tests run the same
//! documents through every adapter — TSP's handoff (the binding envelope, with
//! the authenticated sender VID), DIDComm's handoff and `POST /trust-tasks` —
//! and expect the same answers. Parties are `did:key`s, which resolve offline.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_did_common::DID;
use affinidi_did_resolver_cache_sdk::{
    AsyncResolver, DIDCacheClient, MethodName, Resolution, ResolverError,
    config::DIDCacheConfigBuilder, errors::NetworkFetchError,
};
use affinidi_secrets_resolver::secrets::Secret;
use ed25519_dalek::SigningKey;
use rand::Rng;
use serde_json::{Value, json};

use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use tower::ServiceExt;

use vti_push_gateway::api::{AppState, router};
use vti_push_gateway::controllers::ControllerPolicy;
use vti_push_gateway::egress::EgressPolicy;
use vti_push_gateway::intake;
use vti_push_gateway::limits::Limits;
use vti_push_gateway::proof::{ProofError, ProofVerifier};
use vti_push_gateway::resolver::ResolverTuning;
use vti_push_gateway::sender::{EchoSender, PushSender};
use vti_push_gateway::store::Store;
use vti_push_gateway::tsp;

const PUSH_REGISTER: &str = "https://trusttasks.org/spec/push/register/0.2";
const PUSH_PROVISION: &str = "https://trusttasks.org/spec/push/provision/0.2";
const PUSH_WAKE: &str = "https://trusttasks.org/spec/push/wake/0.2";
const GATEWAY_DID: &str = "did:webvh:scid:gateway.example";

/// An Ed25519 party with a `did:key` identity and the secret that signs as it.
struct Party {
    did: String,
    secret: Secret,
}

impl Party {
    fn new() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let vk = SigningKey::from_bytes(&seed).verifying_key();
        let mut bytes = vec![0xed, 0x01];
        bytes.extend_from_slice(vk.as_bytes());
        let mb = format!("z{}", bs58::encode(bytes).into_string());
        let did = format!("did:key:{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&seed));
        assert_eq!(
            secret.get_public_bytes(),
            vk.as_bytes(),
            "helper key mismatch"
        );
        Self { did, secret }
    }

    /// Sign `doc` as this party with its operational key, the way a service
    /// signs its own messages: `eddsa-jcs-2022`, `proofPurpose: authentication`.
    async fn sign(&self, mut doc: Value) -> Value {
        doc.as_object_mut().unwrap().remove("proof");
        let proof = DataIntegrityProof::sign(
            &doc,
            &self.secret,
            SignOptions::new().with_proof_purpose("authentication"),
        )
        .await
        .expect("signs");
        doc["proof"] = serde_json::to_value(&proof).unwrap();
        doc
    }
}

async fn test_state() -> AppState {
    let senders: Vec<Box<dyn PushSender>> = vec![Box::new(EchoSender)];
    let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("resolver");
    AppState {
        store: Arc::new(Store::new()),
        senders: Arc::new(senders),
        gateway_addr: "https://gw.test".into(),
        metrics: Arc::new(vti_push_gateway::metrics::Metrics::default()),
        egress: Arc::new(EgressPolicy::default()),
        limits: Arc::new(Limits::permissive()),
        replay: Arc::new(vti_push_gateway::replay::ReplayRecord::default()),
        // These suites mint a fresh controller per test; the allowlist has
        // its own tests.
        controllers: Arc::new(vti_push_gateway::controllers::ControllerPolicy::Open),
        proofs: ProofVerifier::new(Arc::new(client)),
        gateway_did: Some(GATEWAY_DID.into()),
        tsp_relationships: None,
    }
}

fn doc(type_uri: &str, issuer: Option<&str>, payload: Value) -> Value {
    let mut d = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": chrono::Utc::now().to_rfc3339(),
        "recipient": GATEWAY_DID,
        "payload": payload,
    });
    if let Some(i) = issuer {
        d["issuer"] = json!(i);
    }
    d
}

fn is_success(doc: &Value) -> bool {
    doc["type"]
        .as_str()
        .is_some_and(|t| t.ends_with("#response"))
}

fn error_code(doc: &Value) -> String {
    doc["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// Hand `body` to the intake as a transport would, with `from` as the
/// transport's claim about its sender (a DIDComm envelope's `from`).
async fn send(st: &AppState, from: Option<&str>, body: &Value) -> Value {
    intake::receive(st, from, body).await.expect("a response")
}

/// The transports the gateway serves.
#[derive(Debug, Clone, Copy)]
enum Transport {
    /// The TSP adapter's handoff: the unpacked payload — the document in the
    /// TSP binding envelope — with the authenticated sender VID.
    Tsp,
    /// The DIDComm adapter's handoff: the unpacked body, with the envelope's
    /// `from` as the transport sender.
    Didcomm,
    /// `POST /trust-tasks` through the real HTTP router.
    Https,
}

const TRANSPORTS: [Transport; 3] = [Transport::Tsp, Transport::Didcomm, Transport::Https];

/// The transports that make a claim about their sender.
const SENDER_CLAIMING: [Transport; 2] = [Transport::Tsp, Transport::Didcomm];

async fn send_via(st: &AppState, t: Transport, from: &str, body: &Value) -> Value {
    match t {
        Transport::Tsp => {
            let reply = tsp::receive(st, from, &tsp::wrap_envelope(body))
                .await
                .expect("a TSP reply");
            let envelope: Value = serde_json::from_slice(&reply).unwrap();
            assert_eq!(
                envelope["type"],
                tsp::ENVELOPE_TYPE,
                "{t:?}: reply envelope"
            );
            envelope["document"].clone()
        }
        Transport::Didcomm => send(st, Some(from), body).await,
        Transport::Https => {
            let req = Request::builder()
                .method("POST")
                .uri("/trust-tasks")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap();
            let resp = router(st.clone()).oneshot(req).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::OK, "{t:?}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        }
    }
}

/// Register a handle controlled by `controller` over DIDComm (anonymously).
async fn register(st: &AppState, controller: &str) -> String {
    let reg = doc(
        PUSH_REGISTER,
        None,
        json!({
            "registration": { "platform": "apns", "token": "a1".repeat(32), "topic": "org.openvtc.app" },
            "controllerVtaDid": controller,
        }),
    );
    let resp = send(st, None, &reg).await;
    assert!(is_success(&resp), "register: {resp}");
    resp["payload"]["wakeHandle"]["handle"]
        .as_str()
        .unwrap()
        .to_string()
}

fn provision_doc(issuer: &str, handle: &str, trigger: &str) -> Value {
    doc(
        PUSH_PROVISION,
        Some(issuer),
        json!({ "handle": handle, "policy": { "allowedTriggers": [trigger] } }),
    )
}

fn wake_doc(issuer: &str, handle: &str) -> Value {
    doc(
        PUSH_WAKE,
        Some(issuer),
        json!({ "handle": handle, "v": 1, "mediator": "did:web:m.example", "urgency": "interactive" }),
    )
}

#[tokio::test]
async fn signed_provision_and_wake_succeed() {
    let st = test_state().await;
    let vta = Party::new();
    let trigger = Party::new();
    let handle = register(&st, &vta.did).await;

    let prov = vta
        .sign(provision_doc(&vta.did, &handle, &trigger.did))
        .await;
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert!(is_success(&resp), "controller provision: {resp}");

    let wake = trigger.sign(wake_doc(&trigger.did, &handle)).await;
    let resp = send(&st, Some(&trigger.did), &wake).await;
    assert!(is_success(&resp), "allowlisted wake: {resp}");
    assert_eq!(resp["payload"]["status"], "delivered");
}

/// A proof is what authenticates, so an anoncrypt (sender-less) envelope
/// carrying a valid proof is accepted.
#[tokio::test]
async fn a_valid_proof_needs_no_envelope_sender() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
    let resp = send(&st, None, &prov).await;
    assert!(is_success(&resp), "{resp}");
}

/// The envelope naming the controller is not enough: without a proof the
/// document is anonymous and provision/wake are refused.
#[tokio::test]
async fn envelope_sender_alone_does_not_authorise() {
    let st = test_state().await;
    let vta = Party::new();
    let attacker = Party::new();
    let handle = register(&st, &vta.did).await;

    let prov = provision_doc(&vta.did, &handle, &attacker.did);
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert!(!is_success(&resp), "{resp}");
    assert_eq!(error_code(&resp), "proofRequired", "{resp}");

    let wake = wake_doc(&vta.did, &handle);
    let resp = send(&st, Some(&vta.did), &wake).await;
    assert_eq!(error_code(&resp), "proofRequired", "{resp}");

    // The allowlist was not touched: the attacker still cannot wake it, even
    // with a proof of its own.
    let wake = attacker.sign(wake_doc(&attacker.did, &handle)).await;
    let resp = send(&st, Some(&attacker.did), &wake).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
}

/// Claiming the controller as `issuer` while signing with another key fails the
/// issuer binding.
#[tokio::test]
async fn proof_by_another_key_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let attacker = Party::new();
    let handle = register(&st, &vta.did).await;

    let prov = attacker
        .sign(provision_doc(&vta.did, &handle, &attacker.did))
        .await;
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert_eq!(error_code(&resp), "proofInvalid", "{resp}");
}

/// A genuine proof whose document was edited afterwards does not verify.
#[tokio::test]
async fn tampered_document_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let attacker = Party::new();
    let handle = register(&st, &vta.did).await;

    let mut prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
    prov["payload"]["policy"]["allowedTriggers"] = json!([attacker.did]);
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert_eq!(error_code(&resp), "proofInvalid", "{resp}");
}

/// A self-signed document by a party that is not the controller is refused by
/// the controller check, as over HTTPS.
#[tokio::test]
async fn non_controller_with_a_valid_proof_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let attacker = Party::new();
    let handle = register(&st, &vta.did).await;

    let prov = attacker
        .sign(provision_doc(&attacker.did, &handle, &attacker.did))
        .await;
    let resp = send(&st, Some(&attacker.did), &prov).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
}

/// When the transport names a sender — a DIDComm envelope's `from`, a TSP
/// sender VID — it must be the proven issuer. Either way it is a claim, even
/// when the transport authenticated it.
#[tokio::test]
async fn a_transport_sender_contradicting_the_proof_is_refused() {
    for t in SENDER_CLAIMING {
        let st = test_state().await;
        let vta = Party::new();
        let other = Party::new();
        let handle = register(&st, &vta.did).await;

        let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
        let resp = send_via(&st, t, &other.did, &prov).await;
        assert!(!is_success(&resp), "{t:?}: {resp}");
        assert_eq!(error_code(&resp), "identityMismatch", "{t:?}: {resp}");
        // And the refusal changed nothing: the proven issuer's own delivery
        // of the same document still goes through.
        let resp = send_via(&st, t, &vta.did, &prov).await;
        assert!(is_success(&resp), "{t:?}: {resp}");
    }
}

/// A signed document addressed to another gateway is refused.
#[tokio::test]
async fn document_for_another_recipient_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;

    let mut prov = provision_doc(&vta.did, &handle, &vta.did);
    prov["recipient"] = json!("did:webvh:scid:other-gateway.example");
    let prov = vta.sign(prov).await;
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert_eq!(error_code(&resp), "wrongRecipient", "{resp}");
}

/// An `assertionMethod` proof is an attestation, not a message signature: it is
/// refused even though it verifies (VTI-KEY-106).
#[tokio::test]
async fn assertion_method_proof_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;

    let mut prov = provision_doc(&vta.did, &handle, &vta.did);
    let proof = DataIntegrityProof::sign(
        &prov,
        &vta.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    prov["proof"] = serde_json::to_value(&proof).unwrap();
    let resp = send(&st, Some(&vta.did), &prov).await;
    assert_eq!(error_code(&resp), "proofInvalid", "{resp}");
}

/// An issuer whose DID document lists an Ed25519 and an ML-DSA-65 key, with the
/// state of a gateway that has resolved it.
async fn hybrid_party() -> (AppState, String, Secret, Secret) {
    const DID: &str = "did:webvh:scid:hybrid-vta.example";
    let secrets = [
        ("key-1", Secret::generate_ed25519(None, Some(&[21; 32]))),
        ("key-2", Secret::generate_ml_dsa_65(None, Some(&[22; 32]))),
    ]
    .map(|(name, mut secret)| {
        secret.id = format!("{DID}#{name}");
        secret
    });
    let methods: Vec<Value> = secrets
        .iter()
        .map(|s| {
            json!({ "id": s.id, "type": "Multikey", "controller": DID,
                    "publicKeyMultibase": s.get_public_keymultibase().unwrap() })
        })
        .collect();
    let document = json!({ "id": DID, "verificationMethod": methods,
        "authentication": [secrets[0].id, secrets[1].id] });
    let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("resolver");
    client
        .add_did_document(DID, serde_json::from_value(document).unwrap())
        .await;
    let mut st = test_state().await;
    st.proofs = ProofVerifier::new(Arc::new(client));
    let [ed25519, ml_dsa] = secrets;
    (st, DID.into(), ed25519, ml_dsa)
}

/// `doc` with a proof by each of `keys`, as a set.
async fn sign_set(mut doc: Value, keys: &[&Secret]) -> Value {
    let mut proofs = Vec::new();
    for key in keys {
        let options = SignOptions::new().with_proof_purpose("authentication");
        let proof = DataIntegrityProof::sign(&doc, *key, options).await.unwrap();
        proofs.push(serde_json::to_value(&proof).unwrap());
    }
    doc["proof"] = json!(proofs);
    doc
}

/// A service with an Ed25519 and an ML-DSA key signs with both. The set
/// provisions a handle, and so does either proof alone.
#[tokio::test]
async fn a_proof_set_by_the_issuers_own_keys_is_accepted() {
    let (st, did, ed25519, ml_dsa) = hybrid_party().await;
    let handle = register(&st, &did).await;
    for keys in [
        vec![&ed25519, &ml_dsa],
        vec![&ml_dsa, &ed25519],
        vec![&ed25519],
        vec![&ml_dsa],
    ] {
        let prov = sign_set(provision_doc(&did, &handle, &did), &keys).await;
        let resp = send(&st, Some(&did), &prov).await;
        assert!(is_success(&resp), "{} member(s): {resp}", keys.len());
    }
    let mut single = sign_set(provision_doc(&did, &handle, &did), &[&ml_dsa]).await;
    single["proof"] = single["proof"][0].clone();
    let resp = send(&st, Some(&did), &single).await;
    assert!(is_success(&resp), "not in an array: {resp}");
}

/// One member that does not hold refuses the document, wherever it stands.
#[tokio::test]
async fn a_proof_set_is_refused_for_any_member_that_does_not_hold() {
    let (st, did, ed25519, ml_dsa) = hybrid_party().await;
    let handle = register(&st, &did).await;
    let prov = provision_doc(&did, &handle, &did);
    let good = sign_set(prov.clone(), &[&ed25519, &ml_dsa]).await;
    let (first, second) = (good["proof"][0].clone(), good["proof"][1].clone());

    let stranger = Party::new();
    let foreign = stranger.sign(prov.clone()).await["proof"].clone();
    let mut other_document = prov.clone();
    other_document["payload"]["policy"] = json!({ "allowedTriggers": [] });
    let stale = sign_set(other_document, &[&ml_dsa]).await["proof"][0].clone();
    let attestation = {
        let options = SignOptions::new().with_proof_purpose("assertionMethod");
        let proof = DataIntegrityProof::sign(&prov, &ml_dsa, options).await;
        serde_json::to_value(proof.unwrap()).unwrap()
    };
    let mut chained = second.clone();
    chained["previousProof"] = json!("urn:uuid:first");

    for proofs in [
        json!([first, foreign]),
        json!([foreign, first]),
        json!([first, stale]),
        json!([stale, first]),
        json!([first, attestation]),
        json!([first, chained]),
        json!([first, second, first, second, first]),
    ] {
        let mut doc = prov.clone();
        doc["proof"] = proofs;
        let resp = send(&st, Some(&did), &doc).await;
        assert_eq!(
            error_code(&resp),
            "proofInvalid",
            "{}: {resp}",
            doc["proof"]
        );
    }
    // These do not parse as a document, so there is nothing to answer.
    for proofs in [json!([]), json!([first, "not a proof"])] {
        let mut doc = prov.clone();
        doc["proof"] = proofs;
        let resp = intake::receive(&st, Some(&did), &doc).await;
        assert!(!resp.as_ref().is_some_and(is_success), "{resp:?}");
    }
    // None of them counted as this document's one delivery.
    let resp = send(&st, Some(&did), &good).await;
    assert!(is_success(&resp), "{resp}");
}

/// Without a challenge, the recipient is part of what binds the proof, so a
/// signed document must name one (VTI-KEY-107).
#[tokio::test]
async fn signed_document_without_a_recipient_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let mut prov = provision_doc(&vta.did, &handle, &vta.did);
    prov.as_object_mut().unwrap().remove("recipient");
    let resp = send(&st, Some(&vta.did), &vta.sign(prov).await).await;
    assert_eq!(error_code(&resp), "malformedRequest", "{resp}");
}

/// The time of issue is required and must be inside the acceptance window
/// (VTI-OPS-024).
#[tokio::test]
async fn time_of_issue_outside_the_window_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let now = chrono::Utc::now();

    let mut stale = provision_doc(&vta.did, &handle, &vta.did);
    stale["issuedAt"] = json!((now - chrono::TimeDelta::minutes(10)).to_rfc3339());
    let resp = send(&st, Some(&vta.did), &vta.sign(stale).await).await;
    assert_eq!(error_code(&resp), "expired", "{resp}");

    let mut future = provision_doc(&vta.did, &handle, &vta.did);
    future["issuedAt"] = json!((now + chrono::TimeDelta::minutes(10)).to_rfc3339());
    let resp = send(&st, Some(&vta.did), &vta.sign(future).await).await;
    assert_eq!(error_code(&resp), "malformedRequest", "{resp}");

    let mut missing = provision_doc(&vta.did, &handle, &vta.did);
    missing.as_object_mut().unwrap().remove("issuedAt");
    let resp = send(&st, Some(&vta.did), &vta.sign(missing).await).await;
    assert_eq!(error_code(&resp), "malformedRequest", "{resp}");
}

/// A captured signed wake delivered again is not executed again: it is answered
/// with the first response and no second push goes out (VTI-OPS-026).
#[tokio::test]
async fn replayed_document_is_not_executed_twice() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
    assert!(is_success(&send(&st, Some(&vta.did), &prov).await));

    let wake = vta.sign(wake_doc(&vta.did, &handle)).await;
    let first = send(&st, Some(&vta.did), &wake).await;
    assert!(is_success(&first), "{first}");
    let delivered = st.metrics.render();
    let again = send(&st, Some(&vta.did), &wake).await;
    assert_eq!(
        again, first,
        "a duplicate is answered with the first response"
    );
    assert_eq!(st.metrics.render(), delivered, "and nothing is sent again");
}

/// A different document reusing an accepted identifier is refused.
#[tokio::test]
async fn reused_identifier_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let first = provision_doc(&vta.did, &handle, &vta.did);
    let id = first["id"].clone();
    assert!(is_success(
        &send(&st, Some(&vta.did), &vta.sign(first).await).await
    ));

    let mut second = provision_doc(&vta.did, &handle, &Party::new().did);
    second["id"] = id;
    let resp = send(&st, Some(&vta.did), &vta.sign(second).await).await;
    assert_eq!(error_code(&resp), "idConflict", "{resp}");
}

// ── Regression: the replay record and the time bounds ───────────────────

fn with_senders(mut st: AppState, senders: Vec<Box<dyn PushSender>>) -> AppState {
    st.senders = Arc::new(senders);
    st
}

fn with_record(mut st: AppState, record: vti_push_gateway::replay::ReplayRecord) -> AppState {
    st.replay = Arc::new(record);
    st
}

fn delivered(st: &AppState) -> String {
    st.metrics
        .render()
        .lines()
        .filter(|l| l.contains("delivered"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A handle whose allowlist holds `triggers`, provisioned by `vta`.
async fn provisioned(st: &AppState, vta: &Party, triggers: &[&str]) -> String {
    let handle = register(st, &vta.did).await;
    let prov = doc(
        PUSH_PROVISION,
        Some(&vta.did),
        json!({ "handle": handle, "policy": { "allowedTriggers": triggers } }),
    );
    let resp = send(st, Some(&vta.did), &vta.sign(prov).await).await;
    assert!(is_success(&resp), "{resp}");
    handle
}

/// A document whose `expiresAt` has already passed is refused — on every
/// delivery — even though its `issuedAt` is inside the window.
#[tokio::test]
async fn an_already_expired_document_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let trigger = Party::new();
    let handle = provisioned(&st, &vta, &[&trigger.did]).await;
    let before = delivered(&st);
    let now = chrono::Utc::now();
    let mut w = wake_doc(&trigger.did, &handle);
    w["issuedAt"] = json!((now - chrono::TimeDelta::seconds(30)).to_rfc3339());
    w["expiresAt"] = json!((now - chrono::TimeDelta::seconds(20)).to_rfc3339());
    let w = trigger.sign(w).await;
    for _ in 0..3 {
        let resp = send(&st, None, &w).await;
        assert_eq!(error_code(&resp), "expired", "{resp}");
    }
    assert_eq!(delivered(&st), before, "nothing was sent");
    assert_eq!(
        st.replay.len_for(&trigger.did),
        0,
        "and nothing was recorded"
    );
}

/// An unauthorised issuer reusing a victim's document id leaves no record, so
/// the victim's genuine document is accepted.
#[tokio::test]
async fn an_unauthorised_issuer_cannot_squat_an_identifier() {
    let st = test_state().await;
    let vta = Party::new();
    let trigger = Party::new();
    let attacker = Party::new();
    let handle = provisioned(&st, &vta, &[&trigger.did]).await;

    let victim = wake_doc(&trigger.did, &handle);
    let mut squat = wake_doc(&attacker.did, &handle);
    squat["id"] = victim["id"].clone();
    let resp = send(&st, None, &attacker.sign(squat).await).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
    assert_eq!(
        st.replay.len_for(&attacker.did),
        0,
        "a refused caller leaves no record"
    );

    let resp = send(&st, Some(&trigger.did), &trigger.sign(victim).await).await;
    assert!(
        is_success(&resp),
        "the victim's document is unaffected: {resp}"
    );
}

/// A flood of self-signed documents from an unauthorised did:key claims
/// nothing, so it cannot evict a legitimate record and make it replayable.
#[tokio::test]
async fn an_unauthorised_flood_cannot_evict_a_record() {
    let st = with_record(
        test_state().await,
        vti_push_gateway::replay::ReplayRecord::new(50, 50),
    );
    let vta = Party::new();
    let trigger = Party::new();
    let attacker = Party::new();
    let handle = provisioned(&st, &vta, &[&trigger.did]).await;
    let legit = trigger.sign(wake_doc(&trigger.did, &handle)).await;
    let first = send(&st, None, &legit).await;
    assert!(is_success(&first), "{first}");
    for _ in 0..60 {
        send(
            &st,
            None,
            &attacker.sign(wake_doc(&attacker.did, &handle)).await,
        )
        .await;
    }
    let sent = delivered(&st);
    let again = send(&st, None, &legit).await;
    assert_eq!(again, first, "still recognised as a duplicate");
    assert_eq!(delivered(&st), sent, "and not sent again");
}

/// One authorised issuer filling its own partition cannot evict another's
/// records; at its bound it is refused rather than evicting its own.
#[tokio::test]
async fn one_issuer_cannot_evict_anothers_records() {
    let st = with_record(
        test_state().await,
        vti_push_gateway::replay::ReplayRecord::new(5, 1_000),
    );
    let vta = Party::new();
    let a = Party::new();
    let b = Party::new();
    let handle = provisioned(&st, &vta, &[&a.did, &b.did]).await;
    let b_wake = b.sign(wake_doc(&b.did, &handle)).await;
    let b_first = send(&st, None, &b_wake).await;
    assert!(is_success(&b_first));
    for i in 0..6 {
        let resp = send(&st, None, &a.sign(wake_doc(&a.did, &handle)).await).await;
        assert_eq!(is_success(&resp), i < 5, "#{i}: {resp}");
    }
    assert_eq!(st.replay.len_for(&a.did), 5, "a's own records were kept");
    let sent = delivered(&st);
    assert_eq!(
        send(&st, None, &b_wake).await,
        b_first,
        "b's record survives"
    );
    assert_eq!(delivered(&st), sent);
}

/// The same id from two different issuers are two documents.
#[tokio::test]
async fn the_record_is_keyed_by_issuer_and_id() {
    let st = test_state().await;
    let vta = Party::new();
    let a = Party::new();
    let b = Party::new();
    let handle = provisioned(&st, &vta, &[&a.did, &b.did]).await;
    let a_wake = wake_doc(&a.did, &handle);
    let mut b_wake = wake_doc(&b.did, &handle);
    b_wake["id"] = a_wake["id"].clone();
    assert!(is_success(&send(&st, None, &a.sign(a_wake).await).await));
    let resp = send(&st, None, &b.sign(b_wake).await).await;
    assert!(is_success(&resp), "not an idConflict: {resp}");
}

struct FlakySender(std::sync::atomic::AtomicUsize);

#[async_trait::async_trait]
impl PushSender for FlakySender {
    fn handles(&self, _: &vti_push_gateway::types::PushRegistration) -> bool {
        true
    }
    async fn send(
        &self,
        _: &vti_push_gateway::types::PushRegistration,
        _: &vti_push_gateway::types::WakePayload,
    ) -> vti_push_gateway::sender::SendOutcome {
        // Fails the first attempt, delivers after that.
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            vti_push_gateway::sender::SendOutcome::TransientFailure
        } else {
            vti_push_gateway::sender::SendOutcome::Delivered
        }
    }
}

/// A transient push failure is not cached: a retry of the same document is
/// attempted again, and then its success is what a duplicate gets.
#[tokio::test]
async fn a_transient_failure_is_retried_not_cached() {
    let st = with_senders(
        test_state().await,
        vec![Box::new(FlakySender(std::sync::atomic::AtomicUsize::new(
            0,
        )))],
    );
    let vta = Party::new();
    let trigger = Party::new();
    let handle = provisioned(&st, &vta, &[&trigger.did]).await;
    let w = trigger.sign(wake_doc(&trigger.did, &handle)).await;
    let first = send(&st, None, &w).await;
    assert_eq!(error_code(&first), "taskFailed", "{first}");
    let retry = send(&st, None, &w).await;
    assert!(is_success(&retry), "the retry is attempted: {retry}");
    assert_eq!(
        send(&st, None, &w).await,
        retry,
        "now a duplicate of the success"
    );
}

/// A refused provision (wrong controller) leaves no record either.
#[tokio::test]
async fn a_refused_provision_leaves_no_record() {
    let st = test_state().await;
    let vta = Party::new();
    let other = Party::new();
    let handle = register(&st, &vta.did).await;
    let prov = other
        .sign(provision_doc(&other.did, &handle, &other.did))
        .await;
    assert_eq!(
        error_code(&send(&st, None, &prov).await),
        "permissionDenied"
    );
    assert_eq!(st.replay.len_for(&other.did), 0);
}

// ── Regression: self-registered controllers cannot exhaust the record ───

/// Anonymous registration lets anyone make a DID of their own the controller
/// of a handle. A set of such controllers sending fresh provisions must not
/// fill the record and lock a legitimate issuer out.
#[tokio::test]
async fn self_registered_controllers_cannot_lock_others_out() {
    let st = with_record(
        test_state().await,
        vti_push_gateway::replay::ReplayRecord::new(8192, 100),
    );
    let legit_vta = Party::new();
    let legit_trig = Party::new();
    let lh = provisioned(&st, &legit_vta, &[&legit_trig.did]).await;
    for _ in 0..3 {
        let a = Party::new();
        let ah = register(&st, &a.did).await;
        for _ in 0..40 {
            // A different allowlist each time, so none is a no-op.
            let other = Party::new();
            let p = a.sign(provision_doc(&a.did, &ah, &other.did)).await;
            send(&st, None, &p).await;
        }
    }
    let r = send(
        &st,
        None,
        &legit_trig.sign(wake_doc(&legit_trig.did, &lh)).await,
    )
    .await;
    assert!(
        is_success(&r),
        "a legitimate issuer under its share is still admitted: {r}"
    );
}

/// The reviewer's probe as written: the same provision re-applied under fresh
/// ids changes nothing, so it spends no record at all.
#[tokio::test]
async fn reapplying_the_stored_allowlist_spends_no_record() {
    let st = test_state().await;
    let a = Party::new();
    let ah = register(&st, &a.did).await;
    for _ in 0..40 {
        let p = a.sign(provision_doc(&a.did, &ah, &a.did)).await;
        assert!(is_success(&send(&st, None, &p).await));
    }
    assert_eq!(
        st.replay.len_for(&a.did),
        1,
        "only the provision that changed something"
    );
}

/// Everyone acting on one handle shares its budget, whichever DIDs they use.
#[tokio::test]
async fn one_handle_cannot_spend_more_than_its_budget() {
    let st = with_record(
        test_state().await,
        vti_push_gateway::replay::ReplayRecord::with_per_handle(8192, 3, 65_536),
    );
    let vta = Party::new();
    let triggers: Vec<Party> = (0..4).map(|_| Party::new()).collect();
    let dids: Vec<&str> = triggers.iter().map(|t| t.did.as_str()).collect();
    let handle = provisioned(&st, &vta, &dids).await; // 1 record
    let mut ok = 0;
    for t in &triggers {
        if is_success(&send(&st, None, &t.sign(wake_doc(&t.did, &handle)).await).await) {
            ok += 1;
        }
    }
    assert_eq!(ok, 2, "the handle's 3-record budget: 1 provision + 2 wakes");
    assert_eq!(st.replay.len_for_handle(&handle), 3);
    // Another handle is unaffected.
    let other = provisioned(&st, &vta, &[&triggers[0].did]).await;
    let r = send(
        &st,
        None,
        &triggers[0].sign(wake_doc(&triggers[0].did, &other)).await,
    )
    .await;
    assert!(is_success(&r), "{r}");
}

// ── The controller allowlist ────────────────────────────────────────────

fn with_controllers(mut st: AppState, policy: ControllerPolicy) -> AppState {
    st.controllers = Arc::new(policy);
    st
}

fn register_doc(controller: &str, n: usize) -> Value {
    doc(
        PUSH_REGISTER,
        None,
        json!({
            "registration": { "platform": "apns", "token": format!("{n:064x}"), "topic": "org.openvtc.app" },
            "controllerVtaDid": controller,
        }),
    )
}

/// The default — nothing listed — refuses every registration.
#[tokio::test]
async fn by_default_no_controller_is_served() {
    let st = with_controllers(test_state().await, ControllerPolicy::default());
    let resp = send(&st, None, &register_doc(&Party::new().did, 1)).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
}

/// A registration naming an unlisted controller is refused; a listed one is
/// accepted and its handle provisions and wakes as usual.
#[tokio::test]
async fn only_listed_controllers_may_register() {
    let vta = Party::new();
    let trigger = Party::new();
    let st = with_controllers(
        test_state().await,
        ControllerPolicy::listing([vta.did.clone()]),
    );

    let resp = send(&st, None, &register_doc(&Party::new().did, 1)).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
    assert_eq!(st.store.len(), 0, "nothing was stored");

    let handle = provisioned(&st, &vta, &[&trigger.did]).await;
    let resp = send(
        &st,
        None,
        &trigger.sign(wake_doc(&trigger.did, &handle)).await,
    )
    .await;
    assert!(is_success(&resp), "{resp}");
}

/// A controller dropped from the list can no longer provision a handle it
/// registered earlier (e.g. one restored from a snapshot).
#[tokio::test]
async fn a_delisted_controller_cannot_provision() {
    let vta = Party::new();
    let st = test_state().await; // open, to register the handle
    let handle = register(&st, &vta.did).await;
    let st = with_controllers(st, ControllerPolicy::default());
    let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
    let resp = send(&st, None, &prov).await;
    assert_eq!(error_code(&resp), "permissionDenied", "{resp}");
    assert_eq!(st.replay.len_for(&vta.did), 0, "and spends no record");
}

/// Open mode admits any controller, and every other bound still holds.
#[tokio::test]
async fn open_mode_keeps_the_limits() {
    let mut st = with_controllers(test_state().await, ControllerPolicy::Open);
    st.store = Arc::new(Store::with_limits(vti_push_gateway::store::StoreLimits {
        max_per_controller: 2,
        ..Default::default()
    }));
    let a = Party::new();
    for n in 0..2 {
        assert!(is_success(&send(&st, None, &register_doc(&a.did, n)).await));
    }
    let resp = send(&st, None, &register_doc(&a.did, 2)).await;
    assert!(
        !is_success(&resp),
        "the per-controller cap still applies: {resp}"
    );

    let st = with_record(
        st,
        vti_push_gateway::replay::ReplayRecord::with_per_handle(8192, 1, 65_536),
    );
    let b = Party::new();
    let handle = provisioned(&st, &b, &[&b.did]).await; // spends the handle's one record
    let resp = send(&st, None, &b.sign(wake_doc(&b.did, &handle)).await).await;
    assert_eq!(
        error_code(&resp),
        "taskFailed",
        "the per-handle budget still applies: {resp}"
    );
}

// ── The same authorisation on every transport ───────────────────────────

/// Sign `doc` with an `assertionMethod` proof: it verifies, but it is an
/// attestation, not the issuer's operational message.
async fn sign_for_assertion(p: &Party, mut doc: Value) -> Value {
    let proof = DataIntegrityProof::sign(
        &doc,
        &p.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    doc["proof"] = serde_json::to_value(&proof).unwrap();
    doc
}

/// Signed by an allowed (listed) controller: accepted, and the wake it
/// authorises is delivered — over each transport.
#[tokio::test]
async fn every_transport_accepts_a_listed_controllers_signed_documents() {
    for t in TRANSPORTS {
        let vta = Party::new();
        let trigger = Party::new();
        let st = with_controllers(
            test_state().await,
            ControllerPolicy::listing([vta.did.clone()]),
        );
        let handle = register(&st, &vta.did).await;
        let prov = vta
            .sign(provision_doc(&vta.did, &handle, &trigger.did))
            .await;
        let resp = send_via(&st, t, &vta.did, &prov).await;
        assert!(is_success(&resp), "{t:?} provision: {resp}");
        let wake = trigger.sign(wake_doc(&trigger.did, &handle)).await;
        let resp = send_via(&st, t, &trigger.did, &wake).await;
        assert!(is_success(&resp), "{t:?} wake: {resp}");
        assert_eq!(resp["payload"]["status"], "delivered", "{t:?}");
    }
}

/// Wrong issuer, unsigned, stale, replayed, or signed for `assertionMethod`:
/// refused alike on each transport, and the allowlist is left as it was.
#[tokio::test]
async fn every_transport_refuses_what_the_proof_does_not_authorise() {
    for t in TRANSPORTS {
        let vta = Party::new();
        let attacker = Party::new();
        let st = with_controllers(
            test_state().await,
            ControllerPolicy::listing([vta.did.clone()]),
        );
        let handle = register(&st, &vta.did).await;

        // Wrong issuer: a correctly signed document by a party that is not
        // an allowed controller.
        let resp = send_via(
            &st,
            t,
            &attacker.did,
            &attacker
                .sign(provision_doc(&attacker.did, &handle, &attacker.did))
                .await,
        )
        .await;
        assert_eq!(error_code(&resp), "permissionDenied", "{t:?}: {resp}");

        // Wrong issuer: naming the controller, signed by another key.
        let resp = send_via(
            &st,
            t,
            &vta.did,
            &attacker
                .sign(provision_doc(&vta.did, &handle, &attacker.did))
                .await,
        )
        .await;
        assert_eq!(error_code(&resp), "proofInvalid", "{t:?}: {resp}");

        // Unsigned.
        let resp = send_via(
            &st,
            t,
            &vta.did,
            &provision_doc(&vta.did, &handle, &attacker.did),
        )
        .await;
        assert_eq!(error_code(&resp), "proofRequired", "{t:?}: {resp}");

        // Stale.
        let mut stale = provision_doc(&vta.did, &handle, &attacker.did);
        stale["issuedAt"] =
            json!((chrono::Utc::now() - chrono::TimeDelta::minutes(10)).to_rfc3339());
        let resp = send_via(&st, t, &vta.did, &vta.sign(stale).await).await;
        assert_eq!(error_code(&resp), "expired", "{t:?}: {resp}");

        // Signed for assertionMethod.
        let resp = send_via(
            &st,
            t,
            &vta.did,
            &sign_for_assertion(&vta, provision_doc(&vta.did, &handle, &attacker.did)).await,
        )
        .await;
        assert_eq!(error_code(&resp), "proofInvalid", "{t:?}: {resp}");

        // None of that touched the allowlist: the attacker cannot wake.
        let resp = send_via(
            &st,
            t,
            &attacker.did,
            &attacker.sign(wake_doc(&attacker.did, &handle)).await,
        )
        .await;
        assert_eq!(error_code(&resp), "permissionDenied", "{t:?}: {resp}");

        // Replayed: executed once, then answered from the record.
        let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
        let first = send_via(&st, t, &vta.did, &prov).await;
        assert!(is_success(&first), "{t:?}: {first}");
        let wake = vta.sign(wake_doc(&vta.did, &handle)).await;
        let first = send_via(&st, t, &vta.did, &wake).await;
        assert!(is_success(&first), "{t:?}: {first}");
        let sent = delivered(&st);
        let again = send_via(&st, t, &vta.did, &wake).await;
        assert_eq!(again, first, "{t:?}: a replay gets the first answer");
        assert_eq!(delivered(&st), sent, "{t:?}: and nothing is sent again");
    }
}

/// The record is shared by the transports: a document accepted on one is a
/// replay on every other.
#[tokio::test]
async fn a_replay_on_another_transport_is_still_a_replay() {
    for first_on in TRANSPORTS {
        let st = test_state().await;
        let vta = Party::new();
        let handle = provisioned(&st, &vta, &[&vta.did]).await;
        let wake = vta.sign(wake_doc(&vta.did, &handle)).await;
        let first = send_via(&st, first_on, &vta.did, &wake).await;
        assert!(is_success(&first), "{first_on:?}: {first}");
        let sent = delivered(&st);
        for again_on in TRANSPORTS {
            let again = send_via(&st, again_on, &vta.did, &wake).await;
            assert_eq!(
                again, first,
                "accepted on {first_on:?}, replayed on {again_on:?}"
            );
        }
        assert_eq!(delivered(&st), sent, "{first_on:?}: not sent again");
    }
}

/// A Trust Task over TSP travels in the binding envelope. A bare document is
/// answered with `malformedRequest` (in the envelope) and not executed; a
/// payload that is no Trust Task at all is not answered.
#[tokio::test]
async fn a_tsp_payload_outside_the_binding_envelope_is_refused() {
    let st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;

    let reply = tsp::receive(&st, &vta.did, &serde_json::to_vec(&prov).unwrap())
        .await
        .expect("a bare document is answered");
    let envelope: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(envelope["type"], tsp::ENVELOPE_TYPE);
    assert_eq!(
        error_code(&envelope["document"]),
        "malformedRequest",
        "{envelope}"
    );

    // Not executed: the same document in the envelope is accepted, not a replay.
    let resp = send_via(&st, Transport::Tsp, &vta.did, &prov).await;
    assert!(is_success(&resp), "{resp}");

    assert!(tsp::receive(&st, &vta.did, b"not json").await.is_none());
    assert!(
        tsp::receive(&st, &vta.did, br#"{"hello":"world"}"#)
            .await
            .is_none()
    );
    let empty = serde_json::to_vec(&json!({ "type": tsp::ENVELOPE_TYPE })).unwrap();
    assert!(tsp::receive(&st, &vta.did, &empty).await.is_none());
}

/// A gateway with no DID can be no document's recipient, so it accepts no
/// signed provision or wake; anonymous registration still works.
#[tokio::test]
async fn a_gateway_without_a_did_accepts_no_signed_document() {
    let mut st = test_state().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    st.gateway_did = None;
    for t in TRANSPORTS {
        let mut prov = provision_doc(&vta.did, &handle, &vta.did);
        prov.as_object_mut().unwrap().remove("recipient");
        let resp = send_via(&st, t, &vta.did, &vta.sign(prov).await).await;
        assert_eq!(error_code(&resp), "taskFailed", "{t:?}: {resp}");
        let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
        let resp = send_via(&st, t, &vta.did, &prov).await;
        assert_eq!(error_code(&resp), "wrongRecipient", "{t:?}: {resp}");
    }
    let mut reg = register_doc(&vta.did, 7);
    reg.as_object_mut().unwrap().remove("recipient");
    assert!(is_success(&send(&st, None, &reg).await));
}

// ─── A key the cached DID document does not list ────────────────────────────

const VTA_DID: &str = "did:web:vta.example";
/// How often one DID's document may be fetched again in these tests, and how
/// long one fetch may take.
const REFRESH_INTERVAL: Duration = Duration::from_secs(7);
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);

/// The host of [`VTA_DID`]'s document. Counts what is fetched from it.
#[derive(Clone, Default)]
struct DidHost {
    /// `None` while the host is down.
    document: Arc<Mutex<Option<Value>>>,
    fetches: Arc<AtomicUsize>,
    delay: Arc<Mutex<Duration>>,
}

impl AsyncResolver for DidHost {
    fn name(&self) -> &str {
        "DidHost"
    }

    fn resolve<'a>(
        &'a self,
        _did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let document = self.document.lock().unwrap().clone();
        let delay = *self.delay.lock().unwrap();
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Some(match document {
                Some(document) => Ok(serde_json::from_value(document).expect("a DID document")),
                None => Err(ResolverError::ResolutionFailed("the host is down".into())),
            })
        })
    }
}

impl DidHost {
    fn publish(&self, document: Value) {
        *self.document.lock().unwrap() = Some(document);
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    /// A gateway that has this host's current document in its cache, and a
    /// handle controlled by [`VTA_DID`].
    async fn gateway(&self) -> (AppState, String) {
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        client.set_resolver(MethodName::Web, Box::new(self.clone()));
        client.resolve(VTA_DID).await.expect("the first document");
        assert_eq!(self.fetches(), 1);
        let tuning = ResolverTuning {
            refresh_interval_secs: REFRESH_INTERVAL.as_secs() as u32,
            network_timeout_ms: FETCH_TIMEOUT.as_millis() as u32,
            ..ResolverTuning::default()
        };
        let mut st = test_state().await;
        st.proofs = ProofVerifier::with_tuning(Arc::new(client), &tuning);
        let handle = register(&st, VTA_DID).await;
        (st, handle)
    }
}

fn vta_key(name: &str) -> Secret {
    let seed = [name.as_bytes()[0]; 32];
    Secret::generate_ed25519(Some(&format!("{VTA_DID}#{name}")), Some(&seed))
}

/// [`VTA_DID`]'s document with `keys`, of which `operational` are listed under
/// `authentication`.
fn vta_document(keys: &[&str], operational: &[&str]) -> Value {
    let id = |name: &&str| format!("{VTA_DID}#{name}");
    json!({
        "id": VTA_DID,
        "verificationMethod": keys.iter().map(|name| json!({
            "id": id(name), "type": "Multikey", "controller": VTA_DID,
            "publicKeyMultibase": vta_key(name).get_public_keymultibase().unwrap(),
        })).collect::<Vec<_>>(),
        "authentication": operational.iter().map(id).collect::<Vec<_>>(),
    })
}

/// A provision of `handle` signed by [`VTA_DID`] with each of `keys`.
async fn vta_provision(handle: &str, keys: &[&str]) -> Value {
    let keys: Vec<Secret> = keys.iter().map(|name| vta_key(name)).collect();
    sign_set(
        provision_doc(VTA_DID, handle, VTA_DID),
        &keys.iter().collect::<Vec<_>>(),
    )
    .await
}

/// Refused for its proof. The answer does not say why.
fn is_refused(resp: &Value) -> bool {
    error_code(resp) == "proofInvalid"
}

/// `doc` is refused for the reason an unlisted method always was, without the
/// marker trust-tasks-proof uses to ask for a new document.
async fn assert_unlisted(st: &AppState, doc: &Value) {
    assert_eq!(
        st.proofs.verify_issuer(doc).await,
        Err(ProofError::Invalid(
            "issuer DID document does not list the proof's verificationMethod".into()
        ))
    );
}

#[tokio::test]
async fn a_key_added_after_the_document_was_cached_is_accepted_on_every_transport() {
    for t in TRANSPORTS {
        let host = DidHost::default();
        host.publish(vta_document(&["old"], &["old"]));
        let (st, handle) = host.gateway().await;
        host.publish(vta_document(&["old", "new"], &["old", "new"]));

        for key in ["old", "new", "new", "old"] {
            let resp = send_via(&st, t, VTA_DID, &vta_provision(&handle, &[key]).await).await;
            assert!(is_success(&resp), "{t:?}, {key}: {resp}");
        }
        assert_eq!(host.fetches(), 2, "{t:?}");
    }
}

#[tokio::test]
async fn a_key_given_its_role_after_the_document_was_cached_is_accepted() {
    let host = DidHost::default();
    host.publish(vta_document(&["old", "kept"], &["old"]));
    let (st, handle) = host.gateway().await;
    let prov = vta_provision(&handle, &["kept"]).await;
    host.publish(vta_document(&["old", "kept"], &["old", "kept"]));
    let resp = send(&st, None, &prov).await;
    assert!(is_success(&resp), "{resp}");
    assert_eq!(host.fetches(), 2);
}

/// Documents naming made-up keys, on all transports, together and one after
/// another, cause one fetch an interval, and the issuer is served meanwhile.
#[tokio::test(start_paused = true)]
async fn a_flood_of_unknown_keys_causes_one_fetch_an_interval() {
    let host = DidHost::default();
    host.publish(vta_document(&["old"], &["old"]));
    let (st, handle) = host.gateway().await;

    for round in 1..=3 {
        let mut flood = tokio::task::JoinSet::new();
        for n in 0..60 {
            let (st, handle) = (st.clone(), handle.clone());
            flood.spawn(async move {
                let doc = vta_provision(&handle, &[&format!("{n}-made-up")]).await;
                send_via(&st, TRANSPORTS[n % 3], VTA_DID, &doc).await
            });
        }
        while let Some(resp) = flood.join_next().await {
            let resp = resp.unwrap();
            assert!(is_refused(&resp), "{resp}");
        }
        for _ in 0..5 {
            let resp = send(&st, None, &vta_provision(&handle, &["x"]).await).await;
            assert!(is_refused(&resp), "{resp}");
        }
        let resp = send(&st, None, &vta_provision(&handle, &["old"]).await).await;
        assert!(is_success(&resp), "{resp}");
        assert_eq!(host.fetches(), 1 + round);
        tokio::time::advance(REFRESH_INTERVAL).await;
    }
}

/// While the host is down, a new key is refused as it always was and the
/// cached document serves the others. The key is accepted once it is back.
#[tokio::test(start_paused = true)]
async fn a_host_that_is_down_leaves_the_cached_document_in_use() {
    let host = DidHost::default();
    host.publish(vta_document(&["old"], &["old"]));
    let (st, handle) = host.gateway().await;
    *host.document.lock().unwrap() = None;

    for _ in 0..3 {
        let resp = send(&st, None, &vta_provision(&handle, &["new"]).await).await;
        assert!(is_refused(&resp), "{resp}");
        let resp = send(&st, None, &vta_provision(&handle, &["old"]).await).await;
        assert!(is_success(&resp), "{resp}");
    }
    assert_unlisted(&st, &vta_provision(&handle, &["new"]).await).await;
    assert_eq!(host.fetches(), 2);

    host.publish(vta_document(&["old", "new"], &["old", "new"]));
    tokio::time::advance(REFRESH_INTERVAL).await;
    let resp = send(&st, None, &vta_provision(&handle, &["new"]).await).await;
    assert!(is_success(&resp), "{resp}");
    assert_eq!(host.fetches(), 3);
}

/// A host that does not answer holds up only documents with a key the cached
/// copy lacks, and those no longer than the resolver's timeout.
#[tokio::test(start_paused = true)]
async fn a_host_that_does_not_answer_holds_up_no_other_document() {
    let host = DidHost::default();
    host.publish(vta_document(&["old"], &["old"]));
    let (st, handle) = host.gateway().await;
    *host.delay.lock().unwrap() = Duration::from_secs(3600);
    let (unknown, known) = (
        vta_provision(&handle, &["made-up"]).await,
        vta_provision(&handle, &["old"]).await,
    );

    let start = tokio::time::Instant::now();
    let refused = async {
        let resp = send(&st, None, &unknown).await;
        assert!(is_refused(&resp), "{resp}");
        start.elapsed()
    };
    let accepted = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(host.fetches(), 2, "the fetch is running");
        let resp = send(&st, None, &known).await;
        assert!(is_success(&resp), "{resp}");
        start.elapsed()
    };
    let (refused, accepted) = tokio::join!(refused, accepted);
    assert!(accepted < FETCH_TIMEOUT, "{accepted:?}");
    assert!(
        refused >= FETCH_TIMEOUT && refused < FETCH_TIMEOUT * 2,
        "{refused:?}"
    );

    let start = tokio::time::Instant::now();
    let resp = send(&st, None, &vta_provision(&handle, &["made-up"]).await).await;
    assert!(is_refused(&resp), "{resp}");
    assert!(start.elapsed() < FETCH_TIMEOUT, "{:?}", start.elapsed());
    assert_eq!(host.fetches(), 2);
}

/// Once the new document is there, it alone decides: a key it dropped or
/// revoked is refused, alone and beside one it lists.
#[tokio::test]
async fn a_key_the_new_document_dropped_or_revoked_is_refused() {
    let mut revoked = vta_document(&["old", "new"], &["old", "new"]);
    revoked["verificationMethod"][0]["revoked"] = json!("2026-01-01T00:00:00Z");
    for document in [vta_document(&["new"], &["new"]), revoked] {
        let host = DidHost::default();
        host.publish(vta_document(&["old"], &["old"]));
        let (st, handle) = host.gateway().await;
        host.publish(document);

        for keys in [&["old", "new"][..], &["old"]] {
            let resp = send(&st, None, &vta_provision(&handle, keys).await).await;
            assert_eq!(error_code(&resp), "proofInvalid", "{keys:?}: {resp}");
        }
        let resp = send(&st, None, &vta_provision(&handle, &["new"]).await).await;
        assert!(is_success(&resp), "{resp}");
        assert_eq!(host.fetches(), 2);
    }
}

/// What a newer document cannot mend causes no fetch.
#[tokio::test]
async fn a_revoked_key_or_a_bad_signature_causes_no_fetch() {
    let host = DidHost::default();
    let mut document = vta_document(&["old", "gone"], &["old"]);
    document["verificationMethod"][1]["revoked"] = json!("2026-01-01T00:00:00Z");
    host.publish(document);
    let (st, handle) = host.gateway().await;

    let revoked = vta_provision(&handle, &["gone"]).await;
    let mut tampered = vta_provision(&handle, &["old"]).await;
    tampered["payload"]["policy"]["allowedTriggers"] = json!([]);
    // Nor beside an unknown key: the document is refused either way.
    let mut both = vta_provision(&handle, &["made-up", "old"]).await;
    both["payload"]["policy"]["allowedTriggers"] = json!([]);
    for doc in [revoked, tampered, both] {
        let resp = send(&st, None, &doc).await;
        assert_eq!(error_code(&resp), "proofInvalid", "{resp}");
    }
    assert_eq!(host.fetches(), 1);
}

// ─── Which issuers are looked up ────────────────────────────────────────────

/// The host of every did:web. It has no document for the names that begin with
/// `absent`, and its answer for any other is still pending.
#[derive(Clone, Default)]
struct PendingHost {
    asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl affinidi_did_resolver_cache_sdk::AsyncResolver for PendingHost {
    fn name(&self) -> &str {
        "PendingHost"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a affinidi_did_common::DID,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = affinidi_did_resolver_cache_sdk::Resolution>
                + Send
                + 'a,
        >,
    > {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if did.to_string().starts_with("did:web:absent") {
            return Box::pin(std::future::ready(Some(Err(
                affinidi_did_resolver_cache_sdk::ResolverError::ResolutionFailed(
                    "no document".into(),
                ),
            ))));
        }
        Box::pin(std::future::pending())
    }
}

impl PendingHost {
    async fn gateway(&self) -> AppState {
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        client.set_resolver(
            affinidi_did_resolver_cache_sdk::MethodName::Web,
            Box::new(self.clone()),
        );
        let mut st = test_state().await;
        st.proofs = ProofVerifier::new(Arc::new(client));
        st
    }

    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Wait until the host was asked `n` times.
    async fn asked_times(&self, n: usize) {
        let asking = async {
            while self.asked() < n {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), asking)
            .await
            .unwrap_or_else(|_| panic!("asked {} times, not {n}", self.asked()));
    }
}

/// A party known by `did`, whatever document its host has.
fn party(did: &str) -> Party {
    let secret = Secret::generate_ed25519(Some(&format!("{did}#key")), Some(&[7; 32]));
    Party {
        did: did.to_string(),
        secret,
    }
}

/// A `push/provision` for `handle` that `issuer` signs, sent by itself.
async fn provision_by(st: &AppState, issuer: &Party, handle: &str) -> Value {
    let prov = issuer
        .sign(provision_doc(&issuer.did, handle, &issuer.did))
        .await;
    send(st, Some(&issuer.did), &prov).await
}

/// `n` documents by as many unknown issuers, all being verified.
fn unknown_issuers(st: &AppState, handle: &str, n: usize) -> tokio::task::JoinSet<Value> {
    let mut sent = tokio::task::JoinSet::new();
    for i in 0..n {
        let (st, handle) = (st.clone(), handle.to_string());
        let issuer = party(&format!("did:web:issuer-{i}.example"));
        sent.spawn(async move { provision_by(&st, &issuer, &handle).await });
    }
    sent
}

/// The issuer must be the transport's sender, and that is settled before the
/// issuer's document is looked up.
#[tokio::test]
async fn a_document_by_another_than_its_sender_looks_nothing_up() {
    for t in SENDER_CLAIMING {
        let host = PendingHost::default();
        let st = host.gateway().await;
        let (sender, other) = (Party::new(), party("did:web:other.example"));
        let prov = other.sign(provision_doc(&other.did, "h", &other.did)).await;
        let sending = send_via(&st, t, &sender.did, &prov);
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), sending)
            .await
            .expect("answered at once");
        assert_eq!(error_code(&resp), "identityMismatch", "{t:?}: {resp}");
        assert_eq!(host.asked(), 0, "{t:?}");
    }
}

/// Only so many documents by unknown issuers are verified at once; known
/// issuers are not counted.
#[tokio::test]
async fn unknown_issuers_leave_room_for_known_ones() {
    const DOCUMENTS: usize = 64;
    let host = PendingHost::default();
    let st = host.gateway().await;
    let vta = Party::new();
    let handle = register(&st, &vta.did).await;
    let mut sent = unknown_issuers(&st, &handle, DOCUMENTS);
    let answered = async {
        for _ in 0..DOCUMENTS - 16 {
            let resp = sent.join_next().await.unwrap().unwrap();
            assert_eq!(error_code(&resp), "unavailable", "{resp}");
            assert_eq!(resp["payload"]["retryable"], true, "{resp}");
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), answered)
        .await
        .unwrap_or_else(|_| panic!("{} documents are being verified", host.asked()));
    assert_eq!(host.asked(), 16);

    // One that needs no host, and one the handle names, whose host is asked.
    assert!(is_success(&provision_by(&st, &vta, &handle).await));
    let named = party("did:web:named.example");
    let handle = register(&st, &named.did).await;
    let asking = provision_by(&st, &named, &handle);
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), asking).await;
    assert_eq!(host.asked(), 17, "a known issuer is looked up");
}

/// An unknown issuer's document is counted until it is refused, or until its
/// handler is given up.
#[tokio::test]
async fn a_document_no_longer_verified_is_not_counted() {
    let host = PendingHost::default();
    let st = host.gateway().await;
    let handle = register(&st, &Party::new().did).await;
    for i in 0..17 {
        let absent = party(&format!("did:web:absent-{i}.example"));
        let resp = provision_by(&st, &absent, &handle).await;
        assert_eq!(error_code(&resp), "proofInvalid", "{resp}");
    }
    assert_eq!(host.asked(), 17);

    let sent = unknown_issuers(&st, &handle, 16);
    host.asked_times(17 + 16).await;
    let next = party("did:web:absent-next.example");
    let resp = provision_by(&st, &next, &handle).await;
    assert_eq!(error_code(&resp), "unavailable", "{resp}");

    // As the messaging service's own time limit does.
    drop(sent);
    let given_up = async {
        while error_code(&provision_by(&st, &next, &handle).await) == "unavailable" {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), given_up)
        .await
        .expect("counted no more");
    assert_eq!(host.asked(), 17 + 16 + 1);
}

/// A did:scid issuer is known by its DID. Over HTTPS nobody has proven the
/// locator it is written with, so a document with one is counted.
#[tokio::test]
async fn a_known_issuer_with_a_locator_nobody_proved_is_counted() {
    let host = PendingHost::default();
    let st = host.gateway().await;
    let vta = party("did:scid:vh:1:QmScid?src=vta.example");
    let handle = register(&st, "did:scid:vh:1:QmScid").await;
    let _sent = unknown_issuers(&st, &handle, 16);
    host.asked_times(16).await;
    let prov = vta.sign(provision_doc(&vta.did, &handle, &vta.did)).await;
    let resp = send(&st, None, &prov).await;
    assert_eq!(error_code(&resp), "unavailable", "{resp}");
}

/// A `did:web` host that answers every request with this failure.
struct FailingHost(fn() -> ResolverError);

impl AsyncResolver for FailingHost {
    fn name(&self) -> &str {
        "FailingHost"
    }

    fn resolve<'a>(
        &'a self,
        _did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        Box::pin(async move { Some(Err((self.0)())) })
    }
}

/// A proof whose issuer's document could not be fetched was not checked: the
/// sender is told to try again. Only an answer about the DID makes it invalid.
#[tokio::test]
async fn a_proof_whose_issuer_cannot_be_fetched_is_to_be_sent_again() {
    fn fetch(status: Option<u16>) -> ResolverError {
        let e = NetworkFetchError::new("failed");
        ResolverError::NetworkFetch(match status {
            Some(status) => e.with_status(status),
            None => e,
        })
    }
    let cases: [(fn() -> ResolverError, bool); 7] = [
        (|| fetch(None), true),
        (|| fetch(Some(503)), true),
        (|| fetch(Some(429)), true),
        (|| fetch(Some(404)), false),
        (|| fetch(Some(410)), false),
        (|| ResolverError::ResolutionFailed("bad log".into()), false),
        (|| ResolverError::Deactivated("gone".into()), false),
    ];
    for (failure, again) in cases {
        let what = failure().to_string();
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        client.set_resolver(MethodName::Web, Box::new(FailingHost(failure)));
        let mut st = test_state().await;
        st.proofs = ProofVerifier::new(Arc::new(client));
        let issuer = party("did:web:issuer.example");
        let handle = register(&st, &issuer.did).await;

        let resp = provision_by(&st, &issuer, &handle).await;
        if again {
            assert_eq!(error_code(&resp), "unavailable", "{what}: {resp}");
            assert_eq!(resp["payload"]["retryable"], true, "{what}: {resp}");
        } else {
            assert!(is_refused(&resp), "{what}: {resp}");
        }
    }
}
