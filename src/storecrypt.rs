//! Encryption at rest for the store snapshot (SEC-4254).
//!
//! The snapshot holds raw APNs/FCM device tokens and Web Push subscriptions
//! (`endpoint` + `p256dh` + `auth`): bearer credentials. File mode 0600 protects
//! them from other accounts on a live host; it does not protect a backup, a
//! detached volume or a copied disk image. This module seals the snapshot with
//! an AEAD under a data-encryption key that is supplied **separately from the
//! data** — a key file or an env var, never the snapshot's own directory by
//! default.
//!
//! ## Format (version 1)
//!
//! ```text
//! "VPGSTOR" | 0x01 | nonce (12 bytes) | AES-256-GCM ciphertext ‖ tag (16 bytes)
//! ```
//!
//! - **AEAD:** AES-256-GCM from `aws-lc-rs`, which is already in the tree (the
//!   FCM signer and rustls use it) — no new crypto dependency.
//! - **Nonce:** 96 random bits from the system CSPRNG on every write. The
//!   flusher writes at most once per `GATEWAY_SNAPSHOT_FLUSH_MS`, so one key
//!   sees far fewer than the 2^32 random-nonce messages NIST SP 800-38D allows.
//! - **AAD:** a fixed context string plus the 8-byte header (magic and format
//!   version), so a blob is bound to "the gateway store snapshot, format 1": it
//!   cannot be replayed as some other file sealed under the same key, and a
//!   flipped version byte fails authentication rather than selecting a parser.
//!
//! Key material and plaintext are never logged; errors describe the policy, not
//! the bytes.

use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use zeroize::Zeroizing;

use crate::secretfile;

/// Env var: path to a file holding the store data-encryption key (32 bytes,
/// base64 or hex). Read through the permission-checked secret-file helper, so
/// `GATEWAY_STRICT_KEY_PERMS=1` refuses a key readable beyond its owner.
pub const ENV_STORE_KEY_FILE: &str = "GATEWAY_STORE_KEY_FILE";

/// Env var: the store data-encryption key itself (32 bytes, base64 or hex), for
/// platforms that inject secrets as environment (Kubernetes `secretKeyRef`,
/// systemd `LoadCredential` wrappers). Mutually exclusive with
/// [`ENV_STORE_KEY_FILE`].
pub const ENV_STORE_KEY: &str = "GATEWAY_STORE_KEY";

/// Env var: path to the **previous** store key, during a key rotation. A
/// snapshot that fails authentication under the current key is retried under
/// this one and, if it opens, is rewritten under the current key at startup.
pub const ENV_STORE_KEY_FILE_PREVIOUS: &str = "GATEWAY_STORE_KEY_FILE_PREVIOUS";

/// Env var: the previous store key itself. Mutually exclusive with
/// [`ENV_STORE_KEY_FILE_PREVIOUS`].
pub const ENV_STORE_KEY_PREVIOUS: &str = "GATEWAY_STORE_KEY_PREVIOUS";

/// Env flag: one-shot migration. Accept an existing **cleartext** snapshot,
/// load it, and immediately rewrite it encrypted. Without it a cleartext
/// snapshot is refused once a key is configured. Remove it after the first
/// successful start.
pub const ENV_STORE_MIGRATE_CLEARTEXT: &str = "GATEWAY_STORE_MIGRATE_CLEARTEXT";

/// Env flag: **insecure, development only.** Permit running a durable store with
/// no encryption key (the snapshot is written in cleartext, as before
/// SEC-4254), and accept a cleartext snapshot on read.
pub const ENV_STORE_INSECURE_PLAINTEXT: &str = "GATEWAY_STORE_INSECURE_PLAINTEXT";

/// Data-encryption key length (AES-256).
pub const KEY_LEN: usize = 32;

/// Magic prefix of a sealed snapshot. Cannot begin a JSON document.
const MAGIC: &[u8; 7] = b"VPGSTOR";
/// Current format version.
const FORMAT_V1: u8 = 1;
/// Header: magic + version byte.
const HEADER: [u8; 8] = [b'V', b'P', b'G', b'S', b'T', b'O', b'R', FORMAT_V1];

/// Which snapshot a blob belongs to. Each has its own AAD context string, so a
/// file sealed as one cannot be opened as the other even under the same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Snapshot {
    /// The push handle registry (`GATEWAY_STORE_FILE`).
    HandleRegistry,
    /// The TSP relationship store (`GATEWAY_RELATIONSHIPS_FILE`).
    TspRelationships,
}

impl Snapshot {
    fn aad_context(self) -> &'static [u8] {
        match self {
            Snapshot::HandleRegistry => b"vti-push-gateway/store-snapshot",
            Snapshot::TspRelationships => b"vti-push-gateway/tsp-relationships-snapshot",
        }
    }

    /// Human name for messages.
    pub fn what(self) -> &'static str {
        match self {
            Snapshot::HandleRegistry => "gateway store snapshot",
            Snapshot::TspRelationships => "TSP relationship snapshot",
        }
    }
}
/// AES-GCM tag length.
const TAG_LEN: usize = 16;

/// The store data-encryption key. Its bytes live only inside `aws-lc-rs`; the
/// decoded copy used to build it is wiped. `Debug` is redacted.
#[derive(Clone)]
pub struct StoreKey {
    key: std::sync::Arc<LessSafeKey>,
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(<redacted>)")
    }
}

impl StoreKey {
    /// A key from exactly [`KEY_LEN`] raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != KEY_LEN {
            return Err(format!(
                "store encryption key must be {KEY_LEN} bytes (got {})",
                bytes.len()
            ));
        }
        let unbound = UnboundKey::new(&AES_256_GCM, bytes)
            .map_err(|_| "store encryption key rejected by AES-256-GCM".to_string())?;
        Ok(Self {
            key: std::sync::Arc::new(LessSafeKey::new(unbound)),
        })
    }

    /// A key from its text encoding: 64 hex characters, or base64 (standard or
    /// URL-safe, padding optional) of 32 bytes. Surrounding whitespace ignored.
    pub fn from_encoded(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let bytes = Zeroizing::new(decode_key_text(text).ok_or_else(|| {
            format!("store encryption key must be {KEY_LEN} bytes encoded as base64 or hex")
        })?);
        Self::from_bytes(&bytes)
    }

    /// A fresh random key, base64-encoded, for `store-keygen`.
    pub fn generate_encoded() -> Result<Zeroizing<String>, String> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| "system RNG failure".to_string())?;
        Ok(Zeroizing::new(
            base64::engine::general_purpose::STANDARD.encode(bytes.as_ref()),
        ))
    }
}

fn decode_key_text(text: &str) -> Option<Vec<u8>> {
    if text.len() == KEY_LEN * 2 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (0..KEY_LEN)
            .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok())
            .collect();
    }
    let unpadded = text.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(unpadded))
        .ok()
}

/// How the durable stores protect their snapshots. Cheap to clone (the keys
/// are shared), so one value configures every snapshot.
#[derive(Debug, Clone)]
pub enum Protection {
    /// AEAD-sealed under `key`. `previous` (during a rotation) is tried when
    /// `key` fails, and a snapshot it opens is rewritten under `key`.
    /// `accept_cleartext` admits a cleartext snapshot on open (migration),
    /// which is then rewritten sealed.
    Encrypted {
        key: StoreKey,
        previous: Option<StoreKey>,
        accept_cleartext: bool,
    },
    /// **Insecure, development only:** cleartext snapshot, as before SEC-4254.
    InsecurePlaintext,
}

impl Protection {
    /// Encrypted, refusing cleartext, no previous key.
    pub fn encrypted(key: StoreKey) -> Self {
        Protection::Encrypted {
            key,
            previous: None,
            accept_cleartext: false,
        }
    }

    /// The current key, if encrypting.
    pub fn key(&self) -> Option<&StoreKey> {
        match self {
            Protection::Encrypted { key, .. } => Some(key),
            Protection::InsecurePlaintext => None,
        }
    }

    /// The previous key, during a rotation.
    pub fn previous(&self) -> Option<&StoreKey> {
        match self {
            Protection::Encrypted { previous, .. } => previous.as_ref(),
            Protection::InsecurePlaintext => None,
        }
    }

    /// Whether a cleartext snapshot may be loaded.
    pub fn accepts_cleartext(&self) -> bool {
        match self {
            Protection::Encrypted {
                accept_cleartext, ..
            } => *accept_cleartext,
            Protection::InsecurePlaintext => true,
        }
    }

    /// Build the protection from the environment. Fails closed: with no key and
    /// no explicit [`ENV_STORE_INSECURE_PLAINTEXT`], this is an error, so a
    /// durable store never silently falls back to cleartext.
    pub fn from_env() -> Result<Self, String> {
        let key = key_from_env(ENV_STORE_KEY_FILE, ENV_STORE_KEY, "store encryption key")?;
        let previous = key_from_env(
            ENV_STORE_KEY_FILE_PREVIOUS,
            ENV_STORE_KEY_PREVIOUS,
            "previous store encryption key",
        )?;
        Self::from_parts(
            key,
            previous,
            env_flag(ENV_STORE_MIGRATE_CLEARTEXT),
            env_flag(ENV_STORE_INSECURE_PLAINTEXT),
        )
    }

    /// [`Protection::from_env`] with its inputs supplied, so tests don't mutate
    /// the process environment.
    pub fn from_parts(
        key: Option<StoreKey>,
        previous: Option<StoreKey>,
        migrate_cleartext: bool,
        insecure_plaintext: bool,
    ) -> Result<Self, String> {
        match key {
            Some(key) => {
                if insecure_plaintext {
                    tracing::warn!(
                        "{ENV_STORE_INSECURE_PLAINTEXT} is set alongside a store key: snapshots \
                         are written encrypted, but a cleartext snapshot is still accepted on \
                         open; unset it in production"
                    );
                }
                if previous.is_some() {
                    tracing::info!(
                        "a previous store key is configured: snapshots it still opens are \
                         re-encrypted under the current key at startup; remove it afterwards"
                    );
                }
                Ok(Protection::Encrypted {
                    key,
                    previous,
                    accept_cleartext: migrate_cleartext || insecure_plaintext,
                })
            }
            None if previous.is_some() => Err(format!(
                "a previous store key ({ENV_STORE_KEY_FILE_PREVIOUS}) is set without a current \
                 one ({ENV_STORE_KEY_FILE}); a rotation needs both"
            )),
            None if insecure_plaintext => {
                tracing::warn!(
                    "{ENV_STORE_INSECURE_PLAINTEXT}=1: snapshots are written in CLEARTEXT (raw \
                     push tokens and Web Push secrets); development only"
                );
                Ok(Protection::InsecurePlaintext)
            }
            None => Err(format!(
                "a durable store is configured but no store encryption key is: set \
                 {ENV_STORE_KEY_FILE} (preferred) or {ENV_STORE_KEY} to a 32-byte key \
                 (generate one with `vti-push-gateway store-keygen <path>`); for local \
                 development only, {ENV_STORE_INSECURE_PLAINTEXT}=1 keeps cleartext snapshots"
            )),
        }
    }
}

/// One key from a file var or an env var (not both); `None` when neither.
fn key_from_env(file_var: &str, env_var: &str, what: &str) -> Result<Option<StoreKey>, String> {
    let key_file = std::env::var(file_var)
        .ok()
        .filter(|v| !v.trim().is_empty());
    let key_env = std::env::var(env_var)
        .ok()
        .map(Zeroizing::new)
        .filter(|v| !v.trim().is_empty());
    match (key_file, key_env) {
        (Some(_), Some(_)) => Err(format!("set only one of {file_var} and {env_var}")),
        (Some(path), None) => load_key_file(Path::new(&path), file_var, what).map(Some),
        (None, Some(text)) => StoreKey::from_encoded(&text)
            .map(Some)
            .map_err(|e| format!("{env_var}: {e}")),
        (None, None) => Ok(None),
    }
}

/// Read the key file through the permission-checked helper.
fn load_key_file(path: &Path, var: &str, what: &str) -> Result<StoreKey, String> {
    let raw = Zeroizing::new(secretfile::read_secret_file(path, what)?);
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("{var} {}: key must be base64 or hex text", path.display()))?;
    StoreKey::from_encoded(text).map_err(|e| format!("{var} {}: {e}", path.display()))
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// What the bytes on disk are.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    /// A sealed snapshot of a supported version.
    Sealed,
    /// Sealed, but a format version this build does not know.
    UnsupportedVersion(u8),
    /// Not sealed: a legacy cleartext snapshot (or garbage).
    Cleartext,
}

/// Classify snapshot bytes by their header.
pub fn kind(data: &[u8]) -> Kind {
    if !data.starts_with(MAGIC) {
        return Kind::Cleartext;
    }
    match data.get(MAGIC.len()) {
        Some(&FORMAT_V1) => Kind::Sealed,
        Some(&v) => Kind::UnsupportedVersion(v),
        None => Kind::UnsupportedVersion(0),
    }
}

fn aad(snapshot: Snapshot) -> Vec<u8> {
    let ctx = snapshot.aad_context();
    let mut aad = Vec::with_capacity(ctx.len() + HEADER.len());
    aad.extend_from_slice(ctx);
    aad.extend_from_slice(&HEADER);
    aad
}

/// Seal `plaintext` under `key` with a fresh random nonce.
pub fn seal(key: &StoreKey, snapshot: Snapshot, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "system RNG failure while sealing the store snapshot".to_string())?;
    let mut buf = Vec::with_capacity(HEADER.len() + NONCE_LEN + plaintext.len() + TAG_LEN);
    buf.extend_from_slice(&HEADER);
    buf.extend_from_slice(&nonce);
    let mut body = Zeroizing::new(plaintext.to_vec());
    key.key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(snapshot)),
            &mut *body,
        )
        .map_err(|_| "seal store snapshot".to_string())?;
    buf.extend_from_slice(&body);
    Ok(buf)
}

/// Open a sealed snapshot. Any failure — truncation, tampering, wrong key, an
/// unknown version — is an error; nothing unauthenticated is returned.
pub fn open(key: &StoreKey, snapshot: Snapshot, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    match kind(data) {
        Kind::Sealed => {}
        Kind::UnsupportedVersion(v) => {
            return Err(format!(
                "store snapshot has unsupported encryption format version {v}"
            ));
        }
        Kind::Cleartext => return Err("store snapshot is not encrypted".into()),
    }
    if data.len() < HEADER.len() + NONCE_LEN + TAG_LEN {
        return Err("store snapshot is truncated".into());
    }
    let (header_nonce, sealed) = data.split_at(HEADER.len() + NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = header_nonce[HEADER.len()..]
        .try_into()
        .map_err(|_| "store snapshot is truncated".to_string())?;
    let mut body = Zeroizing::new(sealed.to_vec());
    let len = key
        .key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad(snapshot)),
            &mut body,
        )
        .map_err(|_| {
            "store snapshot failed authentication (wrong key, or the file was modified)".to_string()
        })?
        .len();
    body.truncate(len);
    Ok(body)
}

/// A snapshot read from disk under a [`Protection`].
pub struct Loaded {
    /// The JSON bytes; `None` when there was no file.
    pub plaintext: Option<Zeroizing<Vec<u8>>>,
    /// The file was a (legacy) cleartext snapshot.
    pub was_cleartext: bool,
    /// The caller must rewrite the snapshot (sealed under the current key)
    /// before serving: a cleartext migration, or a file opened by the
    /// previous key during a rotation.
    pub rewrite: bool,
}

/// Read and, if sealed, authenticate and decrypt the snapshot at `path`.
///
/// Fails closed on a read error (other than a missing file), on a sealed file
/// that neither the current nor the previous key opens, on a sealed file with
/// no key configured, and on a cleartext file `protection` does not accept.
pub fn load(path: &Path, protection: &Protection, snapshot: Snapshot) -> Result<Loaded, String> {
    let what = snapshot.what();
    let bytes = match std::fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Loaded {
                plaintext: None,
                was_cleartext: false,
                rewrite: false,
            });
        }
        Err(e) => return Err(format!("read {what} {}: {e}", path.display())),
    };
    match kind(&bytes) {
        Kind::Sealed | Kind::UnsupportedVersion(_) => {
            let Some(key) = protection.key() else {
                return Err(format!(
                    "{what} {} is encrypted but no store key is configured ({ENV_STORE_KEY_FILE})",
                    path.display()
                ));
            };
            match open(key, snapshot, &bytes) {
                Ok(plain) => Ok(Loaded {
                    plaintext: Some(plain),
                    was_cleartext: false,
                    rewrite: false,
                }),
                Err(current_err) => {
                    let Some(previous) = protection.previous() else {
                        return Err(format!("{what} {}: {current_err}", path.display()));
                    };
                    let plain = open(previous, snapshot, &bytes).map_err(|_| {
                        format!(
                            "{what} {}: failed authentication under both the current and the \
                             previous key (wrong keys, or the file was modified)",
                            path.display()
                        )
                    })?;
                    tracing::info!(path = %path.display(), snapshot = what,
                        "snapshot opened with the previous store key; re-encrypting under the \
                         current key");
                    Ok(Loaded {
                        plaintext: Some(plain),
                        was_cleartext: false,
                        rewrite: true,
                    })
                }
            }
        }
        Kind::Cleartext => {
            if !protection.accepts_cleartext() {
                return Err(format!(
                    "{what} {} is cleartext and cleartext is refused; to migrate it once, \
                     start with {ENV_STORE_MIGRATE_CLEARTEXT}=1 (it is rewritten encrypted), \
                     then unset it",
                    path.display()
                ));
            }
            let rewrite = protection.key().is_some();
            if rewrite {
                tracing::warn!(path = %path.display(), snapshot = what,
                    "migrating cleartext snapshot to encrypted; copies or backups of the old \
                     file still hold its contents");
            }
            Ok(Loaded {
                plaintext: Some(bytes),
                was_cleartext: true,
                rewrite,
            })
        }
    }
}

#[cfg(test)]
pub(crate) fn test_key(byte: u8) -> StoreKey {
    StoreKey::from_bytes(&[byte; KEY_LEN]).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = test_key(7);
        let sealed = seal(&key, Snapshot::HandleRegistry, b"{\"h\":1}").unwrap();
        assert_eq!(kind(&sealed), Kind::Sealed);
        assert_eq!(
            &*open(&key, Snapshot::HandleRegistry, &sealed).unwrap(),
            b"{\"h\":1}"
        );
    }

    #[test]
    fn nonce_is_fresh_per_write() {
        let key = test_key(7);
        let a = seal(&key, Snapshot::HandleRegistry, b"same").unwrap();
        let b = seal(&key, Snapshot::HandleRegistry, b"same").unwrap();
        assert_ne!(a, b, "two seals of the same plaintext must differ");
        assert_ne!(a[8..20], b[8..20], "nonces must differ");
    }

    #[test]
    fn every_byte_flip_is_detected() {
        let key = test_key(7);
        let sealed = seal(&key, Snapshot::HandleRegistry, b"push tokens").unwrap();
        for i in 0..sealed.len() {
            let mut t = sealed.clone();
            t[i] ^= 0x01;
            assert!(
                open(&key, Snapshot::HandleRegistry, &t).is_err(),
                "flip at byte {i} must be refused"
            );
        }
        assert!(open(&key, Snapshot::HandleRegistry, &sealed[..sealed.len() - 1]).is_err());
        assert!(open(&key, Snapshot::HandleRegistry, &sealed[..HEADER.len()]).is_err());
    }

    #[test]
    fn wrong_key_is_refused() {
        let sealed = seal(&test_key(7), Snapshot::HandleRegistry, b"push tokens").unwrap();
        let err = open(&test_key(8), Snapshot::HandleRegistry, &sealed).unwrap_err();
        assert!(err.contains("failed authentication"), "{err}");
    }

    #[test]
    fn version_byte_is_bound() {
        let key = test_key(7);
        let mut sealed = seal(&key, Snapshot::HandleRegistry, b"x").unwrap();
        sealed[7] = 2;
        assert_eq!(kind(&sealed), Kind::UnsupportedVersion(2));
        assert!(open(&key, Snapshot::HandleRegistry, &sealed).is_err());
    }

    #[test]
    fn cleartext_is_classified() {
        assert_eq!(kind(b"{}"), Kind::Cleartext);
        assert_eq!(kind(b""), Kind::Cleartext);
        assert!(open(&test_key(1), Snapshot::HandleRegistry, b"{}").is_err());
    }

    #[test]
    fn key_encodings() {
        let b64 = StoreKey::generate_encoded().unwrap();
        assert!(StoreKey::from_encoded(&b64).is_ok());
        assert!(StoreKey::from_encoded(&format!("  {}\n", *b64)).is_ok());
        assert!(StoreKey::from_encoded(&"ab".repeat(32)).is_ok());
        assert!(StoreKey::from_encoded("too-short").is_err());
        assert!(StoreKey::from_encoded(&"ab".repeat(31)).is_err());
        assert!(StoreKey::from_bytes(&[0u8; 16]).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", test_key(9)), "StoreKey(<redacted>)");
    }

    #[test]
    fn missing_key_fails_closed() {
        let err = Protection::from_parts(None, None, false, false).unwrap_err();
        assert!(err.contains(ENV_STORE_KEY_FILE), "{err}");
        // The migration flag alone is not a key.
        assert!(Protection::from_parts(None, None, true, false).is_err());
        // Only the explicit insecure flag admits running without one.
        assert!(matches!(
            Protection::from_parts(None, None, false, true).unwrap(),
            Protection::InsecurePlaintext
        ));
        let p = Protection::from_parts(Some(test_key(1)), None, false, false).unwrap();
        assert!(!p.accepts_cleartext());
        let p = Protection::from_parts(Some(test_key(1)), None, true, false).unwrap();
        assert!(p.accepts_cleartext());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_read_and_permission_checked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.key");
        let text = StoreKey::generate_encoded().unwrap();
        secretfile::write_owner_only_new(&path, text.as_bytes()).unwrap();
        assert!(load_key_file(&path, ENV_STORE_KEY_FILE, "store key").is_ok());

        std::fs::write(&path, b"not a key").unwrap();
        assert!(load_key_file(&path, ENV_STORE_KEY_FILE, "store key").is_err());

        // Loose permissions: refused under strict mode (exercised via the
        // secretfile helper's own tests); here, a 0644 key still loads by
        // default, with a warning.
        std::fs::write(&path, text.as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key_file(&path, ENV_STORE_KEY_FILE, "store key").is_ok());
    }

    /// A blob sealed as one snapshot does not open as the other (distinct AAD).
    #[test]
    fn snapshots_are_not_interchangeable() {
        let key = test_key(7);
        let sealed = seal(&key, Snapshot::HandleRegistry, b"{}").unwrap();
        assert!(open(&key, Snapshot::TspRelationships, &sealed).is_err());
        let sealed = seal(&key, Snapshot::TspRelationships, b"{}").unwrap();
        assert!(open(&key, Snapshot::HandleRegistry, &sealed).is_err());
    }

    /// Rotation: a file sealed under the old key opens via `previous` and is
    /// flagged for rewrite; without `previous` it is refused; a previous key
    /// alone (no current) is a configuration error.
    #[test]
    fn previous_key_opens_and_flags_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snap");
        std::fs::write(
            &path,
            seal(&test_key(1), Snapshot::HandleRegistry, b"{}").unwrap(),
        )
        .unwrap();
        let rotating =
            Protection::from_parts(Some(test_key(2)), Some(test_key(1)), false, false).unwrap();
        let loaded = load(&path, &rotating, Snapshot::HandleRegistry).unwrap();
        assert!(loaded.rewrite);
        assert_eq!(&**loaded.plaintext.as_ref().unwrap(), b"{}");

        let err = load(
            &path,
            &Protection::encrypted(test_key(2)),
            Snapshot::HandleRegistry,
        )
        .err()
        .unwrap();
        assert!(err.contains("failed authentication"), "{err}");

        let wrong =
            Protection::from_parts(Some(test_key(2)), Some(test_key(3)), false, false).unwrap();
        let err = load(&path, &wrong, Snapshot::HandleRegistry).err().unwrap();
        assert!(err.contains("both the current and the previous"), "{err}");

        assert!(Protection::from_parts(None, Some(test_key(1)), false, false).is_err());
    }
}
