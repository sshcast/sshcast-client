use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use prost::Message;
use sshcast_proto::bundle::{
    decode_user_cert_token, encode_user_cert_token, EnrollmentBundle, BUNDLE_PREFIX,
    BUNDLE_PREFIX_V2,
};
use sshcast_proto::crypto::{
    derive_user_id, format_user_pubkey_token, sign_node_grant, verify_node_grant, verify_user_cert,
    IdentitySigningKey,
};
use sshcast_proto::v1::{NodeGrant, NodeRole, UserCert};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use crate::config::{
    atomic_write_private_file, default_client_config_path, default_user_key_path, ClientConfig,
    ClientConfigFile, UserKeyFile,
};

pub const USER_KEY_TOKEN_PREFIX: &str = "scu1_";
pub const USER_KEY_TOKEN_PREFIX_V2: &str = "scu2_";
pub const BUNDLE_ROOT_KEY_SUFFIX_SEP: &str = ".rk_";

#[derive(Debug, Clone)]
pub struct KeygenOutcome {
    pub key_path: PathBuf,
    pub user_id: String,
    pub user_pubkey_token: String,
}

/// Saves a User Root keypair (v2 hybrid or legacy v1 Ed25519) to `user_key.toml` with `0600` permissions.
pub fn save_user_signing_key(
    signing_key: &IdentitySigningKey,
    output_path: Option<&Path>,
    force: bool,
) -> Result<KeygenOutcome> {
    let path = match output_path {
        Some(p) => p.to_path_buf(),
        None => default_user_key_path()?,
    };

    if path.exists() && !force {
        anyhow::bail!(
            "user root key already exists at {} (pass --force to overwrite)",
            path.display()
        );
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let pubkey_bytes = signing_key.public_key_bytes();
    let user_id = derive_user_id(&pubkey_bytes);
    let user_pubkey_token = format_user_pubkey_token(&pubkey_bytes)
        .context("failed to format user public key token")?;

    let existing_cert_token = UserKeyFile::load(Some(&path))
        .ok()
        .and_then(|(_, f)| {
            if f.user_id == user_id {
                f.user_cert_token
            } else {
                None
            }
        });

    let file = UserKeyFile {
        user_id: user_id.clone(),
        user_pubkey_token: user_pubkey_token.clone(),
        user_privkey_seed_b64: URL_SAFE_NO_PAD.encode(&*signing_key.seed_bytes()),
        user_cert_token: existing_cert_token,
    };

    let toml_str = toml::to_string_pretty(&file).context("failed to serialize user_key.toml")?;
    atomic_write_private_file(&path, &toml_str)?;

    Ok(KeygenOutcome {
        key_path: path,
        user_id,
        user_pubkey_token,
    })
}

/// Generates a new Protocol v2 hybrid (P-384 + ML-DSA-65) User Root keypair and saves it to `user_key.toml` with `0600` permissions.
pub fn run_keygen(output_path: Option<&Path>, force: bool) -> Result<KeygenOutcome> {
    let signing_key = IdentitySigningKey::generate();
    save_user_signing_key(&signing_key, output_path, force)
}

/// Exports the local `user_key.toml` as a compact single-line `scu2_<base64>` (or legacy `scu1_<base64>`) token.
pub fn export_user_root_key(key_path: Option<&Path>) -> Result<String> {
    let sk = load_user_signing_key(key_path)?;
    let prefix = if sk.is_legacy_ed25519() {
        USER_KEY_TOKEN_PREFIX
    } else {
        USER_KEY_TOKEN_PREFIX_V2
    };
    Ok(format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(&*sk.seed_bytes())
    ))
}

/// Decodes a `scu2_<base64>` or legacy `scu1_<base64>` user root key token into an `IdentitySigningKey`.
pub fn decode_user_root_key_token(token: &str) -> Result<IdentitySigningKey> {
    let trimmed = token
        .split_whitespace()
        .find(|w| w.starts_with(USER_KEY_TOKEN_PREFIX_V2) || w.starts_with(USER_KEY_TOKEN_PREFIX))
        .unwrap_or(token.trim());
    let (is_v2, b64) = if let Some(rest) = trimmed.strip_prefix(USER_KEY_TOKEN_PREFIX_V2) {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix(USER_KEY_TOKEN_PREFIX) {
        (false, rest)
    } else {
        anyhow::bail!(
            "user root key token must start with '{USER_KEY_TOKEN_PREFIX_V2}' or '{USER_KEY_TOKEN_PREFIX}'"
        );
    };
    let seed_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(b64.trim())
            .context("invalid base64 in user root key token")?,
    );
    let sk = IdentitySigningKey::from_seed_bytes(&seed_vec).map_err(|_| {
        anyhow::anyhow!("user root key token seed length or algorithm tag is invalid")
    })?;
    if is_v2 && sk.is_legacy_ed25519() {
        anyhow::bail!("scu2_ user root key token must decode to a 49-byte v2 hybrid seed");
    }
    if !is_v2 && !sk.is_legacy_ed25519() {
        anyhow::bail!("scu1_ user root key token must decode to a 32-byte Ed25519 seed");
    }
    Ok(sk)
}

/// Imports a `scu2_<base64>` or `scu1_<base64>` user root key token, verifying it against `client.toml` if this
/// workstation is already enrolled, and writes `user_key.toml`.
pub fn import_user_root_key(
    token: &str,
    key_path: Option<&Path>,
    config_path: Option<&Path>,
    force: bool,
) -> Result<KeygenOutcome> {
    let signing_key = decode_user_root_key_token(token)?;
    let pubkey_bytes = signing_key.public_key_bytes();
    let imported_user_id = derive_user_id(&pubkey_bytes);

    if let Ok(cfg) = ClientConfig::load(config_path) {
        if !cfg.grant.user_pubkey.is_empty()
            && cfg.grant.user_pubkey.as_slice() != pubkey_bytes.as_slice()
        {
            anyhow::bail!(
                "imported root key ({}) does not match this workstation's enrolled user ({}) in client.toml",
                imported_user_id,
                cfg.grant.user_id
            );
        }
    }

    save_user_signing_key(&signing_key, key_path, force)
}

pub fn load_user_signing_key(key_path: Option<&Path>) -> Result<IdentitySigningKey> {
    let path = match key_path {
        Some(p) => p.to_path_buf(),
        None => default_user_key_path()?,
    };
    let raw = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "failed to read user root key at {} (run `sshcast-client keygen` first)",
            path.display()
        )
    })?;
    let file: UserKeyFile =
        toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
    let seed_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(file.user_privkey_seed_b64.trim())
            .context("invalid base64 in user_privkey_seed_b64")?,
    );
    IdentitySigningKey::from_seed_bytes(&seed_vec).map_err(|_| {
        anyhow::anyhow!(
            "user_privkey_seed_b64 must decode to a 49-byte v2 hybrid seed or 32-byte Ed25519 seed"
        )
    })
}

pub fn load_user_cert(key_path: Option<&Path>, config_path: Option<&Path>) -> Option<UserCert> {
    if let Ok((_, file)) = UserKeyFile::load(key_path) {
        if let Some(tok) = &file.user_cert_token {
            if let Ok(cert) = decode_user_cert_token(tok) {
                return Some(cert);
            }
        }
    }
    if let Ok(cfg) = ClientConfig::load(config_path) {
        if let Some(cert) = cfg.grant.user_cert {
            return Some(cert);
        }
    }
    None
}

/// Imports an operator-signed `sc_cert_<base64>` certificate into `user_key.toml` (if present)
/// and updates `client.toml`'s `grant_proto_b64` (if present) so this workstation and all future
/// `grant-relay` / `grant-client` bundles carry the operator signature.
pub fn import_user_cert(
    cert_token: &str,
    key_path: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<(Option<PathBuf>, Option<PathBuf>, UserCert)> {
    let cert = decode_user_cert_token(cert_token)
        .context("failed to decode sc_cert_ user certificate token")?;
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_user_cert(&cert, &[], now_sec)
        .context("operator signature or expiration verification failed on user certificate")?;

    let canonical_token = encode_user_cert_token(&cert);
    let mut updated_key_path = None;
    let mut updated_cfg_path = None;

    if let Ok((kp, mut key_file)) = UserKeyFile::load(key_path) {
        let sk = load_user_signing_key(Some(&kp))?;
        let pk_bytes = sk.public_key_bytes();
        if cert.user_pubkey.as_slice() != pk_bytes.as_slice() {
            anyhow::bail!(
                "certificate user_pubkey ({}) does not match local user_key.toml ({})",
                derive_user_id(&cert.user_pubkey),
                key_file.user_id
            );
        }
        key_file.user_cert_token = Some(canonical_token);
        let toml_str =
            toml::to_string_pretty(&key_file).context("failed to serialize user_key.toml")?;
        atomic_write_private_file(&kp, &toml_str)?;
        updated_key_path = Some(kp);
    }

    if let Ok((cp, mut cfg_file)) = ClientConfigFile::load(config_path) {
        let grant_bytes = URL_SAFE_NO_PAD
            .decode(cfg_file.grant_proto_b64.trim())
            .context("invalid base64 in client.toml grant_proto_b64")?;
        let mut grant = NodeGrant::decode(grant_bytes.as_slice())
            .context("failed to decode NodeGrant in client.toml")?;
        if grant.user_pubkey.as_slice() != cert.user_pubkey.as_slice() {
            anyhow::bail!(
                "certificate user_pubkey ({}) does not match enrolled workstation user ({}) in {}",
                derive_user_id(&cert.user_pubkey),
                grant.user_id,
                cp.display()
            );
        }
        grant.user_cert = Some(cert.clone());
        let mut new_grant_bytes = Vec::new();
        grant
            .encode(&mut new_grant_bytes)
            .expect("prost encode cannot fail on Vec");
        cfg_file.grant_proto_b64 = URL_SAFE_NO_PAD.encode(new_grant_bytes);
        cfg_file.save(Some(&cp))?;
        updated_cfg_path = Some(cp);
    }

    if updated_key_path.is_none() && updated_cfg_path.is_none() {
        anyhow::bail!(
            "neither user_key.toml nor client.toml was found; run `sshcast-client keygen` first"
        );
    }

    Ok((updated_key_path, updated_cfg_path, cert))
}

/// Atomically persists a verified `UserCert` to `user_key.toml` and `client.toml` if present.
pub fn persist_user_cert(
    cert: &UserCert,
    key_path: Option<&Path>,
    config_path: Option<&Path>,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    let token = encode_user_cert_token(cert);
    let (kp, cp, _) = import_user_cert(&token, key_path, config_path)?;
    Ok((kp, cp))
}

/// Mints a signed `NodeGrant` and returns an `EnrollmentBundle` (`sc2_<base64>`) for a target relay or workstation.
pub fn mint_enrollment_bundle(
    user_signing_key: &IdentitySigningKey,
    node_id: &str,
    role: NodeRole,
    servers: Vec<String>,
    expires_in_days: u64,
) -> Result<EnrollmentBundle> {
    mint_enrollment_bundle_with_cert(
        user_signing_key,
        node_id,
        role,
        servers,
        expires_in_days,
        load_user_cert(None, None),
    )
}

pub fn mint_enrollment_bundle_with_cert(
    user_signing_key: &IdentitySigningKey,
    node_id: &str,
    role: NodeRole,
    servers: Vec<String>,
    expires_in_days: u64,
    user_cert: Option<UserCert>,
) -> Result<EnrollmentBundle> {
    if node_id.trim().is_empty() {
        anyhow::bail!("node_id cannot be empty");
    }
    if servers.is_empty() {
        anyhow::bail!("at least one --server URL or --domain is required");
    }

    let node_signing_key = IdentitySigningKey::generate();
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires_at_unix_sec = if expires_in_days == 0 {
        0
    } else {
        now_sec + expires_in_days * 86_400
    };

    let pub_bytes = user_signing_key.public_key_bytes();
    let verified_cert = user_cert.filter(|c| c.user_pubkey.as_slice() == pub_bytes.as_slice());

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: node_id.trim().to_string(),
        role: role as i32,
        node_pubkey: node_signing_key.public_key_bytes(),
        issued_at_unix_sec: now_sec,
        expires_at_unix_sec,
        user_signature: Vec::new(),
        user_cert: verified_cert,
    };
    sign_node_grant(&mut grant, user_signing_key);

    Ok(EnrollmentBundle::new(servers, node_signing_key, grant))
}

/// Writes `client.toml` from a client `EnrollmentBundle` (used by `grant-client` or `init --bundle`).
pub fn write_client_config_from_bundle(
    bundle: &EnrollmentBundle,
    config_path: Option<&Path>,
    force: bool,
) -> Result<PathBuf> {
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_node_grant(&bundle.grant, now_sec)
        .context("client bundle NodeGrant signature verification failed")?;

    if bundle.grant.role != NodeRole::Client as i32 {
        anyhow::bail!(
            "enrollment bundle role is not CLIENT (got {})",
            bundle.grant.role
        );
    }

    let path = match config_path {
        Some(p) => p.to_path_buf(),
        None => default_client_config_path()?,
    };

    if path.exists() && !force {
        anyhow::bail!(
            "client config already exists at {} (pass --bundle-only to mint a bundle for another machine, or --force to overwrite)",
            path.display()
        );
    }

    let cfg_file = ClientConfigFile::from_bundle(bundle);
    let toml_str = toml::to_string_pretty(&cfg_file).context("failed to serialize client.toml")?;
    atomic_write_private_file(&path, &toml_str)?;

    Ok(path)
}

/// Encodes an `EnrollmentBundle` into its `sc2_<base64>` (or legacy `sc1_<base64>`) token string.
/// If `bundle.grant.role == CLIENT` and `include_user_root_key` is `Some`, appends `.rk_<base64_seed>`
/// so the secondary workstation also receives `user_key.toml` upon initialization.
pub fn encode_enrollment_bundle_token(
    bundle: &EnrollmentBundle,
    include_user_root_key: Option<&IdentitySigningKey>,
) -> Result<String> {
    let base_token = bundle.encode().context("failed to encode enrollment bundle")?;
    if bundle.grant.role == NodeRole::Client as i32 {
        if let Some(user_sk) = include_user_root_key {
            let rk_b64 = URL_SAFE_NO_PAD.encode(&*user_sk.seed_bytes());
            return Ok(format!("{base_token}{BUNDLE_ROOT_KEY_SUFFIX_SEP}{rk_b64}"));
        }
    }
    Ok(base_token)
}

/// Decodes a `sc2_<base64>` or legacy `sc1_<base64>` client bundle token, optionally extracting an embedded
/// `.rk_<base64_seed>` user root signing key and verifying that it matches `bundle.grant.user_pubkey`.
pub fn decode_enrollment_bundle_token(
    token: &str,
) -> Result<(EnrollmentBundle, Option<IdentitySigningKey>)> {
    let trimmed = token
        .split_whitespace()
        .find(|w| w.starts_with(BUNDLE_PREFIX_V2) || w.starts_with(BUNDLE_PREFIX))
        .unwrap_or(token.trim());

    let (base_token, rk_part) = match trimmed.split_once(BUNDLE_ROOT_KEY_SUFFIX_SEP) {
        Some((b, r)) => (b, Some(r)),
        None => (trimmed, None),
    };

    let bundle = EnrollmentBundle::decode(base_token)
        .context("failed to decode enrollment bundle (expected sc2_ or sc1_ token)")?;

    let root_key = if let Some(rk_b64) = rk_part {
        let seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(rk_b64.trim())
                .context("invalid base64 in embedded .rk_ root key suffix")?,
        );
        let sk = IdentitySigningKey::from_seed_bytes(&seed_vec).map_err(|_| {
            anyhow::anyhow!(
                "embedded .rk_ root key seed must decode to a 49-byte v2 hybrid seed or 32-byte Ed25519 seed"
            )
        })?;
        if sk.public_key_bytes().as_slice() != bundle.grant.user_pubkey.as_slice() {
            anyhow::bail!(
                "embedded .rk_ root key does not match the bundle's NodeGrant user_pubkey"
            );
        }
        Some(sk)
    } else {
        None
    };

    Ok((bundle, root_key))
}

/// Writes `client.toml` from a client `EnrollmentBundle` and, if an embedded user root `IdentitySigningKey`
/// is provided, also writes `user_key.toml`.
pub fn write_client_config_and_optional_root_key(
    bundle: &EnrollmentBundle,
    root_key: Option<&IdentitySigningKey>,
    config_path: Option<&Path>,
    key_path: Option<&Path>,
    force: bool,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let cfg_out = write_client_config_from_bundle(bundle, config_path, force)?;
    let key_out = if let Some(sk) = root_key {
        let effective_key_path = key_path.map(Path::to_path_buf).or_else(|| {
            config_path.and_then(|c| c.parent().map(|p| p.join("user_key.toml")))
        });
        let out = save_user_signing_key(sk, effective_key_path.as_deref(), true)?;
        if let Some(cert) = &bundle.grant.user_cert {
            let tok = encode_user_cert_token(cert);
            let _ = import_user_cert(&tok, Some(&out.key_path), Some(&cfg_out));
        }
        Some(out.key_path)
    } else {
        None
    };
    Ok((cfg_out, key_out))
}
