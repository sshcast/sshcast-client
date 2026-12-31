use crate::pairing::{
    compute_pairing_sas_code, create_encrypted_pairing_handoff_with_entropy,
    decrypt_recovery_vault, decrypt_recovery_vault_with_derived_key, derive_recovery_vault_key,
    encrypt_recovery_vault_with_derived_key, encrypt_recovery_vault_with_entropy,
    parse_user_pubkey_token, PairingHandoffEnvelope, RecoveryVaultBlob, RequesterPairingKeys,
    ScryptParams, VaultDecryptError, PAIRING_KEM_HYBRID_P384_MLKEM768, V2_PAIR_REQ_PUB_LEN,
};
use crate::prompt::PromptDetails;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sshcast_proto::bundle::{
    decode_user_cert_token, EnrollmentBundle, BUNDLE_PREFIX, BUNDLE_PREFIX_V2,
};
use sshcast_proto::crypto::{
    canonical_delete_account_bytes, create_node_auth_with_nonce, derive_user_id,
    format_user_pubkey_token, sign_node_grant, sign_sign_response, validate_public_key_bytes,
    verify_node_grant, verify_relay_zellij_status, verify_sign_request_e2ee, verify_user_cert,
    CryptoError, IdentitySigningKey, V2_MASTER_SEED_LEN,
};
use sshcast_proto::e2ee::{
    derive_key_routing_tag, derive_user_e2ee_keys, identities_aad,
    seal_hybrid_envelope_with_entropy, seal_symmetric_envelope_with_nonce, sign_request_aad,
    sign_response_aad, validate_hybrid_kem_pubkey, zellij_status_aad, HybridKemKeypair,
    AEAD_NONCE_LEN, SYMMETRIC_KEY_LEN,
};
use sshcast_proto::ssh::{parse_public_key_blob, parse_ssh_auth_context, LoadedSshKey};
use sshcast_proto::v1::{
    client_stream_message, server_stream_message, ClientStreamMessage, NodeGrant, NodeRole,
    PublicKey, PublicKeyListPayload, RelayZellijStatusPayload, ServerStreamMessage, SignAck,
    SignRequest, SignRequestPayload, SignResponse, SignResponsePayload, WorkstationStatus,
};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmHeldKeyInfo {
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub authorized_key_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmAncestorInfo {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmSignRequestInfo {
    pub request_id: String,
    pub timestamp_unix_ms: u64,
    pub verified_node_id: String,
    pub hostname: String,
    pub uid: u32,
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    pub cwd: String,
    pub primary_tool: String,
    pub primary_cmdline: String,
    pub ancestry_chain: String,
    pub key_summary: String,
    pub ancestors: Vec<WasmAncestorInfo>,
    pub is_userauth_request: bool,
    pub target_username: String,
    pub service_name: String,
    pub pubkey_algorithm: String,
    pub key_fingerprint: String,
    pub key_comment: String,
    pub has_matching_key: bool,
}

struct WasmPendingEnrollment {
    servers: Vec<String>,
    operator_url: String,
    node_name: String,
    candidate_user_sk: IdentitySigningKey,
    pairing_keys: Option<RequesterPairingKeys>,
}

#[derive(Default)]
pub struct WasmWorkstationEngine {
    bundle: Option<EnrollmentBundle>,
    user_signing_key: Option<IdentitySigningKey>,
    pending_enrollment: Option<WasmPendingEnrollment>,
    keys: Vec<LoadedSshKey>,
    pending_requests: HashMap<String, (SignRequest, Vec<u8>)>,
    nonce_counter: u64,
    last_result_bytes: Vec<u8>,
}

impl WasmWorkstationEngine {
    pub fn new() -> Self {
        Self::default()
    }

    fn maybe_upgrade_bundle_v3(&mut self) -> bool {
        let (Some(bundle), Some(sk)) = (self.bundle.as_mut(), self.user_signing_key.as_ref()) else {
            return false;
        };
        if bundle.grant.user_pubkey.as_slice() != sk.public_key_bytes().as_slice() {
            return false;
        }
        let grant_missing_enc = validate_hybrid_kem_pubkey(&bundle.grant.user_enc_pubkey).is_err();
        let need_enc_seed = bundle.user_enc_seed_b64.is_none();
        let need_id_key = bundle.identities_key_b64.is_none();
        if !grant_missing_enc && !need_enc_seed && !need_id_key {
            return false;
        }
        let e2ee = derive_user_e2ee_keys(&sk.seed_bytes());
        if grant_missing_enc {
            bundle.grant.user_enc_pubkey = e2ee.user_enc_keypair.public_key_bytes();
            sign_node_grant(&mut bundle.grant, sk);
        }
        if need_enc_seed {
            bundle.user_enc_seed_b64 = Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed));
        }
        if need_id_key {
            bundle.identities_key_b64 = Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key));
        }
        true
    }

    fn deterministic_entropy(&mut self, domain: &[u8], out: &mut [u8]) {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let mut offset = 0usize;
        let mut block_idx = 0u64;
        while offset < out.len() {
            let mut h = Sha256::new();
            h.update(domain);
            h.update(self.nonce_counter.to_be_bytes());
            h.update(block_idx.to_be_bytes());
            if let Some(ref b) = self.bundle {
                h.update(&b.grant.node_pubkey);
            }
            let digest = h.finalize();
            let take = (out.len() - offset).min(32);
            out[offset..offset + take].copy_from_slice(&digest[..take]);
            offset += take;
            block_idx = block_idx.wrapping_add(1);
        }
    }

    fn resolve_e2ee_keys(&self) -> Result<(HybridKemKeypair, Zeroizing<[u8; SYMMETRIC_KEY_LEN]>), String> {
        if let Some(ref b) = self.bundle {
            if let (Some(ref enc_b64), Some(ref id_b64)) =
                (&b.user_enc_seed_b64, &b.identities_key_b64)
            {
                let enc_raw = Zeroizing::new(Self::decode_b64_bytes(enc_b64, "user_enc_seed_b64")?);
                let id_raw = Zeroizing::new(Self::decode_b64_bytes(id_b64, "identities_key_b64")?);
                if enc_raw.len() == 32 && id_raw.len() == SYMMETRIC_KEY_LEN {
                    let mut enc_arr = Zeroizing::new([0u8; 32]);
                    enc_arr.copy_from_slice(&enc_raw);
                    let mut id_arr = Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
                    id_arr.copy_from_slice(&id_raw);
                    return Ok((HybridKemKeypair::from_seed_32(&enc_arr), id_arr));
                }
            }
        }
        if let Some(ref sk) = self.user_signing_key {
            let derived = derive_user_e2ee_keys(&sk.seed_bytes());
            return Ok((derived.user_enc_keypair, derived.identities_key));
        }
        Err("Missing v3 E2EE user encryption keys; re-enroll or import a v0.3.0 bundle".to_string())
    }

    fn format_user_root_key_token(sk: &IdentitySigningKey) -> String {
        let prefix = if sk.is_legacy_ed25519() {
            "scu1_"
        } else {
            "scu2_"
        };
        let seed = sk.seed_bytes();
        format!("{prefix}{}", URL_SAFE_NO_PAD.encode(&*seed))
    }

    fn decode_b64_bytes_field(req: &Value, field: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let raw = req
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if raw.is_empty() {
            return Err(format!("Missing required base64 field '{field}'"));
        }
        Self::decode_b64_bytes(raw, field).map(Zeroizing::new)
    }

    fn decode_identity_seed_field(
        req: &Value,
        field: &str,
    ) -> Result<IdentitySigningKey, String> {
        let raw_bytes = Self::decode_b64_bytes_field(req, field)?;
        if raw_bytes.len() == V2_MASTER_SEED_LEN {
            let arr: &[u8; V2_MASTER_SEED_LEN] = raw_bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("{field}: expected {V2_MASTER_SEED_LEN}-byte seed"))?;
            return Ok(IdentitySigningKey::from_v2_master_seed(arr));
        }
        IdentitySigningKey::from_seed_bytes(&raw_bytes)
            .map_err(|e| format!("{field} must decode to a 48/49-byte v2 or 32-byte v1 seed ({e})"))
    }

    fn held_key_info(k: &LoadedSshKey) -> WasmHeldKeyInfo {
        let authorized_key_line = format!(
            "{} {} {}",
            k.key_type(),
            STANDARD.encode(k.key_blob()),
            k.comment()
        )
        .trim()
        .to_string();
        WasmHeldKeyInfo {
            key_type: k.key_type().to_string(),
            fingerprint_sha256: k.fingerprint_sha256().to_string(),
            comment: k.comment().to_string(),
            authorized_key_line,
        }
    }

    fn key_summaries(&self) -> Vec<WasmHeldKeyInfo> {
        self.keys.iter().map(Self::held_key_info).collect()
    }

    fn public_keys(&self) -> Vec<PublicKey> {
        self.keys
            .iter()
            .map(|k| k.public_key_proto())
            .collect()
    }

    fn decode_b64_bytes(raw: &str, field: &str) -> Result<Vec<u8>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("Missing required base64 field '{field}'"));
        }
        STANDARD
            .decode(trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
            .map_err(|e| format!("Invalid base64 in '{field}': {e}"))
    }

    fn decode_b64_fixed<const N: usize>(req: &Value, field: &str) -> Result<[u8; N], String> {
        let raw = req.get(field).and_then(Value::as_str).unwrap_or("");
        let mut vec = Self::decode_b64_bytes(raw, field)?;
        if vec.len() != N {
            return Err(format!(
                "Field '{field}' must decode to {N} bytes (got {})",
                vec.len()
            ));
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&vec);
        zeroize::Zeroize::zeroize(&mut vec);
        Ok(arr)
    }

    fn extract_optional_root_key_suffix(
        bundle_str: &str,
        expected_user_pubkey: &[u8],
    ) -> Result<Option<IdentitySigningKey>, String> {
        let candidate = bundle_str
            .split_whitespace()
            .find(|w| w.starts_with(BUNDLE_PREFIX_V2) || w.starts_with(BUNDLE_PREFIX))
            .unwrap_or(bundle_str.trim());
        let cleaned: String = candidate.chars().filter(|c| !c.is_whitespace()).collect();
        let Some((_, rk_part)) = cleaned.split_once(".rk_") else {
            return Ok(None);
        };
        let seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(rk_part.trim().trim_end_matches('='))
                .map_err(|e| format!("Invalid base64 in embedded .rk_ root key suffix: {e}"))?,
        );
        let sk = IdentitySigningKey::from_seed_bytes(&seed_vec).map_err(|_| {
            "Embedded .rk_ root key seed must decode to a 49-byte v2 or 32-byte v1 seed".to_string()
        })?;
        if sk.public_key_bytes().as_slice() != expected_user_pubkey {
            return Err(
                "Embedded .rk_ root key does not match the bundle's NodeGrant user_pubkey"
                    .to_string(),
            );
        }
        Ok(Some(sk))
    }

    fn user_pubkey_token_bytes(pk: &[u8]) -> String {
        format_user_pubkey_token(pk).unwrap_or_else(|_| format!("sc_pub_{}", hex::encode(pk)))
    }

    fn build_bundle_summary_json(
        bundle: &EnrollmentBundle,
        user_cert_expired: bool,
        has_user_root_key: bool,
    ) -> Value {
        let coordinator_url = bundle.servers.first().cloned().unwrap_or_default();
        let ws_url = Self::derive_ws_url(&coordinator_url);
        let dns_domains: Vec<String> = bundle
            .servers
            .iter()
            .filter_map(|s| sshcast_proto::dns::is_dns_discovery_entry(s))
            .collect();
        let has_user_cert = bundle.grant.user_cert.is_some();
        let cert_issued_at_unix_sec = bundle
            .grant
            .user_cert
            .as_ref()
            .map(|c| c.issued_at_unix_sec)
            .unwrap_or(0);
        let cert_expires_at_unix_sec = bundle
            .grant
            .user_cert
            .as_ref()
            .map(|c| c.expires_at_unix_sec)
            .unwrap_or(0);
        json!({
            "ok": true,
            "bundle_str": bundle.encode().unwrap_or_default(),
            "coordinator_url": coordinator_url,
            "ws_url": ws_url,
            "servers": bundle.servers,
            "dns_domains": dns_domains,
            "has_user_cert": has_user_cert,
            "user_cert_expired": user_cert_expired,
            "cert_issued_at_unix_sec": cert_issued_at_unix_sec,
            "cert_expires_at_unix_sec": cert_expires_at_unix_sec,
            "user_id": bundle.grant.user_id,
            "user_pubkey_token": Self::user_pubkey_token_bytes(&bundle.grant.user_pubkey),
            "node_id": bundle.grant.node_id,
            "role": "CLIENT",
            "issued_at_unix_sec": bundle.grant.issued_at_unix_sec,
            "expires_at_unix_sec": bundle.grant.expires_at_unix_sec,
            "has_user_root_key": has_user_root_key,
        })
    }

    fn cert_needs_renewal_at(cert: Option<&sshcast_proto::v1::UserCert>, now_unix_sec: u64) -> bool {
        let Some(cert) = cert else {
            return true;
        };
        if cert.expires_at_unix_sec == 0 {
            return false;
        }
        if now_unix_sec >= cert.expires_at_unix_sec {
            return true;
        }
        let remaining = cert.expires_at_unix_sec - now_unix_sec;
        let total = cert
            .expires_at_unix_sec
            .saturating_sub(cert.issued_at_unix_sec);
        let half = total / 2;
        let threshold = if total >= 7200 { half.max(3600) } else { half };
        remaining <= threshold
    }

    fn build_operator_node_auth_b64(
        &mut self,
        now_unix_ms: u64,
        explicit_nonce_b64: Option<&str>,
    ) -> Result<String, String> {
        let Some(bundle) = &self.bundle else {
            return Err("No enrollment bundle configured in WASM engine".to_string());
        };
        let nonce = if let Some(raw_nonce) = explicit_nonce_b64.filter(|s| !s.trim().is_empty()) {
            Self::decode_b64_bytes(raw_nonce, "nonce_b64")?
        } else {
            self.nonce_counter = self.nonce_counter.wrapping_add(1);
            let mut h = Sha256::new();
            h.update(b"sshcast-wasm-renew-nonce-v1");
            h.update(now_unix_ms.to_be_bytes());
            h.update(self.nonce_counter.to_be_bytes());
            h.update(&bundle.grant.node_pubkey);
            h.finalize()[..16].to_vec()
        };

        let mut grant_no_cert = bundle.grant.clone();
        grant_no_cert.user_cert = None;
        let auth = create_node_auth_with_nonce(
            grant_no_cert,
            &bundle.node_signing_key,
            now_unix_ms,
            nonce,
        )
        .map_err(|e| e.to_string())?;
        Ok(STANDARD.encode(auth.encode_to_vec()))
    }

    fn derive_ws_url(server_url: &str) -> String {
        let trimmed = server_url.trim().trim_end_matches('/');
        if let Some(rest) = trimmed.strip_prefix("https://") {
            format!("wss://{rest}/ws/workstation")
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            format!("ws://{rest}/ws/workstation")
        } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
            if trimmed.ends_with("/ws/workstation") {
                trimmed.to_string()
            } else {
                format!("{trimmed}/ws/workstation")
            }
        } else {
            format!("wss://{trimmed}/ws/workstation")
        }
    }

    fn parse_user_root_key_token(raw: &str) -> Result<IdentitySigningKey, String> {
        let trimmed = raw
            .split_whitespace()
            .find(|w| w.starts_with("scu2_") || w.starts_with("scu1_"))
            .unwrap_or_else(|| raw.trim());
        let (is_v2, b64) = if let Some(rest) = trimmed.strip_prefix("scu2_") {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix("scu1_") {
            (false, rest)
        } else {
            return Err("User root key token must start with 'scu2_' or 'scu1_'".to_string());
        };
        let seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64.trim().trim_end_matches('='))
                .map_err(|e| format!("Invalid base64 in user root key token: {e}"))?,
        );
        let sk = IdentitySigningKey::from_seed_bytes(&seed_vec)
            .map_err(|_| "User root key token seed length or algorithm tag is invalid".to_string())?;
        if is_v2 && sk.is_legacy_ed25519() {
            return Err("scu2_ token must decode to a 49-byte v2 hybrid seed".to_string());
        }
        if !is_v2 && !sk.is_legacy_ed25519() {
            return Err("scu1_ token must decode to a 32-byte Ed25519 seed".to_string());
        }
        Ok(sk)
    }

    fn parse_and_verify_client_bundle(
        bundle_str: &str,
        now_unix_sec: u64,
    ) -> Result<(EnrollmentBundle, bool, Option<IdentitySigningKey>), String> {
        let bundle = EnrollmentBundle::decode(bundle_str)
            .map_err(|e| format!("Invalid enrollment bundle: {e}"))?;
        let mut user_cert_expired = false;
        if let Err(e) = verify_node_grant(&bundle.grant, now_unix_sec) {
            if e == CryptoError::UserCertExpired {
                let mut grant_no_cert = bundle.grant.clone();
                grant_no_cert.user_cert = None;
                verify_node_grant(&grant_no_cert, now_unix_sec)
                    .map_err(|e2| format!("Node grant verification failed: {e2}"))?;
                user_cert_expired = true;
            } else {
                return Err(format!("Node grant verification failed: {e}"));
            }
        }
        if bundle.grant.role != NodeRole::Client as i32 {
            return Err(
                "Enrollment bundle has RELAY role; browser workstation requires a CLIENT bundle"
                    .to_string(),
            );
        }
        let rk_opt =
            Self::extract_optional_root_key_suffix(bundle_str, &bundle.grant.user_pubkey)?;
        Ok((bundle, user_cert_expired, rk_opt))
    }

    pub fn call_value(&mut self, req: Value) -> Value {
        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        match op {
            "parse_bundle" | "set_bundle" => {
                let bundle_str = req
                    .get("bundle_str")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let (bundle, user_cert_expired, rk_opt) =
                    match Self::parse_and_verify_client_bundle(bundle_str, now_unix_sec) {
                        Ok(v) => v,
                        Err(e) => {
                            return json!({
                                "ok": false,
                                "error": e,
                            })
                        }
                    };
                let same_existing_rk = self
                    .user_signing_key
                    .as_ref()
                    .map(|sk| sk.public_key_bytes().as_slice() == bundle.grant.user_pubkey.as_slice())
                    .unwrap_or(false);
                let has_user_root_key = rk_opt.is_some() || same_existing_rk;
                if op == "set_bundle" {
                    if let Some(sk) = rk_opt {
                        self.user_signing_key = Some(sk);
                    } else if !same_existing_rk {
                        self.user_signing_key = None;
                    }
                    self.bundle = Some(bundle);
                    let _ = self.maybe_upgrade_bundle_v3();
                    let upgraded_bundle = self.bundle.as_ref().expect("just set");
                    return Self::build_bundle_summary_json(
                        upgraded_bundle,
                        user_cert_expired,
                        has_user_root_key,
                    );
                }
                Self::build_bundle_summary_json(&bundle, user_cert_expired, has_user_root_key)
            }
            "get_identity_status" => {
                let has_user_root_key = self.user_signing_key.is_some();
                if let Some(b) = &self.bundle {
                    let cert = b.grant.user_cert.as_ref();
                    json!({
                        "ok": true,
                        "has_bundle": true,
                        "has_user_root_key": has_user_root_key,
                        "user_id": b.grant.user_id,
                        "user_pubkey_token": Self::user_pubkey_token_bytes(&b.grant.user_pubkey),
                        "node_id": b.grant.node_id,
                        "servers": b.servers,
                        "has_user_cert": cert.is_some(),
                        "cert_issued_at_unix_sec": cert.map(|c| c.issued_at_unix_sec).unwrap_or(0),
                        "cert_expires_at_unix_sec": cert.map(|c| c.expires_at_unix_sec).unwrap_or(0),
                    })
                } else if let Some(sk) = &self.user_signing_key {
                    let pk = sk.public_key_bytes();
                    json!({
                        "ok": true,
                        "has_bundle": false,
                        "has_user_root_key": true,
                        "user_id": derive_user_id(&pk),
                        "user_pubkey_token": Self::user_pubkey_token_bytes(&pk),
                        "node_id": "",
                        "servers": [],
                        "has_user_cert": false,
                        "cert_issued_at_unix_sec": 0,
                        "cert_expires_at_unix_sec": 0,
                    })
                } else {
                    json!({
                        "ok": true,
                        "has_bundle": false,
                        "has_user_root_key": false,
                        "user_id": "",
                        "user_pubkey_token": "",
                        "node_id": "",
                        "servers": [],
                        "has_user_cert": false,
                        "cert_issued_at_unix_sec": 0,
                        "cert_expires_at_unix_sec": 0,
                    })
                }
            }
            "import_user_root_key" => {
                let raw = req.get("token").and_then(Value::as_str).unwrap_or("");
                let sk = match Self::parse_user_root_key_token(raw) {
                    Ok(s) => s,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": e,
                        })
                    }
                };
                let pk = sk.public_key_bytes();
                let user_id = derive_user_id(&pk);
                if let Some(b) = &self.bundle {
                    if b.grant.user_pubkey.as_slice() != pk.as_slice() {
                        return json!({
                            "ok": false,
                            "error": format!(
                                "Imported root key ({user_id}) does not match loaded bundle user ({})",
                                b.grant.user_id
                            )
                        });
                    }
                }
                self.user_signing_key = Some(sk);
                let bundle_upgraded = self.maybe_upgrade_bundle_v3();
                json!({
                    "ok": true,
                    "user_id": user_id,
                    "user_pubkey_token": Self::user_pubkey_token_bytes(&pk),
                    "has_user_root_key": true,
                    "bundle_upgraded": bundle_upgraded,
                })
            }
            "export_user_root_key" => {
                let Some(sk) = &self.user_signing_key else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in WASM memory"
                    });
                };
                let pk = sk.public_key_bytes();
                let token = Self::format_user_root_key_token(sk);
                json!({
                    "ok": true,
                    "root_key_token": token,
                    "user_id": derive_user_id(&pk),
                    "user_pubkey_token": Self::user_pubkey_token_bytes(&pk),
                })
            }
            "export_workstation_state" => {
                let bundle_str = self
                    .bundle
                    .as_ref()
                    .and_then(|b| b.encode().ok());
                let user_root_key_token = self
                    .user_signing_key
                    .as_ref()
                    .map(Self::format_user_root_key_token);
                let ssh_keys_pem: Vec<String> =
                    self.keys.iter().map(|k| k.to_openssh_pem()).collect();
                json!({
                    "ok": true,
                    "state": {
                        "schema_version": 1,
                        "bundle_str": bundle_str,
                        "user_root_key_token": user_root_key_token,
                        "ssh_keys_pem": ssh_keys_pem,
                    }
                })
            }
            "import_workstation_state" => {
                let Some(state_obj) = req.get("state").and_then(Value::as_object) else {
                    return json!({
                        "ok": false,
                        "error": "Missing required 'state' object"
                    });
                };
                if let Some(ver) = state_obj.get("schema_version") {
                    if ver.as_u64() != Some(1) {
                        return json!({
                            "ok": false,
                            "error": format!("Unsupported workstation state schema_version: {ver}")
                        });
                    }
                }
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);

                let bundle_raw = state_obj
                    .get("bundle_str")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (parsed_bundle, user_cert_expired, rk_from_bundle) =
                    if let Some(bundle_str) = bundle_raw {
                        match Self::parse_and_verify_client_bundle(bundle_str, now_unix_sec) {
                            Ok((b, exp, rk)) => (Some(b), exp, rk),
                            Err(e) => {
                                return json!({
                                    "ok": false,
                                    "error": e,
                                })
                            }
                        }
                    } else {
                        (None, false, None)
                    };

                let rk_raw = state_obj
                    .get("user_root_key_token")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let rk_from_token = if let Some(tok) = rk_raw {
                    match Self::parse_user_root_key_token(tok) {
                        Ok(sk) => Some(sk),
                        Err(e) => {
                            return json!({
                                "ok": false,
                                "error": e,
                            })
                        }
                    }
                } else {
                    None
                };

                let final_rk = rk_from_token.or(rk_from_bundle);
                if let (Some(bundle), Some(rk)) = (&parsed_bundle, &final_rk) {
                    let pk = rk.public_key_bytes();
                    if bundle.grant.user_pubkey.as_slice() != pk.as_slice() {
                        return json!({
                            "ok": false,
                            "error": format!(
                                "Saved user root key ({}) does not match saved bundle user ({})",
                                derive_user_id(&pk),
                                bundle.grant.user_id
                            )
                        });
                    }
                }

                let mut imported_keys: Vec<LoadedSshKey> = Vec::new();
                let mut key_errors: Vec<String> = Vec::new();
                if let Some(arr) = state_obj.get("ssh_keys_pem").and_then(Value::as_array) {
                    for (idx, item) in arr.iter().enumerate() {
                        let Some(pem) = item.as_str() else {
                            key_errors.push(format!("key[{idx}]: expected PEM string"));
                            continue;
                        };
                        match LoadedSshKey::parse_openssh_pem(pem, None) {
                            Ok(key) => {
                                if let Some(existing) = imported_keys
                                    .iter_mut()
                                    .find(|k| k.key_blob() == key.key_blob())
                                {
                                    *existing = key;
                                } else {
                                    imported_keys.push(key);
                                }
                            }
                            Err(e) => {
                                key_errors.push(format!("key[{idx}]: {e}"));
                            }
                        }
                    }
                }

                self.bundle = parsed_bundle;
                self.user_signing_key = final_rk;
                let bundle_upgraded = self.maybe_upgrade_bundle_v3();
                self.keys = imported_keys;
                self.pending_enrollment = None;
                self.pending_requests.clear();

                let has_bundle = self.bundle.is_some();
                let has_user_root_key = self.user_signing_key.is_some();
                let bundle_summary = self
                    .bundle
                    .as_ref()
                    .map(|b| Self::build_bundle_summary_json(b, user_cert_expired, has_user_root_key));

                json!({
                    "ok": true,
                    "bundle": bundle_summary,
                    "has_bundle": has_bundle,
                    "has_user_root_key": has_user_root_key,
                    "bundle_upgraded": bundle_upgraded,
                    "keys": self.key_summaries(),
                    "key_errors": key_errors,
                })
            }
            "clear_identity" => {
                let clear_keys = req
                    .get("clear_keys")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                self.bundle = None;
                self.user_signing_key = None;
                self.pending_enrollment = None;
                self.pending_requests.clear();
                if clear_keys {
                    self.keys.clear();
                }
                zeroize::Zeroize::zeroize(&mut self.last_result_bytes);
                json!({
                    "ok": true,
                    "keys_cleared": clear_keys,
                })
            }
            "build_renew_node_auth" | "build_operator_node_auth" => {
                let now_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let nonce_b64 = req.get("nonce_b64").and_then(Value::as_str);
                match self.build_operator_node_auth_b64(now_unix_ms, nonce_b64) {
                    Ok(node_auth_proto_b64) => json!({
                        "ok": true,
                        "node_auth_proto_b64": node_auth_proto_b64,
                    }),
                    Err(e) => json!({
                        "ok": false,
                        "error": e,
                    }),
                }
            }
            "begin_github_enrollment" => {
                let servers: Vec<String> = req
                    .get("servers")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .unwrap_or_else(|| vec!["sshcast.net".to_string()]);
                let operator_url = req
                    .get("operator_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches('/')
                    .to_string();
                let node_name = req
                    .get("node_name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "browser-workstation".to_string());
                let reuse_existing = req
                    .get("reuse_existing_root_key")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let candidate_user_sk = if reuse_existing {
                    if let Some(existing) = &self.user_signing_key {
                        existing.clone()
                    } else {
                        match Self::decode_identity_seed_field(&req, "candidate_user_seed_b64") {
                            Ok(sk) => sk,
                            Err(e) => return json!({ "ok": false, "error": e }),
                        }
                    }
                } else {
                    match Self::decode_identity_seed_field(&req, "candidate_user_seed_b64") {
                        Ok(sk) => sk,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    }
                };

                let node_seed = match Self::decode_b64_bytes_field(&req, "node_seed_b64") {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let eph_secret = match Self::decode_b64_bytes_field(&req, "eph_secret_b64") {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let pairing_keys = match RequesterPairingKeys::from_seeds(&node_seed, &eph_secret) {
                    Ok(pk) => pk,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let user_pubkey =
                    Self::user_pubkey_token_bytes(&candidate_user_sk.public_key_bytes());
                let start_body = json!({
                    "user_pubkey": user_pubkey,
                    "supports_pairing": true,
                    "node_name": node_name,
                    "os_name": "browser-wasm",
                    "node_pubkey_b64": pairing_keys.node_pubkey_b64(),
                    "eph_x25519_pub_b64": pairing_keys.eph_x25519_pub_b64(),
                });

                self.pending_enrollment = Some(WasmPendingEnrollment {
                    servers,
                    operator_url,
                    node_name,
                    candidate_user_sk,
                    pairing_keys: Some(pairing_keys),
                });

                json!({
                    "ok": true,
                    "start_body": start_body,
                })
            }
            "cancel_pending_enrollment" => {
                self.pending_enrollment = None;
                json!({ "ok": true })
            }
            "compute_pairing_sas" => {
                let Some(pending) = &self.pending_enrollment else {
                    return json!({
                        "ok": false,
                        "error": "No pending GitHub enrollment in WASM engine"
                    });
                };
                let Some(pk_keys) = &pending.pairing_keys else {
                    return json!({
                        "ok": false,
                        "error": "Pending pairing keys were already consumed"
                    });
                };
                let raw_pub = req
                    .get("existing_user_pubkey")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let existing_pk = match parse_user_pubkey_token(raw_pub) {
                    Ok(pk) => pk,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                json!({
                    "ok": true,
                    "sas_code": pk_keys.sas_code(&existing_pk),
                    "existing_user_id": derive_user_id(&existing_pk),
                })
            }
            "finalize_approved_enrollment" => {
                let cert_token = req
                    .get("cert_token")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let explicit_node_sk = req
                    .get("node_seed_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| Self::decode_identity_seed_field(&req, "node_seed_b64"))
                    .transpose();
                let explicit_node_sk = match explicit_node_sk {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let Some(pending) = &self.pending_enrollment else {
                    return json!({
                        "ok": false,
                        "error": "No pending GitHub enrollment in WASM engine"
                    });
                };
                let cert = match decode_user_cert_token(cert_token) {
                    Ok(c) => c,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid user certificate token: {e}")
                        })
                    }
                };
                let expected_user_pk = pending.candidate_user_sk.public_key_bytes();
                if let Err(e) = verify_user_cert(&cert, &expected_user_pk, now_unix_sec) {
                    return json!({
                        "ok": false,
                        "error": format!("Operator certificate verification failed: {e}")
                    });
                }
                let node_sk = if let Some(sk) = explicit_node_sk {
                    sk
                } else if let Some(pk) = &pending.pairing_keys {
                    pk.node_signing_key().clone()
                } else {
                    return json!({
                        "ok": false,
                        "error": "Missing workstation node signing key for enrollment"
                    });
                };

                let pending = self.pending_enrollment.take().expect("checked above");
                let e2ee = derive_user_e2ee_keys(&pending.candidate_user_sk.seed_bytes());
                let mut grant = NodeGrant {
                    user_id: String::new(),
                    user_pubkey: Vec::new(),
                    node_id: pending.node_name,
                    role: NodeRole::Client as i32,
                    node_pubkey: node_sk.public_key_bytes(),
                    issued_at_unix_sec: now_unix_sec,
                    expires_at_unix_sec: 0,
                    user_signature: Vec::new(),
                    user_cert: Some(cert),
                    user_enc_pubkey: e2ee.user_enc_keypair.public_key_bytes(),
                };
                sign_node_grant(&mut grant, &pending.candidate_user_sk);
                let bundle = EnrollmentBundle::new_with_e2ee(
                    pending.servers,
                    node_sk,
                    grant,
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
                );
                let mut resp = Self::build_bundle_summary_json(&bundle, false, true);
                if let Value::Object(ref mut map) = resp {
                    map.insert("operator_url".to_string(), Value::String(pending.operator_url));
                }
                self.user_signing_key = Some(pending.candidate_user_sk);
                self.bundle = Some(bundle);
                resp
            }
            "complete_paired_enrollment" => {
                let pairing_id = req
                    .get("pairing_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let raw_pub = req
                    .get("existing_user_pubkey")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let existing_user_pubkey = match parse_user_pubkey_token(raw_pub) {
                    Ok(pk) => pk,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let envelope = PairingHandoffEnvelope {
                    approver_eph_x25519_pub_b64: req
                        .get("approver_eph_x25519_pub_b64")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    approver_signature_b64: req
                        .get("approver_signature_b64")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    handoff_nonce_b64: req
                        .get("handoff_nonce_b64")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    encrypted_handoff_b64: req
                        .get("encrypted_handoff_b64")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                };

                let Some(pending) = self.pending_enrollment.take() else {
                    return json!({
                        "ok": false,
                        "error": "No pending GitHub enrollment in WASM engine"
                    });
                };
                let Some(pairing_keys) = pending.pairing_keys else {
                    return json!({
                        "ok": false,
                        "error": "Pairing keys were already consumed"
                    });
                };
                let verified = match pairing_keys.decrypt_and_verify_handoff_at(
                    pairing_id,
                    &existing_user_pubkey,
                    &envelope,
                    now_unix_sec,
                ) {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };

                let servers = if verified.servers.is_empty() {
                    pending.servers
                } else {
                    verified.servers
                };
                let op_url = verified
                    .operator_url
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(pending.operator_url);
                let needs_cert_renewal =
                    Self::cert_needs_renewal_at(verified.grant.user_cert.as_ref(), now_unix_sec);
                let e2ee = derive_user_e2ee_keys(&verified.user_signing_key.seed_bytes());
                let bundle = EnrollmentBundle::new_with_e2ee(
                    servers,
                    verified.node_signing_key,
                    verified.grant,
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
                );
                let mut resp = Self::build_bundle_summary_json(&bundle, false, true);
                if let Value::Object(ref mut map) = resp {
                    map.insert("operator_url".to_string(), Value::String(op_url));
                    map.insert(
                        "needs_cert_renewal".to_string(),
                        Value::Bool(needs_cert_renewal),
                    );
                }
                self.user_signing_key = Some(verified.user_signing_key);
                self.bundle = Some(bundle);
                resp
            }
            "derive_scrypt_key" => {
                let passphrase = req.get("passphrase").and_then(Value::as_str).unwrap_or("");
                if passphrase.is_empty() {
                    return json!({
                        "ok": false,
                        "wrong_passphrase": true,
                        "error": "Recovery passphrase cannot be empty"
                    });
                }
                let salt_raw = req.get("salt_b64").and_then(Value::as_str).unwrap_or("");
                let salt = match Self::decode_b64_bytes(salt_raw, "salt_b64") {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let defaults = ScryptParams::default();
                let params = ScryptParams {
                    log_n: req
                        .get("log_n")
                        .and_then(Value::as_u64)
                        .and_then(|v| u8::try_from(v).ok())
                        .unwrap_or(defaults.log_n),
                    r: req
                        .get("r")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(defaults.r),
                    p: req
                        .get("p")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(defaults.p),
                };
                match derive_recovery_vault_key(passphrase, &salt, params) {
                    Ok(dk) => json!({
                        "ok": true,
                        "derived_key_b64": STANDARD.encode(&*dk),
                    }),
                    Err(e) => json!({
                        "ok": false,
                        "error": e.to_string(),
                    }),
                }
            }
            "unlock_recovery_vault" => {
                let raw_pub = req
                    .get("existing_user_pubkey")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let existing_pk = match parse_user_pubkey_token(raw_pub) {
                    Ok(pk) => pk,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let vault_val = req.get("vault").cloned().unwrap_or(Value::Null);
                let vault: RecoveryVaultBlob = match serde_json::from_value(vault_val) {
                    Ok(v) => v,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid recovery_vault payload: {e}")
                        })
                    }
                };
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let now_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| now_unix_sec.saturating_mul(1000));

                let unlock_res = if let Some(dk_b64) = req
                    .get("derived_key_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    let _ = dk_b64;
                    let dk = match Self::decode_b64_fixed::<32>(&req, "derived_key_b64") {
                        Ok(k) => Zeroizing::new(k),
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                    decrypt_recovery_vault_with_derived_key(&vault, &existing_pk, &dk)
                } else {
                    let passphrase = req.get("passphrase").and_then(Value::as_str).unwrap_or("");
                    decrypt_recovery_vault(&vault, &existing_pk, passphrase)
                };

                let user_sk = match unlock_res {
                    Ok(sk) => sk,
                    Err(VaultDecryptError::WrongPassphrase) => {
                        return json!({
                            "ok": false,
                            "wrong_passphrase": true,
                            "error": "Incorrect recovery passphrase"
                        })
                    }
                    Err(VaultDecryptError::InvalidFormat(msg)) => {
                        return json!({
                            "ok": false,
                            "wrong_passphrase": false,
                            "error": msg
                        })
                    }
                };

                let explicit_node_sk = req
                    .get("node_seed_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| Self::decode_identity_seed_field(&req, "node_seed_b64"))
                    .transpose();
                let explicit_node_sk = match explicit_node_sk {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let pending_opt = self.pending_enrollment.take();
                let (servers, node_name, op_url, pending_pk) = match pending_opt {
                    Some(p) => (p.servers, p.node_name, p.operator_url, p.pairing_keys),
                    None => {
                        let servers: Vec<String> = req
                            .get("servers")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect()
                            })
                            .filter(|v: &Vec<String>| !v.is_empty())
                            .unwrap_or_else(|| vec!["sshcast.net".to_string()]);
                        let node_name = req
                            .get("node_name")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "browser-workstation".to_string());
                        let op_url = req
                            .get("operator_url")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .trim_end_matches('/')
                            .to_string();
                        (servers, node_name, op_url, None)
                    }
                };

                let node_sk = if let Some(sk) = explicit_node_sk {
                    sk
                } else if let Some(pk) = pending_pk {
                    pk.node_signing_key().clone()
                } else {
                    return json!({
                        "ok": false,
                        "error": "Missing node_seed_b64 or pending enrollment node key"
                    });
                };

                let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
                let mut grant = NodeGrant {
                    user_id: String::new(),
                    user_pubkey: Vec::new(),
                    node_id: node_name,
                    role: NodeRole::Client as i32,
                    node_pubkey: node_sk.public_key_bytes(),
                    issued_at_unix_sec: now_unix_sec,
                    expires_at_unix_sec: 0,
                    user_signature: Vec::new(),
                    user_cert: None,
                    user_enc_pubkey: e2ee.user_enc_keypair.public_key_bytes(),
                };
                sign_node_grant(&mut grant, &user_sk);
                let bundle = EnrollmentBundle::new_with_e2ee(
                    servers,
                    node_sk,
                    grant,
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
                );
                self.user_signing_key = Some(user_sk);
                self.bundle = Some(bundle);

                let auth_nonce_b64 = req.get("auth_nonce_b64").and_then(Value::as_str);
                let renew_auth = match self.build_operator_node_auth_b64(now_unix_ms, auth_nonce_b64)
                {
                    Ok(a) => a,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let mut resp = Self::build_bundle_summary_json(
                    self.bundle.as_ref().expect("just set"),
                    false,
                    true,
                );
                if let Value::Object(ref mut map) = resp {
                    map.insert("operator_url".to_string(), Value::String(op_url));
                    map.insert(
                        "renew_node_auth_proto_b64".to_string(),
                        Value::String(renew_auth),
                    );
                }
                resp
            }
            "encrypt_recovery_vault" => {
                let Some(user_sk) = self.user_signing_key.clone() else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in WASM memory"
                    });
                };
                if self.bundle.is_none() {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                }
                let salt = match Self::decode_b64_fixed::<16>(&req, "salt_b64") {
                    Ok(s) => s,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let nonce = match Self::decode_b64_fixed::<12>(&req, "nonce_b64") {
                    Ok(n) => n,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let defaults = ScryptParams::default();
                let params = ScryptParams {
                    log_n: req
                        .get("log_n")
                        .and_then(Value::as_u64)
                        .and_then(|v| u8::try_from(v).ok())
                        .unwrap_or(defaults.log_n),
                    r: req
                        .get("r")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(defaults.r),
                    p: req
                        .get("p")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(defaults.p),
                };

                let vault_res = if let Some(_) = req
                    .get("derived_key_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    let dk = match Self::decode_b64_fixed::<32>(&req, "derived_key_b64") {
                        Ok(k) => Zeroizing::new(k),
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                    encrypt_recovery_vault_with_derived_key(&user_sk, &dk, params, salt, nonce)
                } else {
                    let passphrase = req.get("passphrase").and_then(Value::as_str).unwrap_or("");
                    encrypt_recovery_vault_with_entropy(&user_sk, passphrase, params, salt, nonce)
                };

                let vault = match vault_res {
                    Ok(v) => v,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let now_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let auth_nonce_b64 = req.get("auth_nonce_b64").and_then(Value::as_str);
                let node_auth = match self.build_operator_node_auth_b64(now_unix_ms, auth_nonce_b64)
                {
                    Ok(a) => a,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                json!({
                    "ok": true,
                    "vault": vault,
                    "node_auth_proto_b64": node_auth,
                })
            }
            "compute_incoming_pairing_sas" => {
                let Some(user_sk) = &self.user_signing_key else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in WASM memory"
                    });
                };
                let req_eph_pk = match Self::decode_b64_bytes_field(&req, "eph_x25519_pub_b64") {
                    Ok(pk) => {
                        let is_v2 = pk.len() == V2_PAIR_REQ_PUB_LEN
                            && pk[0] == PAIRING_KEM_HYBRID_P384_MLKEM768
                            && pk[1] == 0x04;
                        let is_v1 = pk.len() == 32;
                        if !is_v2 && !is_v1 {
                            return json!({
                                "ok": false,
                                "error": format!("Invalid eph_x25519_pub_b64 length {}", pk.len())
                            });
                        }
                        pk
                    }
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let user_pk = user_sk.public_key_bytes();
                json!({
                    "ok": true,
                    "sas_code": compute_pairing_sas_code(&user_pk, &req_eph_pk),
                })
            }
            "approve_pairing_request" => {
                let Some(user_sk) = self.user_signing_key.clone() else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in WASM memory"
                    });
                };
                let Some(bundle) = self.bundle.clone() else {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                };
                let pairing_id = req
                    .get("pairing_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let node_name = req
                    .get("node_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let operator_url = req
                    .get("operator_url")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let now_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| now_unix_sec.saturating_mul(1000));

                let req_node_pk = match Self::decode_b64_bytes_field(&req, "node_pubkey_b64") {
                    Ok(pk) => {
                        if let Err(e) = validate_public_key_bytes(&pk) {
                            return json!({ "ok": false, "error": format!("Invalid node_pubkey_b64: {e}") });
                        }
                        pk
                    }
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let req_eph_pk = match Self::decode_b64_bytes_field(&req, "eph_x25519_pub_b64") {
                    Ok(pk) => pk,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let approver_eph_secret =
                    match Self::decode_b64_bytes_field(&req, "approver_eph_secret_b64") {
                        Ok(s) => s,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                let handoff_nonce = match Self::decode_b64_fixed::<12>(&req, "handoff_nonce_b64") {
                    Ok(n) => n,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let envelope = match create_encrypted_pairing_handoff_with_entropy(
                    &user_sk,
                    bundle.grant.user_cert,
                    pairing_id,
                    node_name,
                    &req_node_pk,
                    &req_eph_pk,
                    bundle.servers,
                    operator_url,
                    now_unix_sec,
                    &approver_eph_secret,
                    handoff_nonce,
                ) {
                    Ok(env) => env,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };

                let auth_nonce_b64 = req.get("auth_nonce_b64").and_then(Value::as_str);
                let node_auth = match self.build_operator_node_auth_b64(now_unix_ms, auth_nonce_b64)
                {
                    Ok(a) => a,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                json!({
                    "ok": true,
                    "node_auth_proto_b64": node_auth,
                    "envelope": envelope,
                })
            }
            "mint_enrollment_bundle" => {
                let Some(user_sk) = &self.user_signing_key else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in WASM memory"
                    });
                };
                let node_id = req
                    .get("node_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if node_id.is_empty() {
                    return json!({
                        "ok": false,
                        "error": "node_id cannot be empty"
                    });
                }
                let role_str = req
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or("RELAY")
                    .trim()
                    .to_ascii_uppercase();
                let role = match role_str.as_str() {
                    "RELAY" => NodeRole::Relay,
                    "CLIENT" => NodeRole::Client,
                    other => {
                        return json!({
                            "ok": false,
                            "error": format!("Unsupported bundle role {other:?} (expected RELAY or CLIENT)")
                        })
                    }
                };
                let servers: Vec<String> = req
                    .get("servers")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .or_else(|| self.bundle.as_ref().map(|b| b.servers.clone()))
                    .unwrap_or_default();
                if servers.is_empty() {
                    return json!({
                        "ok": false,
                        "error": "At least one coordinator server or domain is required"
                    });
                }
                let expires_days = req
                    .get("expires_days")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let include_root_key = req
                    .get("include_root_key")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let node_sk = match Self::decode_identity_seed_field(&req, "node_seed_b64") {
                    Ok(sk) => sk,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };

                let user_pk = user_sk.public_key_bytes();
                let verified_cert = self
                    .bundle
                    .as_ref()
                    .and_then(|b| b.grant.user_cert.clone())
                    .filter(|c| c.user_pubkey.as_slice() == user_pk.as_slice());

                let expires_at_unix_sec = if expires_days == 0 {
                    0
                } else {
                    now_unix_sec.saturating_add(expires_days.saturating_mul(86_400))
                };

                let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
                let mut grant = NodeGrant {
                    user_id: String::new(),
                    user_pubkey: Vec::new(),
                    node_id: node_id.clone(),
                    role: role as i32,
                    node_pubkey: node_sk.public_key_bytes(),
                    issued_at_unix_sec: now_unix_sec,
                    expires_at_unix_sec,
                    user_signature: Vec::new(),
                    user_cert: verified_cert,
                    user_enc_pubkey: e2ee.user_enc_keypair.public_key_bytes(),
                };
                sign_node_grant(&mut grant, user_sk);
                let enc_seed_opt = if role == NodeRole::Client {
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed))
                } else {
                    None
                };
                let minted = EnrollmentBundle::new_with_e2ee(
                    servers,
                    node_sk,
                    grant,
                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
                    enc_seed_opt,
                );
                let base_token = match minted.encode() {
                    Ok(t) => t,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let bundle_str = if role == NodeRole::Client && include_root_key {
                    let rk_seed = user_sk.seed_bytes();
                    format!("{base_token}.rk_{}", URL_SAFE_NO_PAD.encode(&*rk_seed))
                } else {
                    base_token
                };
                let command_hint = match role {
                    NodeRole::Relay => format!("sshcast-relay init --bundle {bundle_str}"),
                    NodeRole::Client => format!("sshcast-client init --bundle {bundle_str}"),
                    NodeRole::Unspecified => String::new(),
                };
                json!({
                    "ok": true,
                    "bundle_str": bundle_str,
                    "node_id": node_id,
                    "role": role_str,
                    "command_hint": command_hint,
                })
            }
            "generate_ssh_key" => {
                let key_type = req
                    .get("key_type")
                    .and_then(Value::as_str)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("ecdsa-sha2-nistp384");
                let comment = req
                    .get("comment")
                    .and_then(Value::as_str)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("ephemeral@browser-wasm");
                let key = match key_type {
                    "ecdsa-sha2-nistp384" => {
                        let raw_seed = req.get("seed_b64").and_then(Value::as_str).unwrap_or("");
                        let seed = match Self::decode_b64_bytes(raw_seed, "seed_b64") {
                            Ok(s) => Zeroizing::new(s),
                            Err(e) => return json!({ "ok": false, "error": e }),
                        };
                        match LoadedSshKey::from_ecdsa_p384_seed(&seed, comment) {
                            Ok(k) => k,
                            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                    "ecdsa-sha2-nistp521" => {
                        let raw_seed = req.get("seed_b64").and_then(Value::as_str).unwrap_or("");
                        let seed = match Self::decode_b64_bytes(raw_seed, "seed_b64") {
                            Ok(s) => Zeroizing::new(s),
                            Err(e) => return json!({ "ok": false, "error": e }),
                        };
                        match LoadedSshKey::from_ecdsa_p521_seed(&seed, comment) {
                            Ok(k) => k,
                            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                        }
                    }
                    "ssh-ed25519" => {
                        let seed = match Self::decode_b64_fixed::<32>(&req, "seed_b64") {
                            Ok(s) => Zeroizing::new(s),
                            Err(e) => return json!({ "ok": false, "error": e }),
                        };
                        LoadedSshKey::from_ed25519_signing_key(
                            ed25519_dalek::SigningKey::from_bytes(&seed),
                            comment,
                        )
                    }
                    other => {
                        return json!({
                            "ok": false,
                            "error": format!(
                                "unsupported key_type '{other}' (supported: ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-ed25519)"
                            )
                        });
                    }
                };
                let added = Self::held_key_info(&key);
                if let Some(existing) = self
                    .keys
                    .iter_mut()
                    .find(|k| k.key_blob() == key.key_blob())
                {
                    *existing = key;
                } else {
                    self.keys.push(key);
                }
                json!({
                    "ok": true,
                    "added_key": added,
                    "keys": self.key_summaries(),
                })
            }
            "update_user_cert" => {
                let Some(bundle) = &mut self.bundle else {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                };
                let cert_token = req
                    .get("cert_token")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let cert = match decode_user_cert_token(cert_token) {
                    Ok(c) => c,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid user certificate token: {e}")
                        })
                    }
                };
                if let Err(e) = verify_user_cert(&cert, &bundle.grant.user_pubkey, now_unix_sec) {
                    return json!({
                        "ok": false,
                        "error": format!("User certificate verification failed: {e}")
                    });
                }
                let cert_issued_at_unix_sec = cert.issued_at_unix_sec;
                let cert_expires_at_unix_sec = cert.expires_at_unix_sec;
                bundle.grant.user_cert = Some(cert);
                let updated_bundle_str = bundle.encode().unwrap_or_default();
                json!({
                    "ok": true,
                    "has_user_cert": true,
                    "user_cert_expired": false,
                    "cert_issued_at_unix_sec": cert_issued_at_unix_sec,
                    "cert_expires_at_unix_sec": cert_expires_at_unix_sec,
                    "updated_bundle_str": updated_bundle_str,
                })
            }
            "parse_txt_records" => {
                let raw_records: Vec<String> = req
                    .get("txt_records")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let coordinators =
                    sshcast_proto::dns::parse_txt_coordinator_records(&raw_records);
                let ws_urls: Vec<String> = coordinators
                    .iter()
                    .map(|u| Self::derive_ws_url(u))
                    .collect();
                json!({
                    "ok": true,
                    "coordinators": coordinators,
                    "ws_urls": ws_urls,
                })
            }
            "add_ssh_key" => {
                let pem = req.get("pem").and_then(Value::as_str).unwrap_or("");
                let passphrase = req
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let key = match LoadedSshKey::parse_openssh_pem(pem, passphrase) {
                    Ok(k) => k,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": e.to_string(),
                            "needs_passphrase": matches!(e, sshcast_proto::ssh::SshKeyError::PassphraseRequired)
                        })
                    }
                };
                let added = Self::held_key_info(&key);
                if let Some(existing) = self
                    .keys
                    .iter_mut()
                    .find(|k| k.key_blob() == key.key_blob())
                {
                    *existing = key;
                } else {
                    self.keys.push(key);
                }
                json!({
                    "ok": true,
                    "added_key": added,
                    "keys": self.key_summaries(),
                })
            }
            "remove_ssh_key" => {
                let fp = req
                    .get("fingerprint_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let before = self.keys.len();
                self.keys.retain(|k| k.fingerprint_sha256() != fp);
                json!({
                    "ok": true,
                    "removed": self.keys.len() < before,
                    "keys": self.key_summaries(),
                })
            }
            "list_ssh_keys" => {
                json!({
                    "ok": true,
                    "keys": self.key_summaries(),
                })
            }
            "build_auth_handshake_frame" => {
                let Some(bundle) = &self.bundle else {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                };
                if validate_hybrid_kem_pubkey(&bundle.grant.user_enc_pubkey).is_err() {
                    return json!({
                        "ok": false,
                        "error": "Loaded bundle has a pre-v0.3.0 NodeGrant without v3 E2EE key; import your root key (scu2_) to auto-upgrade or load a v0.3.0+ bundle"
                    });
                }
                let now_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.nonce_counter = self.nonce_counter.wrapping_add(1);
                let nonce = if let Some(hex_str) = req.get("nonce_hex").and_then(Value::as_str) {
                    hex::decode(hex_str).unwrap_or_else(|_| vec![1, 2, 3, 4, 5, 6, 7, 8])
                } else {
                    let mut h = Sha256::new();
                    h.update(b"sshcast-wasm-nonce-v1");
                    h.update(now_unix_ms.to_be_bytes());
                    h.update(self.nonce_counter.to_be_bytes());
                    h.update(&bundle.grant.node_pubkey);
                    h.finalize()[..16].to_vec()
                };
                let auth = match create_node_auth_with_nonce(
                    bundle.grant.clone(),
                    &bundle.node_signing_key,
                    now_unix_ms,
                    nonce,
                ) {
                    Ok(a) => a,
                    Err(e) => return json!({ "ok": false, "error": e.to_string() }),
                };
                let msg = ClientStreamMessage {
                    payload: Some(client_stream_message::Payload::AuthHandshake(auth)),
                };
                json!({
                    "ok": true,
                    "frame_b64": STANDARD.encode(msg.encode_to_vec()),
                })
            }
            "build_delete_account_request" => {
                let Some(user_sk) = self.user_signing_key.clone() else {
                    return json!({
                        "ok": false,
                        "error": "No user root signing key is loaded in this browser session (required to delete account)"
                    });
                };
                let now_unix_ms = req
                    .get("timestamp_unix_ms")
                    .or_else(|| req.get("now_unix_ms"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let node_nonce_b64 = req.get("node_nonce_b64").and_then(Value::as_str);
                let node_auth_proto_b64 =
                    match self.build_operator_node_auth_b64(now_unix_ms, node_nonce_b64) {
                        Ok(a) => a,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                let delete_nonce: Vec<u8> = if let Some(nb) = req
                    .get("delete_nonce_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    match Self::decode_b64_bytes(nb, "delete_nonce_b64") {
                        Ok(v) => v,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    }
                } else {
                    let mut arr = [0u8; 16];
                    self.deterministic_entropy(b"sshcast-wasm-del-acct-v1", &mut arr);
                    arr.to_vec()
                };
                let user_pk = user_sk.public_key_bytes();
                let transcript =
                    canonical_delete_account_bytes(&user_pk, now_unix_ms, &delete_nonce);
                let user_sig = user_sk.sign(&transcript);
                json!({
                    "ok": true,
                    "node_auth_proto_b64": node_auth_proto_b64,
                    "timestamp_unix_ms": now_unix_ms,
                    "nonce_b64": STANDARD.encode(&delete_nonce),
                    "user_signature_b64": STANDARD.encode(&user_sig),
                })
            }
            "build_status_frame" => {
                let last_input_epoch_ms = req
                    .get("last_input_epoch_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let force_active = req
                    .get("force_active")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let report_presence = req
                    .get("report_presence")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let os = if report_presence {
                    req.get("os")
                        .and_then(Value::as_str)
                        .unwrap_or("browser-wasm")
                        .to_string()
                } else {
                    String::new()
                };
                let effective_last_input = if report_presence {
                    last_input_epoch_ms
                } else {
                    0
                };
                let Some(ref bundle) = self.bundle else {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                };
                let (_, identities_key) = match self.resolve_e2ee_keys() {
                    Ok(k) => k,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                let keys = self.public_keys();
                let key_tags: Vec<Vec<u8>> = keys
                    .iter()
                    .map(|k| derive_key_routing_tag(&identities_key, &k.key_blob).to_vec())
                    .collect();
                let payload = PublicKeyListPayload { keys };
                let aad = identities_aad(&bundle.grant.user_pubkey, &bundle.grant.node_id);
                let mut nonce = [0u8; AEAD_NONCE_LEN];
                if let Some(nb) = req
                    .get("nonce_b64")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    if let Ok(raw) = Self::decode_b64_bytes(nb, "nonce_b64") {
                        if raw.len() == AEAD_NONCE_LEN {
                            nonce.copy_from_slice(&raw);
                        } else {
                            self.deterministic_entropy(b"sshcast-wasm-status-nonce-v3", &mut nonce);
                        }
                    } else {
                        self.deterministic_entropy(b"sshcast-wasm-status-nonce-v3", &mut nonce);
                    }
                } else {
                    self.deterministic_entropy(b"sshcast-wasm-status-nonce-v3", &mut nonce);
                }
                let encrypted_keys = seal_symmetric_envelope_with_nonce(
                    &identities_key,
                    &aad,
                    &payload.encode_to_vec(),
                    &nonce,
                );
                let keys_updated_at_unix_ms = req
                    .get("now_unix_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let status = WorkstationStatus {
                    last_input_epoch_ms: effective_last_input,
                    keys: Vec::new(),
                    os,
                    force_active,
                    key_tags,
                    encrypted_keys: Some(encrypted_keys),
                    keys_updated_at_unix_ms,
                };
                let msg = ClientStreamMessage {
                    payload: Some(client_stream_message::Payload::Status(status)),
                };
                json!({
                    "ok": true,
                    "frame_b64": STANDARD.encode(msg.encode_to_vec()),
                })
            }
            "build_request_zellij_hosts_frame" => {
                let refresh = req
                    .get("refresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let msg = ClientStreamMessage {
                    payload: Some(client_stream_message::Payload::RequestZellijHosts(refresh)),
                };
                json!({
                    "ok": true,
                    "frame_b64": STANDARD.encode(msg.encode_to_vec()),
                })
            }
            "decode_server_frame" => {
                let frame_b64 = req.get("frame_b64").and_then(Value::as_str).unwrap_or("");
                let now_unix_sec = req
                    .get("now_unix_sec")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let bytes = match STANDARD.decode(frame_b64) {
                    Ok(b) => b,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid base64 server frame: {e}")
                        })
                    }
                };
                let srv_msg = match ServerStreamMessage::decode(bytes.as_slice()) {
                    Ok(m) => m,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Invalid ServerStreamMessage protobuf: {e}")
                        })
                    }
                };
                match srv_msg.payload {
                    Some(server_stream_message::Payload::ServerHeartbeatEpochMs(ms)) => {
                        json!({
                            "ok": true,
                            "frame_type": "heartbeat",
                            "server_heartbeat_epoch_ms": ms,
                        })
                    }
                    Some(server_stream_message::Payload::CancelSignRequest(cancel)) => {
                        self.pending_requests.remove(&cancel.request_id);
                        json!({
                            "ok": true,
                            "frame_type": "cancel_sign_request",
                            "request_id": cancel.request_id,
                        })
                    }
                    Some(server_stream_message::Payload::ZellijHostList(list)) => {
                        let enc_kp_opt = self.resolve_e2ee_keys().ok().map(|(kp, _)| kp);
                        let user_pk_opt = self
                            .bundle
                            .as_ref()
                            .map(|b| b.grant.user_pubkey.clone());
                        let mut hosts: Vec<Value> = Vec::new();
                        for h in list.hosts {
                            let (Some(ref enc_kp), Some(ref expected_pk)) =
                                (&enc_kp_opt, &user_pk_opt)
                            else {
                                continue;
                            };
                            if verify_relay_zellij_status(&h, now_unix_sec).is_err() {
                                continue;
                            }
                            let Some(ref grant) = h.relay_grant else {
                                continue;
                            };
                            if grant.user_pubkey != *expected_pk {
                                continue;
                            }
                            let Some(ref env) = h.encrypted_status else {
                                continue;
                            };
                            let aad = zellij_status_aad(
                                &h.node_id,
                                &grant.user_pubkey,
                                h.updated_at_unix_ms,
                            );
                            let Ok(pt) = enc_kp.open_hybrid_envelope(env, &aad) else {
                                continue;
                            };
                            let Ok(payload) = RelayZellijStatusPayload::decode(pt.as_slice())
                            else {
                                continue;
                            };
                            let sessions: Vec<Value> = payload
                                .sessions
                                .into_iter()
                                .map(|s| {
                                    json!({
                                        "name": s.name,
                                        "created_info": s.created_info,
                                        "exited": s.exited,
                                    })
                                })
                                .collect();
                            hosts.push(json!({
                                "node_id": h.node_id,
                                "zellij_enabled": payload.zellij_enabled,
                                "sessions": sessions,
                            }));
                        }
                        json!({
                            "ok": true,
                            "frame_type": "zellij_host_list",
                            "hosts": hosts,
                        })
                    }
                    Some(server_stream_message::Payload::ZellijFrame(zf)) => {
                        json!({
                            "ok": true,
                            "frame_type": "zellij_frame",
                            "tunnel_id": zf.tunnel_id,
                            "relay_node_id": zf.relay_node_id,
                            "client_node_id": zf.client_node_id,
                            "zf_type": zf.frame_type,
                            "payload_b64": STANDARD.encode(&zf.payload),
                        })
                    }
                    Some(server_stream_message::Payload::SignRequest(sign_req)) => {
                        let ack_msg = ClientStreamMessage {
                            payload: Some(client_stream_message::Payload::SignAck(SignAck {
                                request_id: sign_req.request_id.clone(),
                            })),
                        };
                        let ack_frame_b64 = STANDARD.encode(ack_msg.encode_to_vec());

                        // Verify v3 E2EE relay grant + signature + user pubkey match
                        if let Err(e) = verify_sign_request_e2ee(&sign_req, now_unix_sec) {
                            return json!({
                                "ok": true,
                                "frame_type": "sign_request_invalid",
                                "request_id": sign_req.request_id,
                                "error": e.to_string(),
                                "ack_frame_b64": ack_frame_b64,
                            });
                        }

                        if let Some(bundle) = &self.bundle {
                            let relay_user_pk = sign_req
                                .relay_grant
                                .as_ref()
                                .map(|g| g.user_pubkey.as_slice())
                                .unwrap_or(&[]);
                            if relay_user_pk != bundle.grant.user_pubkey.as_slice() {
                                return json!({
                                    "ok": true,
                                    "frame_type": "sign_request_invalid",
                                    "request_id": sign_req.request_id,
                                    "error": "Relay user_pubkey does not match client bundle user_pubkey",
                                    "ack_frame_b64": ack_frame_b64,
                                });
                            }
                        }

                        let (enc_kp, identities_key) = match self.resolve_e2ee_keys() {
                            Ok(v) => v,
                            Err(e) => {
                                return json!({
                                    "ok": true,
                                    "frame_type": "sign_request_invalid",
                                    "request_id": sign_req.request_id,
                                    "error": e,
                                    "ack_frame_b64": ack_frame_b64,
                                });
                            }
                        };
                        let relay_grant = sign_req.relay_grant.as_ref().expect("verified relay_grant");
                        let env = sign_req.encrypted_payload.as_ref().expect("verified envelope");
                        let req_aad = sign_request_aad(
                            &sign_req.request_id,
                            sign_req.timestamp_unix_ms,
                            &relay_grant.node_id,
                            &relay_grant.user_pubkey,
                            &sign_req.key_tag,
                        );
                        let pt_bytes = match enc_kp.open_hybrid_envelope(env, &req_aad) {
                            Ok(b) => b,
                            Err(e) => {
                                return json!({
                                    "ok": true,
                                    "frame_type": "sign_request_invalid",
                                    "request_id": sign_req.request_id,
                                    "error": format!("E2EE decryption failed: {e}"),
                                    "ack_frame_b64": ack_frame_b64,
                                });
                            }
                        };
                        let payload = match SignRequestPayload::decode(pt_bytes.as_slice()) {
                            Ok(p) => p,
                            Err(e) => {
                                return json!({
                                    "ok": true,
                                    "frame_type": "sign_request_invalid",
                                    "request_id": sign_req.request_id,
                                    "error": format!("Invalid SignRequestPayload: {e}"),
                                    "ack_frame_b64": ack_frame_b64,
                                });
                            }
                        };
                        if derive_key_routing_tag(&identities_key, &payload.key_blob).as_slice()
                            != sign_req.key_tag.as_slice()
                        {
                            return json!({
                                "ok": true,
                                "frame_type": "sign_request_invalid",
                                "request_id": sign_req.request_id,
                                "error": "key_tag does not match decrypted key_blob",
                                "ack_frame_b64": ack_frame_b64,
                            });
                        }
                        if let Some(ref pc) = payload.process_context {
                            if pc.hostname != relay_grant.node_id {
                                return json!({
                                    "ok": true,
                                    "frame_type": "sign_request_invalid",
                                    "request_id": sign_req.request_id,
                                    "error": "decrypted hostname does not match relay grant node_id",
                                    "ack_frame_b64": ack_frame_b64,
                                });
                            }
                        }

                        let reply_kem_pk = payload.relay_reply_kem_pubkey.clone();
                        let decrypted_req = SignRequest {
                            request_id: sign_req.request_id.clone(),
                            timestamp_unix_ms: sign_req.timestamp_unix_ms,
                            key_blob: payload.key_blob,
                            data: payload.data,
                            flags: payload.flags,
                            process_context: payload.process_context,
                            ssh_auth_context: payload.ssh_auth_context,
                            relay_grant: sign_req.relay_grant.clone(),
                            relay_signature: sign_req.relay_signature.clone(),
                            auth: None,
                            key_tag: sign_req.key_tag.clone(),
                            encrypted_payload: None,
                        };

                        // Reuse the exact native `PromptDetails::from_request` and `policy.rs` logic!
                        let known_pks = self.public_keys();
                        let prompt_details = PromptDetails::from_request(&decrypted_req, &known_pks);

                        let pc = decrypted_req.process_context.as_ref();
                        let ancestors: Vec<WasmAncestorInfo> = pc
                            .map(|p| {
                                p.ancestors
                                    .iter()
                                    .map(|a| WasmAncestorInfo {
                                        pid: a.pid,
                                        comm: a.comm.clone(),
                                        cmdline: a.cmdline.clone(),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();

                        let parsed_ssh = decrypted_req
                            .ssh_auth_context
                            .clone()
                            .unwrap_or_else(|| parse_ssh_auth_context(&decrypted_req.data));
                        let pk_info = parse_public_key_blob(decrypted_req.key_blob.clone(), "");
                        let key_fingerprint = pk_info.fingerprint_sha256;
                        let matching_key = self
                            .keys
                            .iter()
                            .find(|k| k.key_blob() == decrypted_req.key_blob.as_slice());

                        let info = WasmSignRequestInfo {
                            request_id: prompt_details.request_id,
                            timestamp_unix_ms: decrypted_req.timestamp_unix_ms,
                            verified_node_id: prompt_details.verified_host.clone(),
                            hostname: pc
                                .map(|p| p.hostname.clone())
                                .filter(|h| !h.is_empty())
                                .unwrap_or(prompt_details.verified_host),
                            uid: pc.map(|p| p.uid).unwrap_or(0),
                            pid: pc.map(|p| p.pid).unwrap_or(0),
                            comm: pc.map(|p| p.comm.clone()).unwrap_or_default(),
                            cmdline: pc.map(|p| p.cmdline.clone()).unwrap_or_default(),
                            cwd: prompt_details.cwd,
                            primary_tool: prompt_details.primary_tool,
                            primary_cmdline: prompt_details.primary_command,
                            ancestry_chain: prompt_details.ancestry_chain,
                            key_summary: prompt_details.key_summary,
                            ancestors,
                            is_userauth_request: parsed_ssh.is_userauth_request,
                            target_username: parsed_ssh.target_username,
                            service_name: parsed_ssh.service_name,
                            pubkey_algorithm: parsed_ssh.pubkey_algorithm,
                            key_fingerprint,
                            key_comment: matching_key
                                .map(|k| k.comment().to_string())
                                .unwrap_or_default(),
                            has_matching_key: matching_key.is_some(),
                        };

                        self.pending_requests
                            .insert(decrypted_req.request_id.clone(), (decrypted_req, reply_kem_pk));

                        json!({
                            "ok": true,
                            "frame_type": "sign_request",
                            "ack_frame_b64": ack_frame_b64,
                            "request": info,
                        })
                    }
                    None => json!({
                        "ok": true,
                        "frame_type": "empty",
                    }),
                }
            }
            "decide_sign_request" => {
                let request_id = req
                    .get("request_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let approved = req
                    .get("approved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let Some((sign_req, reply_kem_pk)) = self.pending_requests.remove(&request_id)
                else {
                    return json!({
                        "ok": false,
                        "error": format!("SignRequest {request_id:?} is no longer pending")
                    });
                };
                let Some(bundle) = self.bundle.clone() else {
                    return json!({
                        "ok": false,
                        "error": "No enrollment bundle configured in WASM engine"
                    });
                };
                let handled_by_node_id = bundle.grant.node_id.clone();
                let relay_node_id = sign_req
                    .relay_grant
                    .as_ref()
                    .map(|g| g.node_id.as_str())
                    .unwrap_or("");

                let (mut eph_p384_seed, mut mlkem_m, mut nonce) =
                    (Zeroizing::new([0u8; 48]), Zeroizing::new([0u8; 32]), [0u8; AEAD_NONCE_LEN]);
                let provided_entropy = (
                    req.get("eph_p384_seed_b64").and_then(Value::as_str),
                    req.get("mlkem_m_b64").and_then(Value::as_str),
                    req.get("nonce_b64").and_then(Value::as_str),
                );
                let mut used_provided = false;
                if let (Some(p_b64), Some(m_b64), Some(n_b64)) = provided_entropy {
                    if let (Ok(pv), Ok(mv), Ok(nv)) = (
                        Self::decode_b64_bytes(p_b64, "eph_p384_seed_b64"),
                        Self::decode_b64_bytes(m_b64, "mlkem_m_b64"),
                        Self::decode_b64_bytes(n_b64, "nonce_b64"),
                    ) {
                        if pv.len() == 48 && mv.len() == 32 && nv.len() == AEAD_NONCE_LEN {
                            eph_p384_seed.copy_from_slice(&pv);
                            mlkem_m.copy_from_slice(&mv);
                            nonce.copy_from_slice(&nv);
                            used_provided = true;
                        }
                    }
                }
                if !used_provided {
                    self.deterministic_entropy(b"sshcast-wasm-resp-p384-v3", &mut *eph_p384_seed);
                    self.deterministic_entropy(b"sshcast-wasm-resp-mlkem-v3", &mut *mlkem_m);
                    self.deterministic_entropy(b"sshcast-wasm-resp-nonce-v3", &mut nonce);
                }

                let make_sealed_resp = |app: bool, sig_blob: Vec<u8>, err_msg: String| -> Result<ClientStreamMessage, String> {
                    let payload = SignResponsePayload {
                        approved: app,
                        signature_blob: sig_blob,
                        error_message: err_msg,
                        handled_by_node_id: handled_by_node_id.clone(),
                    };
                    let aad = sign_response_aad(
                        &request_id,
                        relay_node_id,
                        &handled_by_node_id,
                        &bundle.grant.user_pubkey,
                    );
                    let env = seal_hybrid_envelope_with_entropy(
                        &reply_kem_pk,
                        &aad,
                        &payload.encode_to_vec(),
                        &eph_p384_seed,
                        &mlkem_m,
                        &nonce,
                    )
                    .map_err(|e| format!("Failed to encrypt SignResponse: {e}"))?;
                    let mut resp = SignResponse {
                        request_id: request_id.clone(),
                        approved: false,
                        signature_blob: Vec::new(),
                        error_message: String::new(),
                        handled_by_node_id: handled_by_node_id.clone(),
                        encrypted_payload: Some(env),
                        client_grant: Some(bundle.grant.clone()),
                        client_signature: Vec::new(),
                    };
                    sign_sign_response(&mut resp, &bundle.node_signing_key)
                        .map_err(|e| format!("Failed to sign SignResponse: {e}"))?;
                    Ok(ClientStreamMessage {
                        payload: Some(client_stream_message::Payload::SignResponse(resp)),
                    })
                };

                if !approved {
                    let resp_msg = match make_sealed_resp(
                        false,
                        Vec::new(),
                        "Denied by user in browser workstation".to_string(),
                    ) {
                        Ok(m) => m,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                    return json!({
                        "ok": true,
                        "approved": false,
                        "frame_b64": STANDARD.encode(resp_msg.encode_to_vec()),
                    });
                }

                let Some(key) = self
                    .keys
                    .iter()
                    .find(|k| k.key_blob() == sign_req.key_blob.as_slice())
                else {
                    let resp_msg = match make_sealed_resp(
                        false,
                        Vec::new(),
                        "Requested SSH key is not loaded in browser workstation".to_string(),
                    ) {
                        Ok(m) => m,
                        Err(e) => return json!({ "ok": false, "error": e }),
                    };
                    return json!({
                        "ok": false,
                        "error": "Requested SSH key is not loaded in browser workstation",
                        "frame_b64": STANDARD.encode(resp_msg.encode_to_vec()),
                    });
                };

                let signature_blob = match key.sign_ssh_data(&sign_req.data, sign_req.flags) {
                    Ok(sig) => sig,
                    Err(e) => {
                        return json!({
                            "ok": false,
                            "error": format!("Signing failed: {e}")
                        })
                    }
                };
                let resp_msg = match make_sealed_resp(true, signature_blob.clone(), String::new()) {
                    Ok(m) => m,
                    Err(e) => return json!({ "ok": false, "error": e }),
                };
                json!({
                    "ok": true,
                    "approved": true,
                    "signature_b64": STANDARD.encode(&signature_blob),
                    "frame_b64": STANDARD.encode(resp_msg.encode_to_vec()),
                })
            }
            other => json!({
                "ok": false,
                "error": format!("Unknown WASM operation: {other:?}")
            }),
        }
    }

    pub fn call_json(&mut self, request_json: &str) -> String {
        let parsed: Value = match serde_json::from_str(request_json) {
            Ok(v) => v,
            Err(e) => {
                return serde_json::to_string(&json!({
                    "ok": false,
                    "error": format!("Invalid JSON request: {e}")
                }))
                .unwrap_or_default()
            }
        };
        let resp = self.call_value(parsed);
        serde_json::to_string(&resp).unwrap_or_default()
    }
}

static GLOBAL_ENGINE: OnceLock<Mutex<WasmWorkstationEngine>> = OnceLock::new();

fn global_engine() -> &'static Mutex<WasmWorkstationEngine> {
    GLOBAL_ENGINE.get_or_init(|| Mutex::new(WasmWorkstationEngine::new()))
}

pub fn wasm_call_json(request_json: &str) -> String {
    let mut guard = global_engine()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.call_json(request_json)
}

#[no_mangle]
pub extern "C" fn sshcast_wasm_alloc(size: usize) -> *mut u8 {
    let mut buf = vec![0u8; size];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` and `size` must have been allocated via `sshcast_wasm_alloc(size)`.
#[no_mangle]
pub unsafe extern "C" fn sshcast_wasm_free(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size > 0 {
        let mut buf = Vec::from_raw_parts(ptr, size, size);
        zeroize::Zeroize::zeroize(&mut buf);
    }
}

/// Executes a JSON command stored at `req_ptr..req_ptr+req_len` and stores the UTF-8 JSON response
/// inside the engine buffer. Returns the byte length of the response (retrieve pointer with
/// `sshcast_wasm_result_ptr`).
///
/// # Safety
/// `req_ptr` must point to `req_len` valid bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn sshcast_wasm_call(req_ptr: *const u8, req_len: usize) -> usize {
    let slice = if req_ptr.is_null() || req_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(req_ptr, req_len)
    };
    let req_str = std::str::from_utf8(slice).unwrap_or("{}");
    let mut guard = global_engine()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let resp_str = guard.call_json(req_str);
    zeroize::Zeroize::zeroize(&mut guard.last_result_bytes);
    guard.last_result_bytes = resp_str.into_bytes();
    guard.last_result_bytes.len()
}

#[no_mangle]
pub extern "C" fn sshcast_wasm_result_ptr() -> *const u8 {
    let guard = global_engine()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.last_result_bytes.as_ptr()
}

#[no_mangle]
pub extern "C" fn sshcast_wasm_result_len() -> usize {
    let guard = global_engine()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.last_result_bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshcast_proto::crypto::{
        derive_user_id, sign_node_grant, sign_sign_request, verify_node_auth,
        verify_sign_response, verify_signature_bytes, DEFAULT_MAX_CLOCK_SKEW_MS,
    };
    use sshcast_proto::e2ee::open_symmetric_envelope;
    use sshcast_proto::v1::{NodeGrant, ProcessAncestor, ProcessContext};

    fn make_v3_node_grant(
        user_sk: &IdentitySigningKey,
        node_sk: &IdentitySigningKey,
        node_id: &str,
        role: NodeRole,
        issued_at_unix_sec: u64,
        user_cert: Option<sshcast_proto::v1::UserCert>,
    ) -> NodeGrant {
        let user_pk = user_sk.public_key_bytes();
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let mut grant = NodeGrant {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk,
            node_id: node_id.to_string(),
            role: role as i32,
            node_pubkey: node_sk.public_key_bytes(),
            issued_at_unix_sec,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert,
            user_enc_pubkey: e2ee.user_enc_keypair.public_key_bytes(),
        };
        sign_node_grant(&mut grant, user_sk);
        grant
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sealed_sign_request(
        request_id: &str,
        timestamp_unix_ms: u64,
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
        process_context: Option<ProcessContext>,
        ssh_auth_context: Option<sshcast_proto::v1::SshAuthContext>,
        relay_grant: NodeGrant,
        relay_sk: &IdentitySigningKey,
        user_sk: &IdentitySigningKey,
        reply_kp: &HybridKemKeypair,
        seed_tag: u8,
    ) -> SignRequest {
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let key_tag = derive_key_routing_tag(&e2ee.identities_key, &key_blob).to_vec();
        let payload = SignRequestPayload {
            key_blob,
            data,
            flags,
            process_context,
            ssh_auth_context,
            relay_reply_kem_pubkey: reply_kp.public_key_bytes(),
        };
        let aad = sign_request_aad(
            request_id,
            timestamp_unix_ms,
            &relay_grant.node_id,
            &relay_grant.user_pubkey,
            &key_tag,
        );
        let env = seal_hybrid_envelope_with_entropy(
            e2ee.user_enc_keypair.public_key_slice(),
            &aad,
            &payload.encode_to_vec(),
            &[seed_tag; 48],
            &[seed_tag.wrapping_add(1); 32],
            &[seed_tag.wrapping_add(2); 12],
        )
        .unwrap();
        let mut req = SignRequest {
            request_id: request_id.to_string(),
            timestamp_unix_ms,
            key_blob: Vec::new(),
            data: Vec::new(),
            flags: 0,
            process_context: None,
            ssh_auth_context: None,
            relay_grant: Some(relay_grant),
            relay_signature: Vec::new(),
            auth: None,
            key_tag,
            encrypted_payload: Some(env),
        };
        sign_sign_request(&mut req, relay_sk).unwrap();
        req
    }

    fn open_verified_sign_response(
        sr: &SignResponse,
        request_id: &str,
        relay_node_id: &str,
        client_node_id: &str,
        user_pubkey: &[u8],
        reply_kp: &HybridKemKeypair,
        now_unix_sec: u64,
    ) -> SignResponsePayload {
        verify_sign_response(sr, now_unix_sec).unwrap();
        assert!(!sr.approved);
        assert!(sr.signature_blob.is_empty());
        assert!(sr.error_message.is_empty());
        let env = sr.encrypted_payload.as_ref().unwrap();
        let aad = sign_response_aad(request_id, relay_node_id, client_node_id, user_pubkey);
        let pt = reply_kp.open_hybrid_envelope(env, &aad).unwrap();
        SignResponsePayload::decode(pt.as_slice()).unwrap()
    }

    #[test]
    fn test_wasm_workstation_engine_shares_native_prompt_and_policy() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x51; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x52; 48]);
        let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x53; 48]);
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let ssh_key = LoadedSshKey::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]),
            "browser@chrome",
        );

        let client_grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "chrome-workstation",
            NodeRole::Client,
            1_700_000_000,
            None,
        );

        let bundle = EnrollmentBundle::new_with_e2ee(
            vec!["https://coord.example.com:8443".to_string()],
            client_sk,
            client_grant,
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
        );
        let bundle_token = format!(
            "{}.rk_{}",
            bundle.encode().unwrap(),
            URL_SAFE_NO_PAD.encode(&*user_sk.seed_bytes())
        );

        let mut engine = WasmWorkstationEngine::new();

        let r1 = engine.call_value(json!({
            "op": "set_bundle",
            "bundle_str": bundle_token,
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(r1["ok"], Value::Bool(true));
        assert_eq!(r1["ws_url"], "wss://coord.example.com:8443/ws/workstation");
        assert_eq!(r1["has_user_root_key"], Value::Bool(true));
        assert!(!r1["bundle_str"].as_str().unwrap().contains(".rk_"));

        let r2 = engine.call_value(json!({
            "op": "add_ssh_key",
            "pem": ssh_key.to_openssh_pem(),
        }));
        assert_eq!(r2["ok"], Value::Bool(true));

        let r3 = engine.call_value(json!({
            "op": "build_auth_handshake_frame",
            "now_unix_ms": 1_750_000_000_000u64,
        }));
        assert_eq!(r3["ok"], Value::Bool(true));
        let hs_bytes = STANDARD.decode(r3["frame_b64"].as_str().unwrap()).unwrap();
        let hs_msg = ClientStreamMessage::decode(hs_bytes.as_slice()).unwrap();
        let Some(client_stream_message::Payload::AuthHandshake(node_auth)) = hs_msg.payload else {
            panic!("expected AuthHandshake payload");
        };
        verify_node_auth(
            &node_auth,
            Some(NodeRole::Client),
            1_750_000_000_500,
            DEFAULT_MAX_CLOCK_SKEW_MS,
        )
        .unwrap();

        let relay_grant = make_v3_node_grant(
            &user_sk,
            &relay_sk,
            "bastion.infra.local",
            NodeRole::Relay,
            1_700_000_000,
            None,
        );

        // Verify ssh inside bash + sshd-session keeps primary_tool="ssh" and primary_cmdline="ssh target.internal"
        let challenge = b"browser-wasm-sign-challenge";
        let reply_kp = HybridKemKeypair::from_seed_32(&[0xa1; 32]);
        let sign_req = build_sealed_sign_request(
            "req-wasm-1",
            1_750_000_000_000,
            ssh_key.key_blob().to_vec(),
            challenge.to_vec(),
            0,
            Some(ProcessContext {
                hostname: "bastion.infra.local".to_string(),
                uid: 1000,
                pid: 9001,
                comm: "ssh".to_string(),
                cmdline: "ssh target.internal".to_string(),
                cwd: "/home/pavel".to_string(),
                ancestors: vec![
                    ProcessAncestor {
                        pid: 9000,
                        comm: "bash".to_string(),
                        cmdline: "-bash".to_string(),
                    },
                    ProcessAncestor {
                        pid: 8999,
                        comm: "sshd-session".to_string(),
                        cmdline: "sshd-session: pavel@pts/0".to_string(),
                    },
                ],
            }),
            None,
            relay_grant,
            &relay_sk,
            &user_sk,
            &reply_kp,
            0x11,
        );

        let srv_frame = ServerStreamMessage {
            payload: Some(server_stream_message::Payload::SignRequest(sign_req)),
        };
        let r5 = engine.call_value(json!({
            "op": "decode_server_frame",
            "frame_b64": STANDARD.encode(srv_frame.encode_to_vec()),
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(r5["ok"], Value::Bool(true));
        assert_eq!(r5["frame_type"], "sign_request");
        assert_eq!(r5["request"]["primary_tool"], "ssh");
        assert_eq!(r5["request"]["primary_cmdline"], "ssh target.internal");
        assert_eq!(r5["request"]["has_matching_key"], Value::Bool(true));

        let r6 = engine.call_value(json!({
            "op": "decide_sign_request",
            "request_id": "req-wasm-1",
            "approved": true,
        }));
        assert_eq!(r6["ok"], Value::Bool(true));
        let resp_bytes = STANDARD.decode(r6["frame_b64"].as_str().unwrap()).unwrap();
        let resp_msg = ClientStreamMessage::decode(resp_bytes.as_slice()).unwrap();
        let Some(client_stream_message::Payload::SignResponse(sr)) = resp_msg.payload else {
            panic!("expected SignResponse payload");
        };
        let sr_payload = open_verified_sign_response(
            &sr,
            "req-wasm-1",
            "bastion.infra.local",
            "chrome-workstation",
            &user_sk.public_key_bytes(),
            &reply_kp,
            1_750_000_000,
        );
        assert!(sr_payload.approved);
        ssh_key
            .verify_ssh_signature_blob(challenge, &sr_payload.signature_blob)
            .unwrap();
    }

    #[test]
    fn test_wasm_expired_user_cert_renewal_roundtrip() {
        use sshcast_proto::bundle::encode_user_cert_token;
        use sshcast_proto::crypto::{derive_user_id, sign_user_cert, verify_node_auth};
        use sshcast_proto::v1::UserCert;

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x71; 48]);
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x72; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x73; 48]);
        let user_pk = user_sk.public_key_bytes();

        let mut expired_cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.clone(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_700_604_800,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut expired_cert, &op_sk);

        let grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "browser-laptop",
            NodeRole::Client,
            1_700_000_000,
            Some(expired_cert),
        );

        let bundle = EnrollmentBundle::new(vec!["sshcast.net".to_string()], client_sk, grant);
        let bundle_str = bundle.encode().unwrap();

        let mut engine = WasmWorkstationEngine::new();
        let now_sec = 1_701_000_000u64; // past expired_cert.expires_at_unix_sec
        let res = engine.call_value(json!({
            "op": "set_bundle",
            "bundle_str": bundle_str,
            "now_unix_sec": now_sec,
        }));
        assert_eq!(res["ok"], Value::Bool(true));
        assert_eq!(res["has_user_cert"], Value::Bool(true));
        assert_eq!(res["user_cert_expired"], Value::Bool(true));

        let renew_auth = engine.call_value(json!({
            "op": "build_renew_node_auth",
            "now_unix_ms": now_sec * 1000,
        }));
        assert_eq!(renew_auth["ok"], Value::Bool(true));
        let auth_bytes = STANDARD
            .decode(renew_auth["node_auth_proto_b64"].as_str().unwrap())
            .unwrap();
        let auth_msg = sshcast_proto::v1::NodeAuth::decode(auth_bytes.as_slice()).unwrap();
        assert!(auth_msg.grant.as_ref().unwrap().user_cert.is_none());
        verify_node_auth(
            &auth_msg,
            Some(NodeRole::Client),
            now_sec * 1000,
            DEFAULT_MAX_CLOCK_SKEW_MS,
        )
        .unwrap();

        let mut fresh_cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk,
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: now_sec,
            expires_at_unix_sec: now_sec + 7 * 86_400,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut fresh_cert, &op_sk);
        let fresh_tok = encode_user_cert_token(&fresh_cert);

        let updated = engine.call_value(json!({
            "op": "update_user_cert",
            "cert_token": fresh_tok,
            "now_unix_sec": now_sec,
        }));
        assert_eq!(updated["ok"], Value::Bool(true));
        assert_eq!(updated["user_cert_expired"], Value::Bool(false));
        assert_eq!(
            updated["cert_expires_at_unix_sec"],
            Value::from(now_sec + 7 * 86_400)
        );
        let updated_bundle_str = updated["updated_bundle_str"].as_str().unwrap();
        let rechecked = engine.call_value(json!({
            "op": "set_bundle",
            "bundle_str": updated_bundle_str,
            "now_unix_sec": now_sec + 10,
        }));
        assert_eq!(rechecked["ok"], Value::Bool(true));
        assert_eq!(rechecked["user_cert_expired"], Value::Bool(false));
    }

    #[test]
    fn test_wasm_github_signup_pairing_and_bundle_minting() {
        use sshcast_proto::bundle::encode_user_cert_token;
        use sshcast_proto::crypto::{derive_user_id, sign_user_cert};
        use sshcast_proto::v1::UserCert;

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x81; 48]);
        let mut engine_a = WasmWorkstationEngine::new();
        let now_sec = 1_750_000_000u64;

        // 1. Fresh GitHub signup -> begin_github_enrollment + finalize_approved_enrollment
        let begin_a = engine_a.call_value(json!({
            "op": "begin_github_enrollment",
            "servers": ["sshcast.net"],
            "operator_url": "https://op.sshcast.net",
            "node_name": "browser-a",
            "candidate_user_seed_b64": STANDARD.encode([0x11u8; 48]),
            "node_seed_b64": STANDARD.encode([0x22u8; 48]),
            "eph_secret_b64": STANDARD.encode([0x33u8; 64]),
        }));
        assert_eq!(begin_a["ok"], Value::Bool(true));
        assert_eq!(begin_a["start_body"]["supports_pairing"], Value::Bool(true));
        assert_eq!(begin_a["start_body"]["os_name"], "browser-wasm");
        let user_pub_tok = begin_a["start_body"]["user_pubkey"].as_str().unwrap().to_string();
        assert!(user_pub_tok.starts_with("sc_pub2_"));
        let user_pk = parse_user_pubkey_token(&user_pub_tok).unwrap();

        let mut cert_a = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.to_vec(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: now_sec - 10,
            expires_at_unix_sec: now_sec + 7 * 86_400,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert_a, &op_sk);
        let cert_tok_a = encode_user_cert_token(&cert_a);

        let fin_a = engine_a.call_value(json!({
            "op": "finalize_approved_enrollment",
            "cert_token": cert_tok_a,
            "now_unix_sec": now_sec,
        }));
        assert_eq!(fin_a["ok"], Value::Bool(true));
        assert_eq!(fin_a["has_user_root_key"], Value::Bool(true));
        assert_eq!(fin_a["node_id"], "browser-a");
        assert!(!fin_a["bundle_str"].as_str().unwrap().contains(".rk_"));

        // 2. Export/import scu2_ + mint RELAY and CLIENT bundles
        let exp = engine_a.call_value(json!({ "op": "export_user_root_key" }));
        assert_eq!(exp["ok"], Value::Bool(true));
        let scu2_tok = exp["root_key_token"].as_str().unwrap().to_string();
        assert!(scu2_tok.starts_with("scu2_"));

        let mint_relay = engine_a.call_value(json!({
            "op": "mint_enrollment_bundle",
            "node_id": "relay-1",
            "role": "RELAY",
            "include_root_key": true, // must never include .rk_ for RELAY
            "now_unix_sec": now_sec,
            "node_seed_b64": STANDARD.encode([0x44u8; 48]),
        }));
        assert_eq!(mint_relay["ok"], Value::Bool(true));
        assert!(!mint_relay["bundle_str"].as_str().unwrap().contains(".rk_"));
        assert!(mint_relay["command_hint"]
            .as_str()
            .unwrap()
            .starts_with("sshcast-relay init --bundle sc2_"));

        let mint_client = engine_a.call_value(json!({
            "op": "mint_enrollment_bundle",
            "node_id": "laptop-b",
            "role": "CLIENT",
            "include_root_key": true,
            "now_unix_sec": now_sec,
            "node_seed_b64": STANDARD.encode([0x45u8; 48]),
        }));
        assert_eq!(mint_client["ok"], Value::Bool(true));
        assert!(mint_client["bundle_str"].as_str().unwrap().contains(".rk_"));

        // Loading bundle without .rk_ strips root key if different user, or clears when cleared
        let mut engine_c = WasmWorkstationEngine::new();
        let node_only = engine_c.call_value(json!({
            "op": "set_bundle",
            "bundle_str": fin_a["bundle_str"],
            "now_unix_sec": now_sec,
        }));
        assert_eq!(node_only["ok"], Value::Bool(true));
        assert_eq!(node_only["has_user_root_key"], Value::Bool(false));
        let imp = engine_c.call_value(json!({
            "op": "import_user_root_key",
            "token": scu2_tok,
        }));
        assert_eq!(imp["ok"], Value::Bool(true));
        assert_eq!(imp["has_user_root_key"], Value::Bool(true));

        // 3. Pairing between engine_b (requester) and engine_a (approver)
        let mut engine_b = WasmWorkstationEngine::new();
        let begin_b = engine_b.call_value(json!({
            "op": "begin_github_enrollment",
            "servers": ["sshcast.net"],
            "operator_url": "https://op.sshcast.net",
            "node_name": "browser-b",
            "candidate_user_seed_b64": STANDARD.encode([0x55u8; 48]),
            "node_seed_b64": STANDARD.encode([0x66u8; 48]),
            "eph_secret_b64": STANDARD.encode([0x77u8; 64]),
        }));
        assert_eq!(begin_b["ok"], Value::Bool(true));
        let req_node_pub_b64 = begin_b["start_body"]["node_pubkey_b64"].as_str().unwrap();
        let req_eph_pub_b64 = begin_b["start_body"]["eph_x25519_pub_b64"].as_str().unwrap();

        let sas_b = engine_b.call_value(json!({
            "op": "compute_pairing_sas",
            "existing_user_pubkey": user_pub_tok,
        }));
        let sas_a = engine_a.call_value(json!({
            "op": "compute_incoming_pairing_sas",
            "eph_x25519_pub_b64": req_eph_pub_b64,
        }));
        assert_eq!(sas_b["sas_code"], sas_a["sas_code"]);

        let approved = engine_a.call_value(json!({
            "op": "approve_pairing_request",
            "pairing_id": "pair_test_1",
            "node_name": "browser-b",
            "node_pubkey_b64": req_node_pub_b64,
            "eph_x25519_pub_b64": req_eph_pub_b64,
            "operator_url": "https://op.sshcast.net",
            "now_unix_sec": now_sec,
            "now_unix_ms": now_sec * 1000,
            "approver_eph_secret_b64": STANDARD.encode([0x88u8; 64]),
            "handoff_nonce_b64": STANDARD.encode([0x99u8; 12]),
            "auth_nonce_b64": STANDARD.encode([0xaau8; 16]),
        }));
        assert_eq!(approved["ok"], Value::Bool(true));
        assert!(approved["node_auth_proto_b64"].as_str().is_some());

        let env = &approved["envelope"];
        let paired = engine_b.call_value(json!({
            "op": "complete_paired_enrollment",
            "pairing_id": "pair_test_1",
            "existing_user_pubkey": user_pub_tok,
            "approver_eph_x25519_pub_b64": env["approver_eph_x25519_pub_b64"],
            "approver_signature_b64": env["approver_signature_b64"],
            "handoff_nonce_b64": env["handoff_nonce_b64"],
            "encrypted_handoff_b64": env["encrypted_handoff_b64"],
            "now_unix_sec": now_sec,
        }));
        assert_eq!(paired["ok"], Value::Bool(true));
        assert_eq!(paired["has_user_root_key"], Value::Bool(true));
        assert_eq!(paired["user_pubkey_token"], user_pub_tok);
        assert_eq!(paired["node_id"], "browser-b");
        assert_eq!(paired["needs_cert_renewal"], Value::Bool(false));
    }

    #[test]
    fn test_wasm_recovery_vault_worker_flow_and_ephemeral_ssh_key() {
        use sshcast_proto::bundle::encode_user_cert_token;
        use sshcast_proto::crypto::{derive_user_id, sign_user_cert};
        use sshcast_proto::v1::UserCert;

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x91; 48]);
        let mut engine_a = WasmWorkstationEngine::new();
        let now_sec = 1_750_000_000u64;

        let begin_a = engine_a.call_value(json!({
            "op": "begin_github_enrollment",
            "servers": ["sshcast.net"],
            "operator_url": "https://op.sshcast.net",
            "node_name": "browser-a",
            "candidate_user_seed_b64": STANDARD.encode([0x12u8; 48]),
            "node_seed_b64": STANDARD.encode([0x23u8; 48]),
            "eph_secret_b64": STANDARD.encode([0x34u8; 64]),
        }));
        let user_pub_tok = begin_a["start_body"]["user_pubkey"].as_str().unwrap().to_string();
        let user_pk = parse_user_pubkey_token(&user_pub_tok).unwrap();

        let mut cert_a = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.to_vec(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: now_sec - 10,
            expires_at_unix_sec: now_sec + 7 * 86_400,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert_a, &op_sk);
        engine_a.call_value(json!({
            "op": "finalize_approved_enrollment",
            "cert_token": encode_user_cert_token(&cert_a),
            "now_unix_sec": now_sec,
        }));

        // Worker-split scrypt key derivation (log_n = 10 for fast test)
        let salt_b64 = STANDARD.encode([0x55u8; 16]);
        let dk_set = engine_a.call_value(json!({
            "op": "derive_scrypt_key",
            "passphrase": "correct-battery-horse-staple",
            "salt_b64": salt_b64,
            "log_n": 10,
            "r": 8,
            "p": 1,
        }));
        assert_eq!(dk_set["ok"], Value::Bool(true));

        let enc = engine_a.call_value(json!({
            "op": "encrypt_recovery_vault",
            "derived_key_b64": dk_set["derived_key_b64"],
            "salt_b64": salt_b64,
            "nonce_b64": STANDARD.encode([0x66u8; 12]),
            "log_n": 10,
            "r": 8,
            "p": 1,
            "now_unix_ms": now_sec * 1000,
        }));
        assert_eq!(enc["ok"], Value::Bool(true));
        let vault = &enc["vault"];

        // Device B unlocks with wrong passphrase -> wrong_passphrase: true
        let mut engine_b = WasmWorkstationEngine::new();
        engine_b.call_value(json!({
            "op": "begin_github_enrollment",
            "servers": ["sshcast.net"],
            "operator_url": "https://op.sshcast.net",
            "node_name": "browser-recovered",
            "candidate_user_seed_b64": STANDARD.encode([0x77u8; 48]),
            "node_seed_b64": STANDARD.encode([0x88u8; 48]),
            "eph_secret_b64": STANDARD.encode([0x99u8; 64]),
        }));

        let wrong_dk = engine_b.call_value(json!({
            "op": "derive_scrypt_key",
            "passphrase": "wrong-passphrase",
            "salt_b64": vault["salt_b64"],
            "log_n": vault["kdf_params"]["log_n"],
            "r": vault["kdf_params"]["r"],
            "p": vault["kdf_params"]["p"],
        }));
        let bad_unlock = engine_b.call_value(json!({
            "op": "unlock_recovery_vault",
            "vault": vault,
            "existing_user_pubkey": user_pub_tok,
            "derived_key_b64": wrong_dk["derived_key_b64"],
            "now_unix_sec": now_sec,
            "now_unix_ms": now_sec * 1000,
        }));
        assert_eq!(bad_unlock["ok"], Value::Bool(false));
        assert_eq!(bad_unlock["wrong_passphrase"], Value::Bool(true));

        // Retry with correct passphrase -> succeeds and yields renew_node_auth_proto_b64
        let good_dk = engine_b.call_value(json!({
            "op": "derive_scrypt_key",
            "passphrase": "correct-battery-horse-staple",
            "salt_b64": vault["salt_b64"],
            "log_n": vault["kdf_params"]["log_n"],
            "r": vault["kdf_params"]["r"],
            "p": vault["kdf_params"]["p"],
        }));
        let good_unlock = engine_b.call_value(json!({
            "op": "unlock_recovery_vault",
            "vault": vault,
            "existing_user_pubkey": user_pub_tok,
            "derived_key_b64": good_dk["derived_key_b64"],
            "now_unix_sec": now_sec,
            "now_unix_ms": now_sec * 1000,
        }));
        assert_eq!(good_unlock["ok"], Value::Bool(true));
        assert_eq!(good_unlock["user_pubkey_token"], user_pub_tok);
        assert_eq!(good_unlock["has_user_root_key"], Value::Bool(true));
        assert!(good_unlock["renew_node_auth_proto_b64"].as_str().is_some());

        // Ephemeral SSH keygen defaults to ecdsa-sha2-nistp384, returns authorized_key_line, and can sign challenges
        let gen_key = engine_b.call_value(json!({
            "op": "generate_ssh_key",
            "seed_b64": STANDARD.encode([0xabu8; 64]),
            "comment": "trip-laptop",
        }));
        assert_eq!(gen_key["ok"], Value::Bool(true));
        let auth_line = gen_key["added_key"]["authorized_key_line"].as_str().unwrap();
        assert!(auth_line.starts_with("ecdsa-sha2-nistp384 "));
        assert!(auth_line.ends_with(" trip-laptop"));
    }

    #[test]
    fn test_wasm_export_and_import_workstation_state_roundtrip() {
        use sshcast_proto::crypto::sign_user_cert;
        use sshcast_proto::v1::UserCert;

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x41; 48]);
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x42; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x43; 48]);
        let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x44; 48]);
        let user_pk = user_sk.public_key_bytes();
        let now_sec = 1_750_000_000u64;

        let mut cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.clone(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: now_sec - 60,
            expires_at_unix_sec: now_sec + 7 * 86_400,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert, &op_sk);

        let client_grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "persistent-browser",
            NodeRole::Client,
            now_sec - 60,
            Some(cert),
        );
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());

        let bundle = EnrollmentBundle::new_with_e2ee(
            vec!["https://c1.sshcast.net".to_string()],
            client_sk,
            client_grant,
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
        );
        let bundle_with_rk = format!(
            "{}.rk_{}",
            bundle.encode().unwrap(),
            URL_SAFE_NO_PAD.encode(&*user_sk.seed_bytes())
        );

        let mut engine_a = WasmWorkstationEngine::new();
        let set_res = engine_a.call_value(json!({
            "op": "set_bundle",
            "bundle_str": bundle_with_rk,
            "now_unix_sec": now_sec,
        }));
        assert_eq!(set_res["ok"], Value::Bool(true));

        let p384_res = engine_a.call_value(json!({
            "op": "generate_ssh_key",
            "seed_b64": STANDARD.encode([0x55u8; 64]),
            "comment": "p384-browser@work",
        }));
        assert_eq!(p384_res["ok"], Value::Bool(true));
        let p384_loaded = LoadedSshKey::from_ecdsa_p384_seed(&[0x55u8; 64], "p384-browser@work").unwrap();

        // Deterministic throwaway 2048-bit RSA test fixture (no runtime ssh-keygen dependency)
        const TEST_RSA_OPENSSH_BODY: &str = "\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
NhAAAAAwEAAQAAAQEA8G27e1uzz61yUPGfZ1iKBxeiVmsrX3XBWhjGVZi4Z39MAMFY5nfI
AFLLKfZZl3CY/EonzlPBompdXuABxBcUPh5PmNyGd5YIf1CZAYau4D1ay+1yw8yJecDuh9
TNp6i01/mE1aw7DEoBfOb0gVMLie05LwuogUZu3ZIzGuohNKzkIWc9+VvXrgS1jlnmVa4s
xbLfSGyXrVc6EfnfZfuSmQAeN9V0HNMUcDMqd/mhJ7uT/+cNyp348lOhdiPisTfsTef2bi
PU41hFwv87Um6iYR9S5MbTS92dvlT74JNOIbuW6EaQFYJHmLEiNqfdY6bDv1YcR2SY0EYC
3DF0puRfFQAAA8jUGdyt1BncrQAAAAdzc2gtcnNhAAABAQDwbbt7W7PPrXJQ8Z9nWIoHF6
JWaytfdcFaGMZVmLhnf0wAwVjmd8gAUssp9lmXcJj8SifOU8Gial1e4AHEFxQ+Hk+Y3IZ3
lgh/UJkBhq7gPVrL7XLDzIl5wO6H1M2nqLTX+YTVrDsMSgF85vSBUwuJ7TkvC6iBRm7dkj
Ma6iE0rOQhZz35W9euBLWOWeZVrizFst9IbJetVzoR+d9l+5KZAB431XQc0xRwMyp3+aEn
u5P/5w3KnfjyU6F2I+KxN+xN5/ZuI9TjWEXC/ztSbqJhH1LkxtNL3Z2+VPvgk04hu5boRp
AVgkeYsSI2p91jpsO/VhxHZJjQRgLcMXSm5F8VAAAAAwEAAQAAAQAX2uNjuXUNUYnKozas
M9o6Guu2BFsg1Reyn0uqeYUua7B4ULbH4zGaapyS1MkN4BOl0JvDeob3XPNXswUp1hphkX
NXWOYUnnPIYhBUWO8n+55zJmOhLr2jMXPZUVF4ZaJP3YeDBdwz+3HLWUUAQeOes0VduBvn
e7wLSvK8JGfYCHA6nzaDVFs72dzejjDCNRNvR6vn9RbUOozhCdIhGPOMbxRySn23qEnj27
kYC2+7rnFRkds8Ee4+DA2z6Bf3lCGUE2sHACcGsAjh7fj/AHIUqEV/R/0CTT0f8mtsGjH6
Jd4xB4mPcWyyxhuvKNHLCQYGMUsrv12CH4fJUIwNG2k/AAAAgG6yuS3rDvfqAymYudP8zU
fuoB1uI94edcyfdWrcxFfymGE5b33wXer+vLZkGfDsd+3zfozr1QyMDlpF1ut+vwaCaQvm
idAS+XTdjLOnQv5wTzx78tp+GxYMT3zmAzqBP2DBt8YaJz4e2yaK1za3QJikotFjnx382g
kfyWcth790AAAAgQD813xR7dMmTGjA0wpY31sYPS1dlujsKgrHQKR7AW9cCKuBPHwRq47S
n8hQRzB7fTvYSlLHEH0JB0oaVPiwNcGRRcMY2j3+8mr3d8WCqsEXZNBvp2YNNOPOZ8oot9
2ABkAK1Y01lZyqEcQXCbeq1aHb/5iDsgDt5lJy6EyMn3NSmwAAAIEA826NoXpEB7DRGJm5
6qJTkRWUAcbkY7XLcz9N58WcJus/z6fKN5U6+9RAX+D2gm9/M6XdKCjZSsii5sd+O3244k
H/Ybl9Eo6FROzh2gB/axed4F0cQm1Dkk7dDZomEGRckdhFYx9N9WRT6vDrW13vwvMf/Fgb
/EV21+gR+FJsGA8AAAAQcnNhLWJyb3dzZXJAd29yawECAw==";
        let rsa_pem = format!(
            "-----BEGIN {}-----\n{}\n-----END {}-----\n",
            "OPENSSH PRIVATE KEY", TEST_RSA_OPENSSH_BODY, "OPENSSH PRIVATE KEY"
        );
        let rsa_loaded = LoadedSshKey::parse_openssh_pem(&rsa_pem, None).unwrap();

        let rsa_res = engine_a.call_value(json!({
            "op": "add_ssh_key",
            "pem": rsa_pem,
        }));
        assert_eq!(rsa_res["ok"], Value::Bool(true));

        let orig_keys = engine_a.call_value(json!({ "op": "list_ssh_keys" }))["keys"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(orig_keys.len(), 2);

        let exported = engine_a.call_value(json!({ "op": "export_workstation_state" }));
        assert_eq!(exported["ok"], Value::Bool(true));
        let state = &exported["state"];
        assert_eq!(state["schema_version"], Value::from(1));
        assert!(state["bundle_str"].as_str().unwrap().starts_with("sc2_"));
        assert!(state["user_root_key_token"]
            .as_str()
            .unwrap()
            .starts_with("scu2_"));
        assert_eq!(state["ssh_keys_pem"].as_array().unwrap().len(), 2);

        // Import into a clean engine (simulating browser reload)
        let mut engine_b = WasmWorkstationEngine::new();
        let imported = engine_b.call_value(json!({
            "op": "import_workstation_state",
            "state": state,
            "now_unix_sec": now_sec,
        }));
        assert_eq!(imported["ok"], Value::Bool(true));
        assert_eq!(imported["has_bundle"], Value::Bool(true));
        assert_eq!(imported["has_user_root_key"], Value::Bool(true));
        assert_eq!(imported["key_errors"].as_array().unwrap().len(), 0);
        assert_eq!(imported["bundle"]["node_id"], "persistent-browser");
        assert_eq!(imported["bundle"]["user_id"], derive_user_id(&user_pk));
        assert_eq!(imported["bundle"]["bundle_str"], set_res["bundle_str"]);

        let restored_keys = engine_b.call_value(json!({ "op": "list_ssh_keys" }))["keys"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(restored_keys, orig_keys);
        assert_eq!(restored_keys[0]["key_type"], "ecdsa-sha2-nistp384");
        assert_eq!(restored_keys[0]["comment"], "p384-browser@work");
        assert_eq!(restored_keys[1]["key_type"], "ssh-rsa");
        assert_eq!(restored_keys[1]["comment"], "rsa-browser@work");

        // Restored root key can mint a new RELAY bundle
        let minted = engine_b.call_value(json!({
            "op": "mint_enrollment_bundle",
            "node_id": "relay-after-reload",
            "role": "RELAY",
            "expires_days": 0,
            "include_root_key": false,
            "now_unix_sec": now_sec,
            "node_seed_b64": STANDARD.encode([0x77u8; 48]),
        }));
        assert_eq!(minted["ok"], Value::Bool(true));

        // Restored RSA key can verify & sign an incoming v3 E2EE SignRequest (SHA-256 flags = 2)
        let relay_grant = make_v3_node_grant(
            &user_sk,
            &relay_sk,
            "bastion.after.reload",
            NodeRole::Relay,
            now_sec - 60,
            None,
        );

        let challenge = b"rsa-after-reload-challenge";
        let rsa_reply_kp = HybridKemKeypair::from_seed_32(&[0xa2; 32]);
        let sign_req = build_sealed_sign_request(
            "req-rsa-reload-1",
            now_sec * 1000,
            rsa_loaded.key_blob().to_vec(),
            challenge.to_vec(),
            2,
            Some(ProcessContext {
                hostname: "bastion.after.reload".to_string(),
                uid: 1000,
                pid: 4242,
                comm: "ssh".to_string(),
                cmdline: "ssh prod.internal".to_string(),
                cwd: "/home/user".to_string(),
                ancestors: Vec::new(),
            }),
            None,
            relay_grant,
            &relay_sk,
            &user_sk,
            &rsa_reply_kp,
            0x21,
        );
        let srv_frame = ServerStreamMessage {
            payload: Some(server_stream_message::Payload::SignRequest(sign_req)),
        };
        let dec = engine_b.call_value(json!({
            "op": "decode_server_frame",
            "frame_b64": STANDARD.encode(srv_frame.encode_to_vec()),
            "now_unix_sec": now_sec,
        }));
        assert_eq!(dec["ok"], Value::Bool(true));
        assert_eq!(dec["request"]["has_matching_key"], Value::Bool(true));

        let signed = engine_b.call_value(json!({
            "op": "decide_sign_request",
            "request_id": "req-rsa-reload-1",
            "approved": true,
        }));
        assert_eq!(signed["ok"], Value::Bool(true));
        let resp_bytes = STANDARD.decode(signed["frame_b64"].as_str().unwrap()).unwrap();
        let resp_msg = ClientStreamMessage::decode(resp_bytes.as_slice()).unwrap();
        let Some(client_stream_message::Payload::SignResponse(sr)) = resp_msg.payload else {
            panic!("expected SignResponse");
        };
        let sr_payload = open_verified_sign_response(
            &sr,
            "req-rsa-reload-1",
            "bastion.after.reload",
            "persistent-browser",
            &user_pk,
            &rsa_reply_kp,
            now_sec,
        );
        assert!(sr_payload.approved);
        rsa_loaded
            .verify_ssh_signature_blob(challenge, &sr_payload.signature_blob)
            .unwrap();

        // Restored default P-384 key can also verify & sign an incoming v3 E2EE SignRequest
        let relay_grant2 = make_v3_node_grant(
            &user_sk,
            &relay_sk,
            "bastion.after.reload",
            NodeRole::Relay,
            now_sec - 60,
            None,
        );
        let p384_challenge = b"p384-after-reload-challenge";
        let p384_reply_kp = HybridKemKeypair::from_seed_32(&[0xa3; 32]);
        let p384_sign_req = build_sealed_sign_request(
            "req-p384-reload-1",
            now_sec * 1000,
            p384_loaded.key_blob().to_vec(),
            p384_challenge.to_vec(),
            0,
            Some(ProcessContext {
                hostname: "bastion.after.reload".to_string(),
                uid: 1000,
                pid: 4243,
                comm: "ssh".to_string(),
                cmdline: "ssh prod.internal".to_string(),
                cwd: "/home/user".to_string(),
                ancestors: Vec::new(),
            }),
            None,
            relay_grant2,
            &relay_sk,
            &user_sk,
            &p384_reply_kp,
            0x31,
        );
        let p384_srv_frame = ServerStreamMessage {
            payload: Some(server_stream_message::Payload::SignRequest(p384_sign_req)),
        };
        let dec_p384 = engine_b.call_value(json!({
            "op": "decode_server_frame",
            "frame_b64": STANDARD.encode(p384_srv_frame.encode_to_vec()),
            "now_unix_sec": now_sec,
        }));
        assert_eq!(dec_p384["ok"], Value::Bool(true));
        assert_eq!(dec_p384["request"]["has_matching_key"], Value::Bool(true));
        let signed_p384 = engine_b.call_value(json!({
            "op": "decide_sign_request",
            "request_id": "req-p384-reload-1",
            "approved": true,
        }));
        assert_eq!(signed_p384["ok"], Value::Bool(true));
        let p384_resp_bytes = STANDARD
            .decode(signed_p384["frame_b64"].as_str().unwrap())
            .unwrap();
        let p384_resp_msg = ClientStreamMessage::decode(p384_resp_bytes.as_slice()).unwrap();
        let Some(client_stream_message::Payload::SignResponse(sr2)) = p384_resp_msg.payload else {
            panic!("expected SignResponse for P-384");
        };
        let sr2_payload = open_verified_sign_response(
            &sr2,
            "req-p384-reload-1",
            "bastion.after.reload",
            "persistent-browser",
            &user_pk,
            &p384_reply_kp,
            now_sec,
        );
        assert!(sr2_payload.approved);
        p384_loaded
            .verify_ssh_signature_blob(p384_challenge, &sr2_payload.signature_blob)
            .unwrap();
    }

    #[test]
    fn test_wasm_import_workstation_state_edge_cases() {
        use sshcast_proto::crypto::sign_user_cert;
        use sshcast_proto::v1::UserCert;

        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x31; 48]);
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x32; 48]);
        let other_sk = IdentitySigningKey::from_v2_master_seed(&[0x33; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x34; 48]);
        let user_pk = user_sk.public_key_bytes();

        let mut expired_cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk.clone(),
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 1_700_100_000,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut expired_cert, &op_sk);

        let grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "edge-node",
            NodeRole::Client,
            1_700_000_000,
            Some(expired_cert),
        );
        let bundle_str = EnrollmentBundle::new(
            vec!["https://c1.sshcast.net".to_string()],
            client_sk,
            grant,
        )
        .encode()
        .unwrap();

        let mut engine = WasmWorkstationEngine::new();
        // 1. Expired UserCert restores with user_cert_expired = true
        let res_expired = engine.call_value(json!({
            "op": "import_workstation_state",
            "state": {
                "schema_version": 1,
                "bundle_str": bundle_str,
                "user_root_key_token": null,
                "ssh_keys_pem": [],
            },
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(res_expired["ok"], Value::Bool(true));
        assert_eq!(res_expired["has_bundle"], Value::Bool(true));
        assert_eq!(res_expired["has_user_root_key"], Value::Bool(false));
        assert_eq!(res_expired["bundle"]["user_cert_expired"], Value::Bool(true));

        // 2. Mismatched user_root_key_token vs bundle_str fails without wiping prior state
        let other_rk_tok = WasmWorkstationEngine::format_user_root_key_token(&other_sk);
        let res_mismatch = engine.call_value(json!({
            "op": "import_workstation_state",
            "state": {
                "schema_version": 1,
                "bundle_str": bundle_str,
                "user_root_key_token": other_rk_tok,
                "ssh_keys_pem": [],
            },
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(res_mismatch["ok"], Value::Bool(false));
        let status_after_err = engine.call_value(json!({ "op": "get_identity_status" }));
        assert_eq!(status_after_err["has_bundle"], Value::Bool(true));
        assert_eq!(status_after_err["node_id"], "edge-node");

        // 3. Root-key-only snapshot + keys-only snapshot + corrupt PEM handling
        let valid_rk_tok = WasmWorkstationEngine::format_user_root_key_token(&user_sk);
        let res_rk_only = engine.call_value(json!({
            "op": "import_workstation_state",
            "state": {
                "schema_version": 1,
                "bundle_str": null,
                "user_root_key_token": valid_rk_tok,
                "ssh_keys_pem": [],
            },
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(res_rk_only["ok"], Value::Bool(true));
        assert_eq!(res_rk_only["has_bundle"], Value::Bool(false));
        assert_eq!(res_rk_only["has_user_root_key"], Value::Bool(true));

        let valid_pem = LoadedSshKey::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]),
            "only-key",
        )
        .to_openssh_pem();
        let res_keys_partial = engine.call_value(json!({
            "op": "import_workstation_state",
            "state": {
                "schema_version": 1,
                "bundle_str": null,
                "user_root_key_token": null,
                "ssh_keys_pem": [valid_pem, "not-a-valid-pem"],
            },
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(res_keys_partial["ok"], Value::Bool(true));
        assert_eq!(res_keys_partial["has_bundle"], Value::Bool(false));
        assert_eq!(res_keys_partial["has_user_root_key"], Value::Bool(false));
        assert_eq!(res_keys_partial["keys"].as_array().unwrap().len(), 1);
        assert_eq!(res_keys_partial["key_errors"].as_array().unwrap().len(), 1);

        // 4. clear_identity preserves keys by default, clears when clear_keys=true
        let cleared_default = engine.call_value(json!({ "op": "clear_identity" }));
        assert_eq!(cleared_default["ok"], Value::Bool(true));
        assert_eq!(cleared_default["keys_cleared"], Value::Bool(false));
        assert_eq!(
            engine.call_value(json!({ "op": "list_ssh_keys" }))["keys"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let cleared_all = engine.call_value(json!({
            "op": "clear_identity",
            "clear_keys": true,
        }));
        assert_eq!(cleared_all["ok"], Value::Bool(true));
        assert_eq!(cleared_all["keys_cleared"], Value::Bool(true));
        assert_eq!(
            engine.call_value(json!({ "op": "list_ssh_keys" }))["keys"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn test_wasm_generate_ssh_key_variants_and_sign() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x51; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x52; 48]);
        let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x53; 48]);
        let user_pk = user_sk.public_key_bytes();
        let now_sec = 1_750_000_000u64;

        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let client_grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "variants-browser",
            NodeRole::Client,
            now_sec - 60,
            None,
        );
        let bundle_str = EnrollmentBundle::new_with_e2ee(
            vec!["https://c1.sshcast.net".to_string()],
            client_sk,
            client_grant,
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
        )
        .encode()
        .unwrap();

        let mut engine = WasmWorkstationEngine::new();
        assert_eq!(
            engine.call_value(json!({
                "op": "set_bundle",
                "bundle_str": bundle_str,
                "now_unix_sec": now_sec,
            }))["ok"],
            Value::Bool(true)
        );

        // Short seed fails for default P-384
        let short_err = engine.call_value(json!({
            "op": "generate_ssh_key",
            "seed_b64": STANDARD.encode([0x11u8; 32]),
        }));
        assert_eq!(short_err["ok"], Value::Bool(false));

        // Unsupported key_type fails cleanly
        let bad_type = engine.call_value(json!({
            "op": "generate_ssh_key",
            "key_type": "ecdsa-sha2-nistp256",
            "seed_b64": STANDARD.encode([0x11u8; 64]),
        }));
        assert_eq!(bad_type["ok"], Value::Bool(false));

        // P-521 explicit
        let p521_res = engine.call_value(json!({
            "op": "generate_ssh_key",
            "key_type": "ecdsa-sha2-nistp521",
            "seed_b64": STANDARD.encode([0x66u8; 80]),
            "comment": "p521@wasm",
        }));
        assert_eq!(p521_res["ok"], Value::Bool(true));
        assert_eq!(p521_res["added_key"]["key_type"], "ecdsa-sha2-nistp521");
        assert!(p521_res["added_key"]["authorized_key_line"]
            .as_str()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp521 "));

        // Ed25519 legacy explicit
        let ed_res = engine.call_value(json!({
            "op": "generate_ssh_key",
            "key_type": "ssh-ed25519",
            "seed_b64": STANDARD.encode([0x77u8; 32]),
            "comment": "ed@wasm",
        }));
        assert_eq!(ed_res["ok"], Value::Bool(true));
        assert_eq!(ed_res["added_key"]["key_type"], "ssh-ed25519");

        // Sign challenge with P-521 key (v3 E2EE)
        let p521_expected = LoadedSshKey::from_ecdsa_p521_seed(&[0x66u8; 80], "p521@wasm").unwrap();
        let relay_grant = make_v3_node_grant(
            &user_sk,
            &relay_sk,
            "bastion.variants",
            NodeRole::Relay,
            now_sec - 60,
            None,
        );
        let challenge = b"p521-challenge-payload";
        let reply_kp = HybridKemKeypair::from_seed_32(&[0xa4; 32]);
        let sign_req = build_sealed_sign_request(
            "req-p521-1",
            now_sec * 1000,
            p521_expected.key_blob().to_vec(),
            challenge.to_vec(),
            0,
            Some(ProcessContext {
                hostname: "bastion.variants".to_string(),
                uid: 1000,
                pid: 99,
                comm: "ssh".to_string(),
                cmdline: "ssh db".to_string(),
                cwd: "/home/user".to_string(),
                ancestors: Vec::new(),
            }),
            None,
            relay_grant,
            &relay_sk,
            &user_sk,
            &reply_kp,
            0x41,
        );
        let frame = ServerStreamMessage {
            payload: Some(server_stream_message::Payload::SignRequest(sign_req)),
        };
        assert_eq!(
            engine.call_value(json!({
                "op": "decode_server_frame",
                "frame_b64": STANDARD.encode(frame.encode_to_vec()),
                "now_unix_sec": now_sec,
            }))["request"]["has_matching_key"],
            Value::Bool(true)
        );
        let signed = engine.call_value(json!({
            "op": "decide_sign_request",
            "request_id": "req-p521-1",
            "approved": true,
        }));
        assert_eq!(signed["ok"], Value::Bool(true));
        let resp_bytes = STANDARD.decode(signed["frame_b64"].as_str().unwrap()).unwrap();
        let resp_msg = ClientStreamMessage::decode(resp_bytes.as_slice()).unwrap();
        let Some(client_stream_message::Payload::SignResponse(sr)) = resp_msg.payload else {
            panic!("expected SignResponse");
        };
        let sr_payload = open_verified_sign_response(
            &sr,
            "req-p521-1",
            "bastion.variants",
            "variants-browser",
            &user_pk,
            &reply_kp,
            now_sec,
        );
        assert!(sr_payload.approved);
        p521_expected
            .verify_ssh_signature_blob(challenge, &sr_payload.signature_blob)
            .unwrap();
    }

    #[test]
    fn test_wasm_legacy_v1_bundle_and_root_key_compat() {
        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x51; 32]);
        let client_sk = IdentitySigningKey::from_ed25519_seed(&[0x52; 32]);
        let mut client_grant = NodeGrant {
            user_id: derive_user_id(&user_sk.public_key_bytes()),
            user_pubkey: user_sk.public_key_bytes(),
            node_id: "legacy-workstation".to_string(),
            role: NodeRole::Client as i32,
            node_pubkey: client_sk.public_key_bytes(),
            issued_at_unix_sec: 1_700_000_000,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut client_grant, &user_sk);
        let bundle = EnrollmentBundle::new(
            vec!["https://coord.example.com".to_string()],
            client_sk,
            client_grant,
        );
        let bundle_tok = bundle.encode().unwrap();
        assert!(bundle_tok.starts_with("sc1_"));

        let mut engine = WasmWorkstationEngine::new();
        let res = engine.call_value(json!({
            "op": "set_bundle",
            "bundle_str": format!("{bundle_tok}.rk_{}", URL_SAFE_NO_PAD.encode(&*user_sk.seed_bytes())),
            "now_unix_sec": 1_750_000_000u64,
        }));
        assert_eq!(res["ok"], Value::Bool(true));
        assert_eq!(res["has_user_root_key"], Value::Bool(true));
        assert!(res["user_pubkey_token"].as_str().unwrap().starts_with("sc_pub_"));

        let exp = engine.call_value(json!({ "op": "export_user_root_key" }));
        assert_eq!(exp["ok"], Value::Bool(true));
        assert!(exp["root_key_token"].as_str().unwrap().starts_with("scu1_"));
    }

    #[test]
    fn test_wasm_build_delete_account_request() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x61; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x62; 48]);
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let user_pk = user_sk.public_key_bytes();
        let now_sec = 1_750_000_000u64;
        let now_ms = now_sec * 1000;

        let client_grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "del-browser",
            NodeRole::Client,
            now_sec - 60,
            None,
        );
        let bundle = EnrollmentBundle::new_with_e2ee(
            vec!["https://coord.example.com".to_string()],
            client_sk,
            client_grant,
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
        );

        let mut engine_no_rk = WasmWorkstationEngine::new();
        assert_eq!(
            engine_no_rk.call_value(json!({
                "op": "set_bundle",
                "bundle_str": bundle.encode().unwrap(),
                "now_unix_sec": now_sec,
            }))["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            engine_no_rk.call_value(json!({
                "op": "build_delete_account_request",
                "timestamp_unix_ms": now_ms,
            }))["ok"],
            Value::Bool(false)
        );

        let mut engine = WasmWorkstationEngine::new();
        let bundle_with_rk = format!(
            "{}.rk_{}",
            bundle.encode().unwrap(),
            URL_SAFE_NO_PAD.encode(&*user_sk.seed_bytes())
        );
        assert_eq!(
            engine.call_value(json!({
                "op": "set_bundle",
                "bundle_str": bundle_with_rk,
                "now_unix_sec": now_sec,
            }))["ok"],
            Value::Bool(true)
        );

        let delete_nonce = [0x42u8; 16];
        let node_nonce = [0x77u8; 16];
        let resp = engine.call_value(json!({
            "op": "build_delete_account_request",
            "timestamp_unix_ms": now_ms,
            "delete_nonce_b64": STANDARD.encode(delete_nonce),
            "node_nonce_b64": STANDARD.encode(node_nonce),
        }));
        assert_eq!(resp["ok"], Value::Bool(true));
        assert_eq!(resp["timestamp_unix_ms"], Value::from(now_ms));

        let auth_bytes = STANDARD
            .decode(resp["node_auth_proto_b64"].as_str().unwrap())
            .unwrap();
        let node_auth = sshcast_proto::v1::NodeAuth::decode(auth_bytes.as_slice()).unwrap();
        assert!(node_auth.grant.as_ref().unwrap().user_cert.is_none());
        assert_eq!(node_auth.nonce, node_nonce);
        verify_node_auth(
            &node_auth,
            Some(NodeRole::Client),
            now_ms,
            DEFAULT_MAX_CLOCK_SKEW_MS,
        )
        .unwrap();

        let got_nonce = STANDARD.decode(resp["nonce_b64"].as_str().unwrap()).unwrap();
        assert_eq!(got_nonce, delete_nonce);
        let got_sig = STANDARD
            .decode(resp["user_signature_b64"].as_str().unwrap())
            .unwrap();
        let expected_transcript =
            canonical_delete_account_bytes(&user_pk, now_ms, &got_nonce);
        verify_signature_bytes(&user_pk, &expected_transcript, &got_sig).unwrap();
    }

    #[test]
    fn test_wasm_build_status_frame_report_presence_false() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x71; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x72; 48]);
        let e2ee = derive_user_e2ee_keys(&user_sk.seed_bytes());
        let user_pk = user_sk.public_key_bytes();
        let now_sec = 1_750_000_000u64;
        let now_ms = now_sec * 1000 + 321;

        let client_grant = make_v3_node_grant(
            &user_sk,
            &client_sk,
            "private-browser",
            NodeRole::Client,
            now_sec - 60,
            None,
        );
        let bundle = EnrollmentBundle::new_with_e2ee(
            vec!["https://coord.example.com".to_string()],
            client_sk,
            client_grant,
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key)),
            Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed)),
        );
        let ssh_key = LoadedSshKey::from_ed25519_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[0x88; 32]),
            "stealth@browser",
        );

        let mut engine = WasmWorkstationEngine::new();
        assert_eq!(
            engine.call_value(json!({
                "op": "set_bundle",
                "bundle_str": bundle.encode().unwrap(),
                "now_unix_sec": now_sec,
            }))["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            engine.call_value(json!({
                "op": "add_ssh_key",
                "pem": ssh_key.to_openssh_pem(),
            }))["ok"],
            Value::Bool(true)
        );

        let res = engine.call_value(json!({
            "op": "build_status_frame",
            "last_input_epoch_ms": now_ms,
            "force_active": true,
            "os": "Linux",
            "report_presence": false,
        }));
        assert_eq!(res["ok"], Value::Bool(true));

        let raw = STANDARD.decode(res["frame_b64"].as_str().unwrap()).unwrap();
        let msg = ClientStreamMessage::decode(raw.as_slice()).unwrap();
        let Some(client_stream_message::Payload::Status(st)) = msg.payload else {
            panic!("expected Status payload");
        };
        assert!(st.os.is_empty());
        assert_eq!(st.last_input_epoch_ms, 0);
        assert_eq!(st.keys_updated_at_unix_ms, 0);
        assert!(st.force_active);
        assert!(st.keys.is_empty());
        assert_eq!(st.key_tags.len(), 1);
        assert_eq!(
            st.key_tags[0],
            derive_key_routing_tag(&e2ee.identities_key, ssh_key.key_blob()).to_vec()
        );

        let enc_keys = st.encrypted_keys.as_ref().expect("encrypted_keys must be set");
        let aad = identities_aad(&user_pk, "private-browser");
        let pt = open_symmetric_envelope(&e2ee.identities_key, enc_keys, &aad).unwrap();
        let decoded = PublicKeyListPayload::decode(pt.as_slice()).unwrap();
        assert_eq!(decoded.keys.len(), 1);
        assert_eq!(decoded.keys[0].key_blob, ssh_key.key_blob());
        assert_eq!(decoded.keys[0].comment, "stealth@browser");
    }

    #[test]
    fn test_wasm_import_workstation_state_auto_upgrades_pre_v3_grant() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x91; 48]);
        let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x92; 48]);
        let now_sec = 1_750_000_000u64;
        let now_ms = now_sec * 1000;

        let mut pre_v3_grant = NodeGrant {
            user_id: derive_user_id(&user_sk.public_key_bytes()),
            user_pubkey: user_sk.public_key_bytes(),
            node_id: "pre-v3-browser".to_string(),
            role: NodeRole::Client as i32,
            node_pubkey: client_sk.public_key_bytes(),
            issued_at_unix_sec: now_sec - 60,
            expires_at_unix_sec: 0,
            user_signature: Vec::new(),
            user_cert: None,
            user_enc_pubkey: Vec::new(),
        };
        sign_node_grant(&mut pre_v3_grant, &user_sk);
        let pre_v3_bundle = EnrollmentBundle::new(
            vec!["https://coord.example.com".to_string()],
            client_sk,
            pre_v3_grant,
        );
        let rk_token = WasmWorkstationEngine::format_user_root_key_token(&user_sk);

        let mut engine = WasmWorkstationEngine::new();
        let imp = engine.call_value(json!({
            "op": "import_workstation_state",
            "now_unix_sec": now_sec,
            "state": {
                "schema_version": 1,
                "bundle_str": pre_v3_bundle.encode().unwrap(),
                "user_root_key_token": rk_token,
                "ssh_keys_pem": [],
            }
        }));
        assert_eq!(imp["ok"], Value::Bool(true));
        assert_eq!(imp["bundle_upgraded"], Value::Bool(true));
        assert_eq!(imp["has_bundle"], Value::Bool(true));
        assert_eq!(imp["has_user_root_key"], Value::Bool(true));

        let hs = engine.call_value(json!({
            "op": "build_auth_handshake_frame",
            "now_unix_ms": now_ms,
        }));
        assert_eq!(hs["ok"], Value::Bool(true));
        let hs_raw = STANDARD.decode(hs["frame_b64"].as_str().unwrap()).unwrap();
        let hs_msg = ClientStreamMessage::decode(hs_raw.as_slice()).unwrap();
        let Some(client_stream_message::Payload::AuthHandshake(auth)) = hs_msg.payload else {
            panic!("expected AuthHandshake");
        };
        let upgraded_grant = auth.grant.expect("grant must exist");
        assert_eq!(upgraded_grant.user_enc_pubkey.len(), 1282);
        verify_node_grant(&upgraded_grant, now_sec).unwrap();

        let status = engine.call_value(json!({
            "op": "build_status_frame",
            "last_input_epoch_ms": now_ms,
            "now_unix_ms": now_ms,
            "force_active": false,
            "os": "browser-wasm",
        }));
        assert_eq!(status["ok"], Value::Bool(true));
    }
}
