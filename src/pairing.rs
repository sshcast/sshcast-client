//! End-to-end encrypted device pairing handoff and RFC 7914 `scrypt` recovery vault primitives.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{
    Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey, Key as MlKemKey, MlKem768,
    Seed as MlKemSeed, B32 as MlKemB32,
};
use p384::elliptic_curve::sec1::ToSec1Point;
use prost::Message;
#[cfg(not(target_arch = "wasm32"))]
use rand::rngs::OsRng;
#[cfg(not(target_arch = "wasm32"))]
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use sshcast_proto::crypto::{
    parse_pubkey_token, sign_node_grant, validate_public_key_bytes,
    verify_node_grant, verify_signature_bytes, IdentitySigningKey, USER_PUBKEY_PREFIX_V1,
    USER_PUBKEY_PREFIX_V2, V2_MASTER_SEED_LEN,
};
use sshcast_proto::v1::{NodeGrant, NodeRole, UserCert};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const PAIRING_KEM_HYBRID_P384_MLKEM768: u8 = 0x02;
pub const V2_PAIR_EPH_SEED_LEN: usize = 64;
pub const V2_PAIR_P384_PUB_LEN: usize = 97;
pub const V2_PAIR_MLKEM768_EK_LEN: usize = 1184;
pub const V2_PAIR_MLKEM768_CT_LEN: usize = 1088;
pub const V2_PAIR_REQ_PUB_LEN: usize = 1 + V2_PAIR_P384_PUB_LEN + V2_PAIR_MLKEM768_EK_LEN; // 1282
pub const V2_PAIR_APP_PUB_LEN: usize = 1 + V2_PAIR_P384_PUB_LEN + V2_PAIR_MLKEM768_CT_LEN; // 1186

const DOMAIN_PAIR_SAS: &[u8] = b"sshcast-pair-sas-v1\x00";
const DOMAIN_PAIR_SIG: &[u8] = b"sshcast-pair-sig-v1\x00";
const DOMAIN_PAIR_HANDOFF: &[u8] = b"sshcast-pair-handoff-v1\x00";
const DOMAIN_PAIR_AAD: &[u8] = b"sshcast-pair-aad-v1\x00";
const DOMAIN_RECOVERY_VAULT_AAD: &[u8] = b"sshcast-recovery-vault-v1\x00";

const DOMAIN_PAIR_SAS_V2: &[u8] = b"sshcast-pair-sas-v2\x00";
const DOMAIN_PAIR_SIG_V2: &[u8] = b"sshcast-pair-sig-v2\x00";
const DOMAIN_PAIR_HANDOFF_V2: &[u8] = b"sshcast-pair-handoff-v2\x00";
const DOMAIN_PAIR_AAD_V2: &[u8] = b"sshcast-pair-aad-v2\x00";
const DOMAIN_RECOVERY_VAULT_AAD_V2: &[u8] = b"sshcast-recovery-vault-v2\x00";

const AEAD_TAG_LEN: usize = 16;
const AEAD_NONCE_LEN: usize = 12;
const MAX_SCRYPT_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_VAULT_CIPHERTEXT_BYTES: usize = 4096;

/// Parses a `sc_pub2_<b64url>` or legacy `sc_pub_<64 hex>` user public key token into raw key bytes.
pub fn parse_user_pubkey_token(token: &str) -> Result<Vec<u8>> {
    let trimmed = token.trim();
    if !trimmed.starts_with(USER_PUBKEY_PREFIX_V2) && !trimmed.starts_with(USER_PUBKEY_PREFIX_V1) {
        bail!(
            "user pubkey token must start with '{USER_PUBKEY_PREFIX_V2}' or '{USER_PUBKEY_PREFIX_V1}'"
        );
    }
    parse_pubkey_token(trimmed).map_err(|e| anyhow!("invalid user pubkey token: {e}"))
}

fn push_len_prefixed(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn derive_p384_ephemeral_secret(domain: &[u8], seed: &[u8]) -> p384::SecretKey {
    for ctr in 0u32.. {
        let mut h = Sha512::new();
        h.update(domain);
        h.update(seed);
        h.update(ctr.to_be_bytes());
        let digest: Zeroizing<[u8; 64]> = Zeroizing::new(h.finalize().into());
        if let Ok(sk) = p384::SecretKey::from_slice(&digest[..48]) {
            return sk;
        }
    }
    unreachable!("P-384 ephemeral rejection loop always succeeds")
}

/// Computes the 6-digit (`XXX-XXX`) Short Authentication String (SAS) displayed on both
/// workstations so the user can verify the requester's ephemeral key out-of-band.
pub fn compute_pairing_sas_code(
    existing_user_pubkey: &[u8],
    requester_eph_pub: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    if existing_user_pubkey.len() == 32 && requester_eph_pub.len() == 32 {
        hasher.update(DOMAIN_PAIR_SAS);
        hasher.update(existing_user_pubkey);
        hasher.update(requester_eph_pub);
    } else {
        let mut buf = Vec::with_capacity(
            DOMAIN_PAIR_SAS_V2.len() + 8 + existing_user_pubkey.len() + requester_eph_pub.len(),
        );
        buf.extend_from_slice(DOMAIN_PAIR_SAS_V2);
        push_len_prefixed(&mut buf, existing_user_pubkey);
        push_len_prefixed(&mut buf, requester_eph_pub);
        hasher.update(&buf);
    }
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let num = val % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

/// Plaintext payload sealed inside `PairingHandoffEnvelope.encrypted_handoff_b64`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingHandoffPayload {
    pub version: u32,
    pub grant_proto_b64: String,
    pub user_privkey_seed_b64: String,
    pub servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_url: Option<String>,
}

/// Signed and AEAD-encrypted pairing response transmitted via the operator server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingHandoffEnvelope {
    pub approver_eph_x25519_pub_b64: String,
    pub approver_signature_b64: String,
    pub handoff_nonce_b64: String,
    pub encrypted_handoff_b64: String,
}

/// Verified and decrypted workstation enrollment material produced on Workstation B.
#[derive(Debug, Clone)]
pub struct VerifiedPairingHandoff {
    pub grant: NodeGrant,
    pub user_signing_key: IdentitySigningKey,
    pub node_signing_key: IdentitySigningKey,
    pub servers: Vec<String>,
    pub operator_url: Option<String>,
}

#[derive(Debug)]
enum RequesterEphemeralKey {
    V1X25519 {
        secret: Zeroizing<[u8; 32]>,
        pub_bytes: [u8; 32],
    },
    V2HybridP384MlKem768 {
        p384_sk: p384::SecretKey,
        mlkem_dk: Box<DecapsulationKey<MlKem768>>,
        pub_blob: Vec<u8>,
    },
}

/// Ephemeral KEM keypair and fresh node identity generated by the requesting workstation.
#[derive(Debug)]
pub struct RequesterPairingKeys {
    node_signing_key: IdentitySigningKey,
    eph: RequesterEphemeralKey,
}

impl RequesterPairingKeys {
    /// Constructs pairing keys from caller-supplied node seed (`48`/`49` bytes v2 or `32` bytes v1)
    /// and ephemeral KEM seed (`64` bytes v2 P-384+ML-KEM-768 or `32` bytes v1 X25519).
    pub fn from_seeds(node_seed: &[u8], eph_seed: &[u8]) -> Result<Self> {
        let node_signing_key = if node_seed.len() == V2_MASTER_SEED_LEN {
            let arr: &[u8; V2_MASTER_SEED_LEN] = node_seed
                .try_into()
                .map_err(|_| anyhow!("invalid 48-byte node seed"))?;
            IdentitySigningKey::from_v2_master_seed(arr)
        } else {
            IdentitySigningKey::from_seed_bytes(node_seed)
                .map_err(|e| anyhow!("invalid requester node_seed: {e}"))?
        };

        let eph = if eph_seed.len() == V2_PAIR_EPH_SEED_LEN {
            let p384_sk = derive_p384_ephemeral_secret(b"sshcast-pair-v2-p384-eph\x00", eph_seed);

            let mut h_d = Sha512::new();
            h_d.update(b"sshcast-pair-v2-mlkem-d\x00");
            h_d.update(eph_seed);
            let dig_d: Zeroizing<[u8; 64]> = Zeroizing::new(h_d.finalize().into());

            let mut h_z = Sha512::new();
            h_z.update(b"sshcast-pair-v2-mlkem-z\x00");
            h_z.update(eph_seed);
            let dig_z: Zeroizing<[u8; 64]> = Zeroizing::new(h_z.finalize().into());

            let mut mlkem_seed = Zeroizing::new(MlKemSeed::default());
            mlkem_seed[..32].copy_from_slice(&dig_d[..32]);
            mlkem_seed[32..].copy_from_slice(&dig_z[..32]);
            let mlkem_dk = Box::new(DecapsulationKey::<MlKem768>::from_seed(*mlkem_seed));

            let p384_point = p384_sk.public_key().to_sec1_point(false);
            let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
            let mut pub_blob = Vec::with_capacity(V2_PAIR_REQ_PUB_LEN);
            pub_blob.push(PAIRING_KEM_HYBRID_P384_MLKEM768);
            pub_blob.extend_from_slice(p384_point.as_bytes());
            pub_blob.extend_from_slice(ek_bytes.as_slice());

            RequesterEphemeralKey::V2HybridP384MlKem768 {
                p384_sk,
                mlkem_dk,
                pub_blob,
            }
        } else if eph_seed.len() == 32 {
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(eph_seed);
            let pub_bytes = x25519_public_from_secret(&secret);
            RequesterEphemeralKey::V1X25519 { secret, pub_bytes }
        } else {
            bail!(
                "invalid pairing eph_seed length {} (expected {} bytes for v2 P-384+ML-KEM-768 or 32 bytes for legacy X25519)",
                eph_seed.len(),
                V2_PAIR_EPH_SEED_LEN
            );
        };

        Ok(Self {
            node_signing_key,
            eph,
        })
    }

    /// Generates a fresh v2 hybrid P-384 + ML-DSA-65 node signing key and v2 hybrid P-384 + ML-KEM-768 pairing keypair.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self> {
        let mut node_seed = Zeroizing::new([0u8; V2_MASTER_SEED_LEN]);
        OsRng.fill_bytes(&mut *node_seed);
        let mut eph_seed = Zeroizing::new([0u8; V2_PAIR_EPH_SEED_LEN]);
        OsRng.fill_bytes(&mut *eph_seed);
        Self::from_seeds(&*node_seed, &*eph_seed)
    }

    /// Returns the newly generated workstation node signing key.
    pub fn node_signing_key(&self) -> &IdentitySigningKey {
        &self.node_signing_key
    }

    /// Returns the serialized ephemeral pairing public key bytes (`1282`B v2 or `32`B v1).
    pub fn eph_public_bytes(&self) -> &[u8] {
        match &self.eph {
            RequesterEphemeralKey::V1X25519 { pub_bytes, .. } => pub_bytes.as_slice(),
            RequesterEphemeralKey::V2HybridP384MlKem768 { pub_blob, .. } => pub_blob.as_slice(),
        }
    }

    /// Returns the standard base64-encoded node public key (`2050`B v2 or `32`B v1).
    pub fn node_pubkey_b64(&self) -> String {
        STANDARD.encode(self.node_signing_key.public_key_bytes())
    }

    /// Returns the standard base64-encoded ephemeral KEM public key blob.
    pub fn eph_x25519_pub_b64(&self) -> String {
        STANDARD.encode(self.eph_public_bytes())
    }

    /// Computes the 6-digit (`XXX-XXX`) SAS verification code for this pairing session.
    pub fn sas_code(&self, existing_user_pubkey: &[u8]) -> String {
        compute_pairing_sas_code(existing_user_pubkey, self.eph_public_bytes())
    }

    /// Verifies the approver's transcript signature, derives the hybrid P-384 + ML-KEM-768 (or legacy X25519) key,
    /// decrypts the pairing handoff envelope, and validates the inner root key and `NodeGrant`
    /// using the supplied `now_unix_sec`.
    pub fn decrypt_and_verify_handoff_at(
        self,
        pairing_id: &str,
        existing_user_pubkey: &[u8],
        envelope: &PairingHandoffEnvelope,
        now_unix_sec: u64,
    ) -> Result<VerifiedPairingHandoff> {
        if pairing_id.is_empty() {
            bail!("pairing_id cannot be empty");
        }
        validate_public_key_bytes(existing_user_pubkey)
            .map_err(|e| anyhow!("invalid existing_user_pubkey: {e}"))?;

        let app_eph = decode_base64_flexible(&envelope.approver_eph_x25519_pub_b64)
            .context("invalid base64 in approver_eph_x25519_pub_b64")?;
        let approver_sig_bytes = decode_base64_flexible(&envelope.approver_signature_b64)
            .context("invalid base64 in approver_signature_b64")?;
        let nonce_bytes: [u8; AEAD_NONCE_LEN] =
            decode_base64_fixed(&envelope.handoff_nonce_b64, "handoff_nonce_b64")?;
        let ciphertext = decode_base64_flexible(&envelope.encrypted_handoff_b64)
            .context("invalid base64 in encrypted_handoff_b64")?;
        if ciphertext.len() < AEAD_TAG_LEN {
            bail!("encrypted_handoff_b64 is shorter than ChaCha20-Poly1305 tag");
        }

        let req_eph = self.eph_public_bytes();
        let sig_msg = if existing_user_pubkey.len() == 32 && app_eph.len() == 32 && req_eph.len() == 32
        {
            pairing_signature_message_v1(pairing_id, &app_eph, req_eph, &nonce_bytes, &ciphertext)
        } else {
            pairing_signature_message_v2(pairing_id, &app_eph, req_eph, &nonce_bytes, &ciphertext)
        };
        verify_signature_bytes(existing_user_pubkey, &sig_msg, &approver_sig_bytes)
            .map_err(|e| anyhow!("approver signature verification failed on pairing handoff: {e}"))?;

        let (aead_key, aad) = match &self.eph {
            RequesterEphemeralKey::V2HybridP384MlKem768 {
                p384_sk,
                mlkem_dk,
                pub_blob,
            } => {
                if app_eph.len() != V2_PAIR_APP_PUB_LEN
                    || app_eph[0] != PAIRING_KEM_HYBRID_P384_MLKEM768
                {
                    bail!(
                        "invalid v2 approver_eph_x25519_pub_b64 (expected {V2_PAIR_APP_PUB_LEN} bytes with tag 0x02)"
                    );
                }
                let p384_slice = &app_eph[1..1 + V2_PAIR_P384_PUB_LEN];
                if p384_slice[0] != 0x04 {
                    bail!("approver P-384 ephemeral key must be uncompressed SEC1");
                }
                let peer_p384_pub = p384::PublicKey::from_sec1_bytes(p384_slice)
                    .map_err(|_| anyhow!("invalid approver P-384 ephemeral public key"))?;
                let ct = MlKemCiphertext::<MlKem768>::try_from(
                    &app_eph[1 + V2_PAIR_P384_PUB_LEN..],
                )
                .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length"))?;

                let ss_mlkem = Zeroizing::new(mlkem_dk.decapsulate(&ct));
                let shared_ecdh =
                    p384::ecdh::diffie_hellman(p384_sk.to_nonzero_scalar(), peer_p384_pub.as_affine());
                let mut ikm = Zeroizing::new([0u8; 32 + 48]);
                ikm[..32].copy_from_slice(ss_mlkem.as_slice());
                ikm[32..].copy_from_slice(shared_ecdh.raw_secret_bytes().as_slice());

                let key = derive_pairing_aead_key_v2(
                    &*ikm,
                    existing_user_pubkey,
                    pairing_id,
                    &app_eph,
                    pub_blob,
                );
                let aad = pairing_aad_v2(pairing_id, existing_user_pubkey, &app_eph, pub_blob);
                (key, aad)
            }
            RequesterEphemeralKey::V1X25519 { secret, pub_bytes } => {
                let eph_pub_a: [u8; 32] = app_eph.as_slice().try_into().map_err(|_| {
                    anyhow!("invalid legacy approver_eph_x25519_pub_b64 (expected 32 bytes)")
                })?;
                let shared = x25519_diffie_hellman(secret, &eph_pub_a)?;
                if existing_user_pubkey.len() == 32 {
                    let key = derive_pairing_aead_key_v1(
                        &*shared,
                        existing_user_pubkey,
                        pairing_id,
                        &eph_pub_a,
                        pub_bytes,
                    );
                    let aad = pairing_aad_v1(pairing_id, existing_user_pubkey, &eph_pub_a, pub_bytes);
                    (key, aad)
                } else {
                    let key = derive_pairing_aead_key_v2(
                        &*shared,
                        existing_user_pubkey,
                        pairing_id,
                        &eph_pub_a,
                        pub_bytes,
                    );
                    let aad = pairing_aad_v2(pairing_id, existing_user_pubkey, &eph_pub_a, pub_bytes);
                    (key, aad)
                }
            }
        };

        let mut buf = Zeroizing::new(ciphertext);
        let plaintext = chacha20_poly1305_open_in_place(
            &aead_key,
            &nonce_bytes,
            aad.as_slice(),
            buf.as_mut_slice(),
        )
        .map_err(|_| anyhow!("pairing handoff AEAD decryption failed"))?;

        let mut payload: PairingHandoffPayload =
            serde_json::from_slice(plaintext).context("failed to parse PairingHandoffPayload")?;
        buf.zeroize();

        if payload.version != 1 && payload.version != 2 {
            payload.user_privkey_seed_b64.zeroize();
            bail!("unsupported PairingHandoffPayload version {}", payload.version);
        }

        let user_signing_key =
            decode_identity_signing_key(&payload.user_privkey_seed_b64, "user_privkey_seed_b64");
        payload.user_privkey_seed_b64.zeroize();
        let user_signing_key = user_signing_key?;
        if user_signing_key.public_key_bytes().as_slice() != existing_user_pubkey {
            bail!("decrypted user_privkey_seed_b64 does not match existing_user_pubkey");
        }

        let grant_bytes = URL_SAFE_NO_PAD
            .decode(payload.grant_proto_b64.trim())
            .context("invalid URL-safe base64 in grant_proto_b64")?;
        let grant = NodeGrant::decode(grant_bytes.as_slice())
            .context("failed to decode NodeGrant protobuf in pairing handoff")?;

        verify_node_grant(&grant, now_unix_sec)
            .context("pairing handoff NodeGrant verification failed")?;

        if grant.role != NodeRole::Client as i32 {
            bail!("pairing handoff NodeGrant role must be CLIENT (got {})", grant.role);
        }
        if grant.user_pubkey.as_slice() != existing_user_pubkey {
            bail!("pairing handoff NodeGrant user_pubkey does not match existing_user_pubkey");
        }
        let expected_node_pub = self.node_signing_key.public_key_bytes();
        if grant.node_pubkey.as_slice() != expected_node_pub.as_slice() {
            bail!("pairing handoff NodeGrant node_pubkey does not match requester node key");
        }

        Ok(VerifiedPairingHandoff {
            grant,
            user_signing_key,
            node_signing_key: self.node_signing_key,
            servers: payload.servers,
            operator_url: payload.operator_url,
        })
    }

    /// Verifies the approver's transcript signature, derives the hybrid/X25519 key,
    /// decrypts the pairing handoff envelope, and validates the inner root key and `NodeGrant`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn decrypt_and_verify_handoff(
        self,
        pairing_id: &str,
        existing_user_pubkey: &[u8],
        envelope: &PairingHandoffEnvelope,
    ) -> Result<VerifiedPairingHandoff> {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.decrypt_and_verify_handoff_at(pairing_id, existing_user_pubkey, envelope, now_sec)
    }
}

/// Approver-side helper that mints a client `NodeGrant`, seals the user root key and config into
/// an E2E-encrypted `PairingHandoffEnvelope`, and signs the handoff transcript with `user_sk`
/// using caller-provided `now_unix_sec` and entropy.
#[allow(clippy::too_many_arguments)]
pub fn create_encrypted_pairing_handoff_with_entropy(
    user_sk: &IdentitySigningKey,
    user_cert: Option<UserCert>,
    pairing_id: &str,
    requester_node_name: &str,
    requester_node_pubkey: &[u8],
    requester_eph_pub: &[u8],
    servers: Vec<String>,
    operator_url: Option<String>,
    now_unix_sec: u64,
    approver_eph_seed: &[u8],
    nonce_bytes: [u8; AEAD_NONCE_LEN],
) -> Result<PairingHandoffEnvelope> {
    if pairing_id.is_empty() {
        bail!("pairing_id cannot be empty");
    }
    let node_id = requester_node_name.trim();
    if node_id.is_empty() {
        bail!("requester_node_name cannot be empty");
    }
    validate_public_key_bytes(requester_node_pubkey)
        .map_err(|e| anyhow!("invalid requester_node_pubkey: {e}"))?;

    let user_pubkey = user_sk.public_key_bytes();
    let user_e2ee = sshcast_proto::e2ee::derive_user_e2ee_keys(&user_sk.seed_bytes());
    let verified_cert = user_cert.filter(|c| c.user_pubkey.as_slice() == user_pubkey.as_slice());

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: node_id.to_string(),
        role: NodeRole::Client as i32,
        node_pubkey: requester_node_pubkey.to_vec(),
        issued_at_unix_sec: now_unix_sec,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: verified_cert,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, user_sk);

    let mut grant_bytes = Vec::new();
    grant
        .encode(&mut grant_bytes)
        .expect("prost encode cannot fail on Vec");

    let (app_eph, aead_key, aad, payload_version) =
        if requester_eph_pub.len() == V2_PAIR_REQ_PUB_LEN
            && requester_eph_pub[0] == PAIRING_KEM_HYBRID_P384_MLKEM768
        {
            if approver_eph_seed.len() != V2_PAIR_EPH_SEED_LEN {
                bail!(
                    "expected {V2_PAIR_EPH_SEED_LEN}-byte approver_eph_seed for v2 pairing, got {}",
                    approver_eph_seed.len()
                );
            }
            let p384_slice = &requester_eph_pub[1..1 + V2_PAIR_P384_PUB_LEN];
            if p384_slice[0] != 0x04 {
                bail!("requester P-384 ephemeral key must be uncompressed SEC1");
            }
            let peer_p384_pub = p384::PublicKey::from_sec1_bytes(p384_slice)
                .map_err(|_| anyhow!("invalid requester P-384 ephemeral public key"))?;
            let ek_key = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(
                &requester_eph_pub[1 + V2_PAIR_P384_PUB_LEN..],
            )
            .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key length"))?;
            let mlkem_ek = EncapsulationKey::<MlKem768>::new(&ek_key)
                .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;

            let app_p384_sk =
                derive_p384_ephemeral_secret(b"sshcast-pair-v2-p384-app\x00", approver_eph_seed);

            let mut h_m = Sha512::new();
            h_m.update(b"sshcast-pair-v2-mlkem-m\x00");
            h_m.update(approver_eph_seed);
            let dig_m: Zeroizing<[u8; 64]> = Zeroizing::new(h_m.finalize().into());
            let mut m = Zeroizing::new(MlKemB32::default());
            m.copy_from_slice(&dig_m[..32]);

            let (ct, ss_mlkem) = mlkem_ek.encapsulate_deterministic(&m);
            let ss_mlkem = Zeroizing::new(ss_mlkem);
            let shared_ecdh =
                p384::ecdh::diffie_hellman(app_p384_sk.to_nonzero_scalar(), peer_p384_pub.as_affine());

            let app_p384_point = app_p384_sk.public_key().to_sec1_point(false);
            let mut app_eph = Vec::with_capacity(V2_PAIR_APP_PUB_LEN);
            app_eph.push(PAIRING_KEM_HYBRID_P384_MLKEM768);
            app_eph.extend_from_slice(app_p384_point.as_bytes());
            app_eph.extend_from_slice(ct.as_slice());

            let mut ikm = Zeroizing::new([0u8; 32 + 48]);
            ikm[..32].copy_from_slice(ss_mlkem.as_slice());
            ikm[32..].copy_from_slice(shared_ecdh.raw_secret_bytes().as_slice());

            let key = derive_pairing_aead_key_v2(
                &*ikm,
                &user_pubkey,
                pairing_id,
                &app_eph,
                requester_eph_pub,
            );
            let aad = pairing_aad_v2(pairing_id, &user_pubkey, &app_eph, requester_eph_pub);
            (app_eph, key, aad, 2u32)
        } else if requester_eph_pub.len() == 32 {
            if approver_eph_seed.len() != 32 {
                bail!(
                    "expected 32-byte approver_eph_seed for legacy X25519 pairing, got {}",
                    approver_eph_seed.len()
                );
            }
            let mut eph_secret = Zeroizing::new([0u8; 32]);
            eph_secret.copy_from_slice(approver_eph_seed);
            let app_eph_arr = x25519_public_from_secret(&eph_secret);
            let req_eph_arr: [u8; 32] = requester_eph_pub.try_into().unwrap();
            let shared = x25519_diffie_hellman(&eph_secret, &req_eph_arr)?;
            if user_pubkey.len() == 32 {
                let key = derive_pairing_aead_key_v1(
                    &*shared,
                    &user_pubkey,
                    pairing_id,
                    &app_eph_arr,
                    requester_eph_pub,
                );
                let aad = pairing_aad_v1(pairing_id, &user_pubkey, &app_eph_arr, requester_eph_pub);
                (app_eph_arr.to_vec(), key, aad, 1u32)
            } else {
                let key = derive_pairing_aead_key_v2(
                    &*shared,
                    &user_pubkey,
                    pairing_id,
                    &app_eph_arr,
                    requester_eph_pub,
                );
                let aad = pairing_aad_v2(pairing_id, &user_pubkey, &app_eph_arr, requester_eph_pub);
                (app_eph_arr.to_vec(), key, aad, 2u32)
            }
        } else {
            bail!(
                "invalid requester_eph_pub length {} (expected {V2_PAIR_REQ_PUB_LEN} bytes v2 or 32 bytes legacy X25519)",
                requester_eph_pub.len()
            );
        };

    let user_seed = user_sk.seed_bytes();
    let mut payload = PairingHandoffPayload {
        version: payload_version,
        grant_proto_b64: URL_SAFE_NO_PAD.encode(&grant_bytes),
        user_privkey_seed_b64: URL_SAFE_NO_PAD.encode(&*user_seed),
        servers,
        operator_url,
    };

    let mut payload_bytes = Zeroizing::new(
        serde_json::to_vec(&payload).context("failed to serialize PairingHandoffPayload")?,
    );
    payload.user_privkey_seed_b64.zeroize();
    drop(payload);

    let mut seal_buf = Zeroizing::new(Vec::with_capacity(payload_bytes.len() + AEAD_TAG_LEN));
    seal_buf.extend_from_slice(&payload_bytes);
    payload_bytes.zeroize();

    chacha20_poly1305_seal_in_place(&aead_key, &nonce_bytes, aad.as_slice(), &mut seal_buf);

    let sig_msg = if user_pubkey.len() == 32 && app_eph.len() == 32 && requester_eph_pub.len() == 32 {
        pairing_signature_message_v1(
            pairing_id,
            &app_eph,
            requester_eph_pub,
            &nonce_bytes,
            &seal_buf,
        )
    } else {
        pairing_signature_message_v2(
            pairing_id,
            &app_eph,
            requester_eph_pub,
            &nonce_bytes,
            &seal_buf,
        )
    };
    let approver_sig = user_sk.sign(&sig_msg);

    Ok(PairingHandoffEnvelope {
        approver_eph_x25519_pub_b64: STANDARD.encode(&app_eph),
        approver_signature_b64: STANDARD.encode(&approver_sig),
        handoff_nonce_b64: STANDARD.encode(nonce_bytes),
        encrypted_handoff_b64: STANDARD.encode(&*seal_buf),
    })
}

/// Approver-side helper that mints a client `NodeGrant`, seals the user root key and config into
/// an E2E-encrypted `PairingHandoffEnvelope`, and signs the handoff transcript with `user_sk`.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn create_encrypted_pairing_handoff(
    user_sk: &IdentitySigningKey,
    user_cert: Option<UserCert>,
    pairing_id: &str,
    requester_node_name: &str,
    requester_node_pubkey: &[u8],
    requester_eph_pub: &[u8],
    servers: Vec<String>,
    operator_url: Option<String>,
) -> Result<PairingHandoffEnvelope> {
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let eph_len = if requester_eph_pub.len() == V2_PAIR_REQ_PUB_LEN {
        V2_PAIR_EPH_SEED_LEN
    } else {
        32
    };
    let mut eph_seed = Zeroizing::new(vec![0u8; eph_len]);
    OsRng.fill_bytes(&mut eph_seed);
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    create_encrypted_pairing_handoff_with_entropy(
        user_sk,
        user_cert,
        pairing_id,
        requester_node_name,
        requester_node_pubkey,
        requester_eph_pub,
        servers,
        operator_url,
        now_sec,
        &eph_seed,
        nonce_bytes,
    )
}

fn derive_pairing_aead_key_v1(
    shared_secret: &[u8],
    existing_user_pubkey: &[u8],
    pairing_id: &str,
    eph_pub_a: &[u8],
    eph_pub_b: &[u8],
) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_sha256_extract(existing_user_pubkey, shared_secret);
    let info = [DOMAIN_PAIR_HANDOFF, pairing_id.as_bytes(), eph_pub_a, eph_pub_b];
    hkdf_sha256_expand_32(&prk, &info)
}

fn derive_pairing_aead_key_v2(
    ikm: &[u8],
    existing_user_pubkey: &[u8],
    pairing_id: &str,
    app_eph: &[u8],
    req_eph: &[u8],
) -> Zeroizing<[u8; 32]> {
    let prk = hkdf_sha256_extract(existing_user_pubkey, ikm);
    let mut info =
        Vec::with_capacity(DOMAIN_PAIR_HANDOFF_V2.len() + 12 + pairing_id.len() + app_eph.len() + req_eph.len());
    info.extend_from_slice(DOMAIN_PAIR_HANDOFF_V2);
    push_len_prefixed(&mut info, pairing_id.as_bytes());
    push_len_prefixed(&mut info, app_eph);
    push_len_prefixed(&mut info, req_eph);
    hkdf_sha256_expand_32(&prk, &[&info])
}

fn pairing_signature_message_v1(
    pairing_id: &str,
    eph_pub_a: &[u8],
    eph_pub_b: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
    ciphertext: &[u8],
) -> Vec<u8> {
    let ct_hash = Sha256::digest(ciphertext);
    let mut msg = Vec::with_capacity(
        DOMAIN_PAIR_SIG.len() + pairing_id.len() + eph_pub_a.len() + eph_pub_b.len() + AEAD_NONCE_LEN + 32,
    );
    msg.extend_from_slice(DOMAIN_PAIR_SIG);
    msg.extend_from_slice(pairing_id.as_bytes());
    msg.extend_from_slice(eph_pub_a);
    msg.extend_from_slice(eph_pub_b);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&ct_hash);
    msg
}

fn pairing_signature_message_v2(
    pairing_id: &str,
    app_eph: &[u8],
    req_eph: &[u8],
    nonce: &[u8; AEAD_NONCE_LEN],
    ciphertext: &[u8],
) -> Vec<u8> {
    let ct_hash = Sha256::digest(ciphertext);
    let mut msg = Vec::with_capacity(
        DOMAIN_PAIR_SIG_V2.len() + 12 + pairing_id.len() + app_eph.len() + req_eph.len() + AEAD_NONCE_LEN + 32,
    );
    msg.extend_from_slice(DOMAIN_PAIR_SIG_V2);
    push_len_prefixed(&mut msg, pairing_id.as_bytes());
    push_len_prefixed(&mut msg, app_eph);
    push_len_prefixed(&mut msg, req_eph);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&ct_hash);
    msg
}

fn pairing_aad_v1(
    pairing_id: &str,
    existing_user_pubkey: &[u8],
    eph_pub_a: &[u8],
    eph_pub_b: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_PAIR_AAD.len() + pairing_id.len() + existing_user_pubkey.len() + eph_pub_a.len() + eph_pub_b.len(),
    );
    aad.extend_from_slice(DOMAIN_PAIR_AAD);
    aad.extend_from_slice(pairing_id.as_bytes());
    aad.extend_from_slice(existing_user_pubkey);
    aad.extend_from_slice(eph_pub_a);
    aad.extend_from_slice(eph_pub_b);
    aad
}

fn pairing_aad_v2(
    pairing_id: &str,
    existing_user_pubkey: &[u8],
    app_eph: &[u8],
    req_eph: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_PAIR_AAD_V2.len()
            + 16
            + pairing_id.len()
            + existing_user_pubkey.len()
            + app_eph.len()
            + req_eph.len(),
    );
    aad.extend_from_slice(DOMAIN_PAIR_AAD_V2);
    push_len_prefixed(&mut aad, pairing_id.as_bytes());
    push_len_prefixed(&mut aad, existing_user_pubkey);
    push_len_prefixed(&mut aad, app_eph);
    push_len_prefixed(&mut aad, req_eph);
    aad
}

/// Parameters controlling RFC 7914 `scrypt` memory and CPU cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScryptParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        Self {
            log_n: 15,
            r: 8,
            p: 1,
        }
    }
}

/// Passphrase-encrypted user root key backup stored server-side on the operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryVaultBlob {
    pub version: u32,
    pub kdf_alg: String,
    pub kdf_params: ScryptParams,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Errors returned when decrypting or validating a [`RecoveryVaultBlob`].
#[derive(Debug, thiserror::Error)]
pub enum VaultDecryptError {
    #[error("incorrect recovery passphrase")]
    WrongPassphrase,
    #[error("invalid recovery vault: {0}")]
    InvalidFormat(String),
}

fn validate_scrypt_params(params: ScryptParams) -> std::result::Result<(usize, usize), String> {
    if !(1..=20).contains(&params.log_n) {
        return Err(format!("scrypt log_n {} out of allowed range 1..=20", params.log_n));
    }
    if !(1..=32).contains(&params.r) {
        return Err(format!("scrypt r {} out of allowed range 1..=32", params.r));
    }
    if !(1..=16).contains(&params.p) {
        return Err(format!("scrypt p {} out of allowed range 1..=16", params.p));
    }
    let n = 1usize
        .checked_shl(u32::from(params.log_n))
        .ok_or_else(|| "scrypt N overflow".to_string())?;
    let block_bytes = 128usize
        .checked_mul(params.r as usize)
        .ok_or_else(|| "scrypt block size overflow".to_string())?;
    let v_bytes = block_bytes
        .checked_mul(n)
        .ok_or_else(|| "scrypt memory size overflow".to_string())?;
    if v_bytes > MAX_SCRYPT_MEMORY_BYTES {
        return Err(format!(
            "scrypt memory requirement {v_bytes} bytes exceeds limit of {MAX_SCRYPT_MEMORY_BYTES} bytes"
        ));
    }
    Ok((n, block_bytes))
}

/// Derives `dk_len` bytes using RFC 7914 `scrypt` backed by pure-Rust PBKDF2-HMAC-SHA256.
pub fn scrypt_rfc7914(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    dk_len: usize,
) -> Result<Vec<u8>> {
    if dk_len == 0 {
        bail!("dk_len must be > 0");
    }
    let max_pbkdf2_len = u64::from(u32::MAX) * 32;
    if u64::try_from(dk_len).unwrap_or(u64::MAX) > max_pbkdf2_len {
        bail!("dk_len exceeds PBKDF2-HMAC-SHA256 maximum output length");
    }

    let params = ScryptParams { log_n, r, p };
    let (n, block_bytes) = validate_scrypt_params(params).map_err(|e| anyhow!(e))?;
    let b_bytes = block_bytes
        .checked_mul(p as usize)
        .ok_or_else(|| anyhow!("scrypt working buffer size overflow"))?;

    let mut b = Zeroizing::new(vec![0u8; b_bytes]);
    pbkdf2_hmac_sha256(password, salt, 1, &mut b);

    let block_words = 32usize * (r as usize);
    let mut v = Zeroizing::new(vec![0u32; n * block_words]);
    let mut x = Zeroizing::new(vec![0u32; block_words]);
    let mut scratch = Zeroizing::new(vec![0u32; block_words]);

    for chunk in b.chunks_exact_mut(block_bytes) {
        for (dst, src) in x.iter_mut().zip(chunk.chunks_exact(4)) {
            *dst = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
        }
        scrypt_ro_mix(&mut x, &mut scratch, &mut v, r as usize, n);
        for (dst, src) in chunk.chunks_exact_mut(4).zip(x.iter()) {
            dst.copy_from_slice(&src.to_le_bytes());
        }
    }

    let mut dk = vec![0u8; dk_len];
    pbkdf2_hmac_sha256(password, &b, 1, &mut dk);
    Ok(dk)
}

#[inline]
fn salsa20_8(b: &mut [u32; 16]) {
    let mut z = *b;
    for _ in 0..4 {
        // Column round
        z[4] ^= z[0].wrapping_add(z[12]).rotate_left(7);
        z[8] ^= z[4].wrapping_add(z[0]).rotate_left(9);
        z[12] ^= z[8].wrapping_add(z[4]).rotate_left(13);
        z[0] ^= z[12].wrapping_add(z[8]).rotate_left(18);

        z[9] ^= z[5].wrapping_add(z[1]).rotate_left(7);
        z[13] ^= z[9].wrapping_add(z[5]).rotate_left(9);
        z[1] ^= z[13].wrapping_add(z[9]).rotate_left(13);
        z[5] ^= z[1].wrapping_add(z[13]).rotate_left(18);

        z[14] ^= z[10].wrapping_add(z[6]).rotate_left(7);
        z[2] ^= z[14].wrapping_add(z[10]).rotate_left(9);
        z[6] ^= z[2].wrapping_add(z[14]).rotate_left(13);
        z[10] ^= z[6].wrapping_add(z[2]).rotate_left(18);

        z[3] ^= z[15].wrapping_add(z[11]).rotate_left(7);
        z[7] ^= z[3].wrapping_add(z[15]).rotate_left(9);
        z[11] ^= z[7].wrapping_add(z[3]).rotate_left(13);
        z[15] ^= z[11].wrapping_add(z[7]).rotate_left(18);

        // Row round
        z[1] ^= z[0].wrapping_add(z[3]).rotate_left(7);
        z[2] ^= z[1].wrapping_add(z[0]).rotate_left(9);
        z[3] ^= z[2].wrapping_add(z[1]).rotate_left(13);
        z[0] ^= z[3].wrapping_add(z[2]).rotate_left(18);

        z[6] ^= z[5].wrapping_add(z[4]).rotate_left(7);
        z[7] ^= z[6].wrapping_add(z[5]).rotate_left(9);
        z[4] ^= z[7].wrapping_add(z[6]).rotate_left(13);
        z[5] ^= z[4].wrapping_add(z[7]).rotate_left(18);

        z[11] ^= z[10].wrapping_add(z[9]).rotate_left(7);
        z[8] ^= z[11].wrapping_add(z[10]).rotate_left(9);
        z[9] ^= z[8].wrapping_add(z[11]).rotate_left(13);
        z[10] ^= z[9].wrapping_add(z[8]).rotate_left(18);

        z[12] ^= z[15].wrapping_add(z[14]).rotate_left(7);
        z[13] ^= z[12].wrapping_add(z[15]).rotate_left(9);
        z[14] ^= z[13].wrapping_add(z[12]).rotate_left(13);
        z[15] ^= z[14].wrapping_add(z[13]).rotate_left(18);
    }
    for (dst, src) in b.iter_mut().zip(z.iter()) {
        *dst = dst.wrapping_add(*src);
    }
    z.zeroize();
}

fn scrypt_block_mix(input: &[u32], output: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    let last_offset = (2 * r - 1) * 16;
    x.copy_from_slice(&input[last_offset..last_offset + 16]);

    for i in 0..(2 * r) {
        let in_off = i * 16;
        for j in 0..16 {
            x[j] ^= input[in_off + j];
        }
        salsa20_8(&mut x);
        let dst_block = if i % 2 == 0 { i / 2 } else { r + (i / 2) };
        let out_off = dst_block * 16;
        output[out_off..out_off + 16].copy_from_slice(&x);
    }
    x.zeroize();
}

fn scrypt_ro_mix(x: &mut Vec<u32>, scratch: &mut Vec<u32>, v: &mut [u32], r: usize, n: usize) {
    let block_words = 32 * r;
    let integerify_idx = (2 * r - 1) * 16;
    let n_mask = n - 1;

    for i in 0..n {
        let v_off = i * block_words;
        v[v_off..v_off + block_words].copy_from_slice(x);
        scrypt_block_mix(x, scratch, r);
        std::mem::swap(x, scratch);
    }

    for _ in 0..n {
        let j = (x[integerify_idx] as usize) & n_mask;
        let v_off = j * block_words;
        for (dst, src) in x.iter_mut().zip(&v[v_off..v_off + block_words]) {
            *dst ^= *src;
        }
        scrypt_block_mix(x, scratch, r);
        std::mem::swap(x, scratch);
    }
}

/// Derives the 32-byte ChaCha20-Poly1305 vault key from `passphrase`, `salt`, and `params`.
pub fn derive_recovery_vault_key(
    passphrase: &str,
    salt: &[u8],
    params: ScryptParams,
) -> Result<Zeroizing<[u8; 32]>> {
    validate_scrypt_params(params).map_err(|e| anyhow!(e))?;
    if !(16..=64).contains(&salt.len()) {
        bail!("invalid salt length (expected 16..=64 bytes)");
    }
    let dk = Zeroizing::new(scrypt_rfc7914(
        passphrase.as_bytes(),
        salt,
        params.log_n,
        params.r,
        params.p,
        32,
    )?);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&dk);
    Ok(key)
}

/// Encrypts `user_sk` using a pre-derived 32-byte `scrypt` key, `salt`, and `nonce_bytes`.
/// Emits Recovery Vault version 2 for v2 hybrid keys and version 1 for legacy Ed25519 keys.
pub fn encrypt_recovery_vault_with_derived_key(
    user_sk: &IdentitySigningKey,
    derived_key: &[u8; 32],
    params: ScryptParams,
    salt: [u8; 16],
    nonce_bytes: [u8; AEAD_NONCE_LEN],
) -> Result<RecoveryVaultBlob> {
    validate_scrypt_params(params).map_err(|e| anyhow!(e))?;

    let user_pubkey = user_sk.public_key_bytes();
    let (version, aad) = if user_sk.is_legacy_ed25519() {
        (1u32, recovery_vault_aad_v1(&user_pubkey, params, &salt))
    } else {
        (2u32, recovery_vault_aad_v2(&user_pubkey, params, &salt))
    };

    let seed = user_sk.seed_bytes();
    let mut buf = Zeroizing::new(Vec::with_capacity(seed.len() + AEAD_TAG_LEN));
    buf.extend_from_slice(&*seed);

    chacha20_poly1305_seal_in_place(derived_key, &nonce_bytes, aad.as_slice(), &mut buf);

    Ok(RecoveryVaultBlob {
        version,
        kdf_alg: "scrypt".to_string(),
        kdf_params: params,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(&*buf),
    })
}

/// Encrypts `user_sk` under `passphrase` using caller-provided `salt` and `nonce_bytes`.
pub fn encrypt_recovery_vault_with_entropy(
    user_sk: &IdentitySigningKey,
    passphrase: &str,
    params: ScryptParams,
    salt: [u8; 16],
    nonce_bytes: [u8; AEAD_NONCE_LEN],
) -> Result<RecoveryVaultBlob> {
    if passphrase.is_empty() {
        bail!("recovery passphrase cannot be empty");
    }
    let key = derive_recovery_vault_key(passphrase, &salt, params)?;
    encrypt_recovery_vault_with_derived_key(user_sk, &key, params, salt, nonce_bytes)
}

/// Encrypts `user_sk` under `passphrase` using RFC 7914 `scrypt` and ChaCha20-Poly1305.
#[cfg(not(target_arch = "wasm32"))]
pub fn encrypt_recovery_vault(
    user_sk: &IdentitySigningKey,
    passphrase: &str,
    params: ScryptParams,
) -> Result<RecoveryVaultBlob> {
    if passphrase.is_empty() {
        bail!("recovery passphrase cannot be empty");
    }
    validate_scrypt_params(params).map_err(|e| anyhow!(e))?;

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; AEAD_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    encrypt_recovery_vault_with_entropy(user_sk, passphrase, params, salt, nonce_bytes)
}

struct ParsedRecoveryVault {
    salt: Vec<u8>,
    nonce: [u8; AEAD_NONCE_LEN],
    ciphertext: Vec<u8>,
}

fn parse_and_validate_vault(
    vault: &RecoveryVaultBlob,
) -> std::result::Result<ParsedRecoveryVault, VaultDecryptError> {
    if vault.version != 1 && vault.version != 2 {
        return Err(VaultDecryptError::InvalidFormat(format!(
            "unsupported vault version {}",
            vault.version
        )));
    }
    if vault.kdf_alg.trim() != "scrypt" {
        return Err(VaultDecryptError::InvalidFormat(format!(
            "unsupported kdf_alg {:?}",
            vault.kdf_alg
        )));
    }
    validate_scrypt_params(vault.kdf_params).map_err(VaultDecryptError::InvalidFormat)?;

    let salt = decode_base64_flexible(&vault.salt_b64)
        .map_err(|e| VaultDecryptError::InvalidFormat(format!("invalid salt_b64: {e}")))?;
    if !(16..=64).contains(&salt.len()) {
        return Err(VaultDecryptError::InvalidFormat(
            "invalid salt_b64 length (expected 16..=64 bytes)".to_string(),
        ));
    }

    let nonce_vec = decode_base64_flexible(&vault.nonce_b64)
        .map_err(|e| VaultDecryptError::InvalidFormat(format!("invalid nonce_b64: {e}")))?;
    let nonce: [u8; AEAD_NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        VaultDecryptError::InvalidFormat("invalid nonce_b64 length (expected 12 bytes)".to_string())
    })?;

    let ciphertext = decode_base64_flexible(&vault.ciphertext_b64)
        .map_err(|e| VaultDecryptError::InvalidFormat(format!("invalid ciphertext_b64: {e}")))?;
    if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(VaultDecryptError::InvalidFormat(format!(
            "invalid ciphertext_b64 length (expected {AEAD_TAG_LEN}..={MAX_VAULT_CIPHERTEXT_BYTES} bytes)"
        )));
    }

    Ok(ParsedRecoveryVault {
        salt,
        nonce,
        ciphertext,
    })
}

fn open_recovery_vault_with_parsed(
    vault: &RecoveryVaultBlob,
    parsed: ParsedRecoveryVault,
    expected_user_pubkey: &[u8],
    derived_key: &[u8; 32],
) -> std::result::Result<IdentitySigningKey, VaultDecryptError> {
    let aad = if vault.version == 1 {
        recovery_vault_aad_v1(expected_user_pubkey, vault.kdf_params, &parsed.salt)
    } else {
        recovery_vault_aad_v2(expected_user_pubkey, vault.kdf_params, &parsed.salt)
    };

    let mut buf = Zeroizing::new(parsed.ciphertext);
    let plaintext = chacha20_poly1305_open_in_place(
        derived_key,
        &parsed.nonce,
        aad.as_slice(),
        buf.as_mut_slice(),
    )
    .map_err(|_| VaultDecryptError::WrongPassphrase)?;

    let signing_key = IdentitySigningKey::from_seed_bytes(plaintext).map_err(|_| {
        VaultDecryptError::InvalidFormat("decrypted recovery vault seed is invalid".to_string())
    })?;
    buf.zeroize();

    if (vault.version == 1 && !signing_key.is_legacy_ed25519())
        || (vault.version == 2 && signing_key.is_legacy_ed25519())
    {
        return Err(VaultDecryptError::InvalidFormat(format!(
            "recovery vault version {} does not match decrypted key type",
            vault.version
        )));
    }
    if signing_key.public_key_bytes().as_slice() != expected_user_pubkey {
        return Err(VaultDecryptError::InvalidFormat(
            "decrypted user signing key does not match expected_user_pubkey".to_string(),
        ));
    }

    Ok(signing_key)
}

/// Decrypts a [`RecoveryVaultBlob`] using a pre-derived 32-byte `scrypt` key and verifies
/// the resulting key matches `expected_user_pubkey`.
pub fn decrypt_recovery_vault_with_derived_key(
    vault: &RecoveryVaultBlob,
    expected_user_pubkey: &[u8],
    derived_key: &[u8; 32],
) -> std::result::Result<IdentitySigningKey, VaultDecryptError> {
    let parsed = parse_and_validate_vault(vault)?;
    open_recovery_vault_with_parsed(vault, parsed, expected_user_pubkey, derived_key)
}

/// Decrypts a [`RecoveryVaultBlob`] with `passphrase` and verifies the resulting key matches
/// `expected_user_pubkey`.
pub fn decrypt_recovery_vault(
    vault: &RecoveryVaultBlob,
    expected_user_pubkey: &[u8],
    passphrase: &str,
) -> std::result::Result<IdentitySigningKey, VaultDecryptError> {
    let parsed = parse_and_validate_vault(vault)?;
    if passphrase.is_empty() {
        return Err(VaultDecryptError::WrongPassphrase);
    }

    let key = derive_recovery_vault_key(passphrase, &parsed.salt, vault.kdf_params)
        .map_err(|e| VaultDecryptError::InvalidFormat(e.to_string()))?;
    open_recovery_vault_with_parsed(vault, parsed, expected_user_pubkey, &key)
}

fn recovery_vault_aad_v1(user_pubkey: &[u8], params: ScryptParams, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_RECOVERY_VAULT_AAD.len() + user_pubkey.len() + 6 + 1 + 4 + 4 + salt.len(),
    );
    aad.extend_from_slice(DOMAIN_RECOVERY_VAULT_AAD);
    aad.extend_from_slice(user_pubkey);
    aad.extend_from_slice(b"scrypt");
    aad.push(params.log_n);
    aad.extend_from_slice(&params.r.to_be_bytes());
    aad.extend_from_slice(&params.p.to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn recovery_vault_aad_v2(user_pubkey: &[u8], params: ScryptParams, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        DOMAIN_RECOVERY_VAULT_AAD_V2.len() + 4 + user_pubkey.len() + 6 + 1 + 4 + 4 + salt.len(),
    );
    aad.extend_from_slice(DOMAIN_RECOVERY_VAULT_AAD_V2);
    push_len_prefixed(&mut aad, user_pubkey);
    aad.extend_from_slice(b"scrypt");
    aad.push(params.log_n);
    aad.extend_from_slice(&params.r.to_be_bytes());
    aad.extend_from_slice(&params.p.to_be_bytes());
    aad.extend_from_slice(salt);
    aad
}

fn decode_base64_flexible(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if let Ok(bytes) = STANDARD.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = STANDARD_NO_PAD.decode(trimmed) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(trimmed) {
        return Ok(bytes);
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .context("invalid standard or URL-safe base64")
}

fn decode_base64_fixed<const N: usize>(raw: &str, label: &str) -> Result<[u8; N]> {
    let bytes =
        decode_base64_flexible(raw).with_context(|| format!("invalid base64 in {label}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{label} must decode to {N} bytes"))
}

fn decode_identity_signing_key(b64: &str, label: &str) -> Result<IdentitySigningKey> {
    let seed_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(b64.trim())
            .with_context(|| format!("invalid URL-safe base64 in {label}"))?,
    );
    IdentitySigningKey::from_seed_bytes(&seed_vec)
        .map_err(|e| anyhow!("{label} contains invalid identity seed ({e})"))
}

fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*secret).0
}

fn x25519_diffie_hellman(secret: &[u8; 32], peer_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let shared = Zeroizing::new(MontgomeryPoint(*peer_pub).mul_clamped(*secret).0);
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        bail!("X25519 key agreement failed (invalid peer ephemeral key)");
    }
    Ok(shared)
}

fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_digest = Zeroizing::new(<[u8; 32]>::from(inner.finalize()));

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    outer.finalize().into()
}

fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let zero_salt = [0u8; 32];
    let effective_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    Zeroizing::new(hmac_sha256_slices(effective_salt, &[ikm]))
}

fn hkdf_sha256_expand_32(prk: &[u8; 32], info_parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(info_parts.len() + 1);
    parts.extend_from_slice(info_parts);
    parts.push(&[1u8]);
    Zeroizing::new(hmac_sha256_slices(prk, &parts))
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_idx = 1u32;
    for chunk in out.chunks_mut(32) {
        let count_be = block_idx.to_be_bytes();
        let mut u = Zeroizing::new(hmac_sha256_slices(password, &[salt, &count_be]));
        let mut t = Zeroizing::new(*u);
        for _ in 1..iterations {
            *u = hmac_sha256_slices(password, &[&*u]);
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
        block_idx = block_idx.wrapping_add(1);
    }
}

#[inline]
fn chacha_qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] = (x[d] ^ x[a]).rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] = (x[b] ^ x[c]).rotate_left(7);
}

fn chacha20_ietf_block(key: &[u8; 32], counter: u32, nonce: &[u8; AEAD_NONCE_LEN]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }

    let mut x = state;
    for _ in 0..10 {
        chacha_qr(&mut x, 0, 4, 8, 12);
        chacha_qr(&mut x, 1, 5, 9, 13);
        chacha_qr(&mut x, 2, 6, 10, 14);
        chacha_qr(&mut x, 3, 7, 11, 15);
        chacha_qr(&mut x, 0, 5, 10, 15);
        chacha_qr(&mut x, 1, 6, 11, 12);
        chacha_qr(&mut x, 2, 7, 8, 13);
        chacha_qr(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = x[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    state.zeroize();
    x.zeroize();
    out
}

fn chacha20_ietf_xor_in_place(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    initial_counter: u32,
    data: &mut [u8],
) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_ietf_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ks.zeroize();
    }
}

struct Poly1305State {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305State {
    fn drop(&mut self) {
        self.r.zeroize();
        self.h.zeroize();
        self.pad.zeroize();
        self.buf.zeroize();
    }
}

impl Poly1305State {
    fn new(otk: &[u8; 32]) -> Self {
        let mut rb = [0u8; 16];
        rb.copy_from_slice(&otk[..16]);
        rb[3] &= 15;
        rb[7] &= 15;
        rb[11] &= 15;
        rb[15] &= 15;
        rb[4] &= 252;
        rb[8] &= 252;
        rb[12] &= 252;

        let r0 = u32::from_le_bytes([rb[0], rb[1], rb[2], rb[3]]) & 0x03ff_ffff;
        let r1 = (u32::from_le_bytes([rb[3], rb[4], rb[5], rb[6]]) >> 2) & 0x03ff_ffff;
        let r2 = (u32::from_le_bytes([rb[6], rb[7], rb[8], rb[9]]) >> 4) & 0x03ff_ffff;
        let r3 = (u32::from_le_bytes([rb[9], rb[10], rb[11], rb[12]]) >> 6) & 0x03ff_ffff;
        let r4 = u32::from_le_bytes([rb[12], rb[13], rb[14], rb[15]]) >> 8;
        rb.zeroize();

        let pad = [
            u32::from_le_bytes(otk[16..20].try_into().unwrap()),
            u32::from_le_bytes(otk[20..24].try_into().unwrap()),
            u32::from_le_bytes(otk[24..28].try_into().unwrap()),
            u32::from_le_bytes(otk[28..32].try_into().unwrap()),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            h: [0u32; 5],
            pad,
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) & 0x03ff_ffff;
        let t1 = (u32::from_le_bytes([block[3], block[4], block[5], block[6]]) >> 2) & 0x03ff_ffff;
        let t2 = (u32::from_le_bytes([block[6], block[7], block[8], block[9]]) >> 4) & 0x03ff_ffff;
        let t3 = (u32::from_le_bytes([block[9], block[10], block[11], block[12]]) >> 6) & 0x03ff_ffff;
        let t4 = (u32::from_le_bytes([block[12], block[13], block[14], block[15]]) >> 8) | hibit;

        let h0 = u64::from(self.h[0] + t0);
        let h1 = u64::from(self.h[1] + t1);
        let h2 = u64::from(self.h[2] + t2);
        let h3 = u64::from(self.h[3] + t3);
        let h4 = u64::from(self.h[4] + t4);

        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = (d0 >> 26) as u32;
        let mut nh0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);
        c = (d1 >> 26) as u32;
        let mut nh1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);
        c = (d2 >> 26) as u32;
        let nh2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);
        c = (d3 >> 26) as u32;
        let nh3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);
        c = (d4 >> 26) as u32;
        let nh4 = (d4 as u32) & 0x03ff_ffff;

        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, 1 << 24);
                self.buf_len = 0;
            }
        }

        while data.len() >= 16 {
            let block: [u8; 16] = data[..16].try_into().unwrap();
            self.process_block(&block, 1 << 24);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len % 16;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finish(mut self) -> [u8; AEAD_TAG_LEN] {
        if self.buf_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            block[self.buf_len] = 1;
            self.process_block(&block, 0);
            self.buf_len = 0;
        }

        let mut h = self.h;
        let mut c = h[1] >> 26;
        h[1] &= 0x03ff_ffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x03ff_ffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x03ff_ffff;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x03ff_ffff;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x03ff_ffff;
        h[1] += c;

        // Propagate any carry out of h[1] so limbs stay canonical < 2^26 when h < p.
        c = h[1] >> 26;
        h[1] &= 0x03ff_ffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x03ff_ffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x03ff_ffff;
        h[4] += c;

        let mut g = [0u32; 5];
        g[0] = h[0].wrapping_add(5);
        c = g[0] >> 26;
        g[0] &= 0x03ff_ffff;
        g[1] = h[1].wrapping_add(c);
        c = g[1] >> 26;
        g[1] &= 0x03ff_ffff;
        g[2] = h[2].wrapping_add(c);
        c = g[2] >> 26;
        g[2] &= 0x03ff_ffff;
        g[3] = h[3].wrapping_add(c);
        c = g[3] >> 26;
        g[3] &= 0x03ff_ffff;
        g[4] = h[4].wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g[4] >> 31).wrapping_sub(1);
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        let w0 = h[0] | (h[1] << 26);
        let w1 = (h[1] >> 6) | (h[2] << 20);
        let w2 = (h[2] >> 12) | (h[3] << 14);
        let w3 = (h[3] >> 18) | (h[4] << 8);

        let mut f = u64::from(w0) + u64::from(self.pad[0]);
        let out0 = f as u32;
        f = u64::from(w1) + u64::from(self.pad[1]) + (f >> 32);
        let out1 = f as u32;
        f = u64::from(w2) + u64::from(self.pad[2]) + (f >> 32);
        let out2 = f as u32;
        f = u64::from(w3) + u64::from(self.pad[3]) + (f >> 32);
        let out3 = f as u32;

        let mut tag = [0u8; AEAD_TAG_LEN];
        tag[0..4].copy_from_slice(&out0.to_le_bytes());
        tag[4..8].copy_from_slice(&out1.to_le_bytes());
        tag[8..12].copy_from_slice(&out2.to_le_bytes());
        tag[12..16].copy_from_slice(&out3.to_le_bytes());
        tag
    }
}

fn compute_chacha20_poly1305_tag(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let mut block0 = chacha20_ietf_block(key, 0, nonce);
    let mut otk = Zeroizing::new([0u8; 32]);
    otk.copy_from_slice(&block0[..32]);
    block0.zeroize();

    let mut poly = Poly1305State::new(&otk);
    poly.update(aad);
    poly.update_pad16(aad.len());
    poly.update(ciphertext);
    poly.update_pad16(ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finish()
}

fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &mut Vec<u8>,
) {
    chacha20_ietf_xor_in_place(key, nonce, 1, buf.as_mut_slice());
    let tag = compute_chacha20_poly1305_tag(key, nonce, aad, buf.as_slice());
    buf.extend_from_slice(&tag);
}

fn chacha20_poly1305_open_in_place<'a>(
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    buf: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    if buf.len() < AEAD_TAG_LEN {
        bail!("AEAD ciphertext shorter than tag");
    }
    let ct_len = buf.len() - AEAD_TAG_LEN;
    let (ct, tag) = buf.split_at_mut(ct_len);
    let expected_tag = compute_chacha20_poly1305_tag(key, nonce, aad, ct);
    if !bool::from(expected_tag.ct_eq(tag)) {
        bail!("AEAD tag verification failed");
    }
    chacha20_ietf_xor_in_place(key, nonce, 1, ct);
    Ok(ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshcast_proto::crypto::{derive_user_id, sign_user_cert};

    #[test]
    fn test_parse_user_pubkey_token() {
        let sk_v2 = IdentitySigningKey::from_v2_master_seed(&[0x42; 48]);
        let pk_v2 = sk_v2.public_key_bytes();
        let tok_v2 = format!("  sc_pub2_{} \n", URL_SAFE_NO_PAD.encode(&pk_v2));
        assert_eq!(parse_user_pubkey_token(&tok_v2).unwrap(), pk_v2);

        let sk_v1 = IdentitySigningKey::from_ed25519_seed(&[0x42; 32]);
        let pk_v1 = sk_v1.public_key_bytes();
        let token = format!("  sc_pub_{} \n", hex::encode(&pk_v1));
        assert_eq!(parse_user_pubkey_token(&token).unwrap(), pk_v1);

        let upper = format!("sc_pub_{}", hex::encode_upper(&pk_v1));
        assert_eq!(parse_user_pubkey_token(&upper).unwrap(), pk_v1);

        assert!(parse_user_pubkey_token(&hex::encode(&pk_v1)).is_err());
        assert!(parse_user_pubkey_token(&format!("sc_op_pub2_{}", URL_SAFE_NO_PAD.encode(&pk_v2))).is_err());
        assert!(parse_user_pubkey_token("sc_pub_abcd").is_err());
        assert!(parse_user_pubkey_token(&format!("sc_pub_{}00", hex::encode(&pk_v1))).is_err());
        assert!(parse_user_pubkey_token(&format!("sc_pub_{}zz", &"00".repeat(31))).is_err());
    }

    #[test]
    fn test_scrypt_rfc7914_test_vectors() {
        // RFC 7914 Section 12 Vector 1: P="", S="", N=16 (log_n=4), r=1, p=1, dkLen=64
        let v1 = scrypt_rfc7914(b"", b"", 4, 1, 1, 64).unwrap();
        assert_eq!(
            hex::encode(&v1),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        // RFC 7914 Section 12 Vector 2: P="password", S="NaCl", N=1024 (log_n=10), r=8, p=16, dkLen=64
        let v2 = scrypt_rfc7914(b"password", b"NaCl", 10, 8, 16, 64).unwrap();
        assert_eq!(
            hex::encode(&v2),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162\
             2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );

        // RFC 7914 Section 12 Vector 3: P="pleaseletmein", S="SodiumChloride", N=16384 (log_n=14), r=8, p=1, dkLen=64
        let v3 = scrypt_rfc7914(b"pleaseletmein", b"SodiumChloride", 14, 8, 1, 64).unwrap();
        assert_eq!(
            hex::encode(&v3),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2\
             d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn test_scrypt_rfc7914_dos_bounds() {
        assert!(scrypt_rfc7914(b"pw", b"salt", 0, 8, 1, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 21, 1, 1, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 25, 8, 1, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 10, 0, 1, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 10, 33, 1, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 10, 8, 0, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 10, 8, 17, 32).is_err());
        assert!(scrypt_rfc7914(b"pw", b"salt", 10, 8, 1, 0).is_err());
        // 128 * 32 * 2^20 = 4 GiB > 256 MiB limit
        assert!(scrypt_rfc7914(b"pw", b"salt", 20, 32, 1, 32).is_err());
    }

    #[test]
    fn test_pairing_sas_code_determinism_and_sensitivity() {
        let user_pk = IdentitySigningKey::from_v2_master_seed(&[0x11u8; 48]).public_key_bytes();
        let mut eph_pk = vec![PAIRING_KEM_HYBRID_P384_MLKEM768; V2_PAIR_REQ_PUB_LEN];
        eph_pk[1] = 0x04;

        let sas1 = compute_pairing_sas_code(&user_pk, &eph_pk);
        let sas2 = compute_pairing_sas_code(&user_pk, &eph_pk);
        assert_eq!(sas1, sas2);
        assert_eq!(sas1.len(), 7);
        assert_eq!(sas1.as_bytes()[3], b'-');
        assert!(sas1.bytes().enumerate().all(|(i, b)| i == 3 || b.is_ascii_digit()));

        let mut user_pk_flipped = user_pk.clone();
        user_pk_flipped[50] ^= 0x01;
        assert_ne!(sas1, compute_pairing_sas_code(&user_pk_flipped, &eph_pk));

        let mut eph_pk_flipped = eph_pk.clone();
        eph_pk_flipped[V2_PAIR_REQ_PUB_LEN - 1] ^= 0x01;
        assert_ne!(sas1, compute_pairing_sas_code(&user_pk, &eph_pk_flipped));

        // Legacy 32B + 32B SAS preserved
        let v1_sas = compute_pairing_sas_code(&[0x11u8; 32], &[0x22u8; 32]);
        assert_eq!(v1_sas.len(), 7);
        assert_eq!(v1_sas.as_bytes()[3], b'-');
    }

    fn make_signed_user_cert(user_sk: &IdentitySigningKey) -> UserCert {
        let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x99; 48]);
        let user_pk = user_sk.public_key_bytes();
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut cert = UserCert {
            user_id: derive_user_id(&user_pk),
            user_pubkey: user_pk,
            operator_pubkey: Vec::new(),
            issued_at_unix_sec: now_sec.saturating_sub(10),
            expires_at_unix_sec: now_sec + 3600,
            operator_signature: Vec::new(),
        };
        sign_user_cert(&mut cert, &op_sk);
        cert
    }

    #[test]
    fn test_pairing_handoff_roundtrip_and_tamper_rejection() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x33; 48]);
        let user_pk = user_sk.public_key_bytes();
        let user_cert = make_signed_user_cert(&user_sk);
        let pairing_id = "pair_0123456789abcdef";
        let servers = vec!["https://coord1.example.com".to_string()];
        let operator_url = Some("https://op.example.com".to_string());

        let req = RequesterPairingKeys::generate().unwrap();
        let req_node_sk_bytes = req.node_signing_key().seed_bytes();
        let req_node_pub_raw = decode_base64_flexible(&req.node_pubkey_b64()).unwrap();
        let req_eph_pub_raw = decode_base64_flexible(&req.eph_x25519_pub_b64()).unwrap();
        assert_eq!(req_node_pub_raw.len(), sshcast_proto::crypto::V2_PUBKEY_LEN);
        assert_eq!(req_eph_pub_raw.len(), V2_PAIR_REQ_PUB_LEN);
        assert_eq!(req.sas_code(&user_pk), compute_pairing_sas_code(&user_pk, &req_eph_pub_raw));

        let env = create_encrypted_pairing_handoff(
            &user_sk,
            Some(user_cert.clone()),
            pairing_id,
            "workstation-b",
            &req_node_pub_raw,
            &req_eph_pub_raw,
            servers.clone(),
            operator_url.clone(),
        )
        .unwrap();
        assert_eq!(
            decode_base64_flexible(&env.approver_eph_x25519_pub_b64).unwrap().len(),
            V2_PAIR_APP_PUB_LEN
        );
        assert_eq!(
            decode_base64_flexible(&env.approver_signature_b64).unwrap().len(),
            sshcast_proto::crypto::V2_SIG_LEN
        );

        let env_json = serde_json::to_string(&env).unwrap();
        let env_roundtrip: PairingHandoffEnvelope = serde_json::from_str(&env_json).unwrap();

        let verified = req
            .decrypt_and_verify_handoff(pairing_id, &user_pk, &env_roundtrip)
            .unwrap();
        assert_eq!(&*verified.user_signing_key.seed_bytes(), &*user_sk.seed_bytes());
        assert_eq!(&*verified.node_signing_key.seed_bytes(), &*req_node_sk_bytes);
        assert_eq!(verified.grant.node_id, "workstation-b");
        assert_eq!(verified.grant.role, NodeRole::Client as i32);
        assert_eq!(verified.grant.user_cert.unwrap().operator_signature, user_cert.operator_signature);
        assert_eq!(verified.servers, servers);
        assert_eq!(verified.operator_url, operator_url);

        // Helper to mint a fresh requester + valid envelope for negative test cases
        let mint_fresh = |node_pub_override: Option<Vec<u8>>| {
            let req_i = RequesterPairingKeys::generate().unwrap();
            let node_pub =
                node_pub_override.unwrap_or_else(|| req_i.node_signing_key().public_key_bytes());
            let env_i = create_encrypted_pairing_handoff(
                &user_sk,
                None,
                pairing_id,
                "workstation-b",
                &node_pub,
                req_i.eph_public_bytes(),
                servers.clone(),
                None,
            )
            .unwrap();
            (req_i, env_i)
        };

        // Tamper ciphertext
        {
            let (req2, mut env2) = mint_fresh(None);
            let mut ct = decode_base64_flexible(&env2.encrypted_handoff_b64).unwrap();
            ct[0] ^= 0x80;
            env2.encrypted_handoff_b64 = URL_SAFE_NO_PAD.encode(ct);
            assert!(req2.decrypt_and_verify_handoff(pairing_id, &user_pk, &env2).is_err());
        }

        // Bad approver signature (flip byte in ML-DSA-65 half as well as P-384 half)
        {
            let (req2, mut env2) = mint_fresh(None);
            let mut sig = decode_base64_flexible(&env2.approver_signature_b64).unwrap();
            sig[100] ^= 0x01;
            env2.approver_signature_b64 = STANDARD.encode(sig);
            assert!(req2.decrypt_and_verify_handoff(pairing_id, &user_pk, &env2).is_err());
        }

        // Wrong pairing_id
        {
            let (req2, env2) = mint_fresh(None);
            assert!(req2.decrypt_and_verify_handoff("wrong-pairing-id", &user_pk, &env2).is_err());
        }

        // Wrong existing_user_pubkey
        {
            let (req2, env2) = mint_fresh(None);
            let wrong_user_pk = IdentitySigningKey::from_v2_master_seed(&[0x77; 48]).public_key_bytes();
            assert!(req2.decrypt_and_verify_handoff(pairing_id, &wrong_user_pk, &env2).is_err());
        }

        // Mismatched node_pubkey in signed inner grant
        {
            let wrong_node_pub = IdentitySigningKey::from_v2_master_seed(&[0x55; 48]).public_key_bytes();
            let (req2, env2) = mint_fresh(Some(wrong_node_pub));
            assert!(req2.decrypt_and_verify_handoff(pairing_id, &user_pk, &env2).is_err());
        }
    }

    #[test]
    fn test_legacy_v1_pairing_and_vault_compat() {
        let user_sk = IdentitySigningKey::from_ed25519_seed(&[0x33; 32]);
        let user_pk = user_sk.public_key_bytes();
        let pairing_id = "legacy_pair_01";
        let req = RequesterPairingKeys::from_seeds(&[0x44; 32], &[0x55; 32]).unwrap();
        let req_node_pub = req.node_signing_key().public_key_bytes();
        let req_eph_pub = req.eph_public_bytes().to_vec();
        assert_eq!(req_eph_pub.len(), 32);

        let env = create_encrypted_pairing_handoff_with_entropy(
            &user_sk,
            None,
            pairing_id,
            "legacy-ws",
            &req_node_pub,
            &req_eph_pub,
            vec!["https://coord.example.com".to_string()],
            None,
            1_700_000_000,
            &[0x66; 32],
            [0x77; 12],
        )
        .unwrap();
        let verified = req
            .decrypt_and_verify_handoff_at(pairing_id, &user_pk, &env, 1_700_000_100)
            .unwrap();
        assert_eq!(&*verified.user_signing_key.seed_bytes(), &[0x33; 32]);

        let params = ScryptParams { log_n: 10, r: 8, p: 1 };
        let v1_blob = encrypt_recovery_vault(&user_sk, "legacy-pass", params).unwrap();
        assert_eq!(v1_blob.version, 1);
        let recovered = decrypt_recovery_vault(&v1_blob, &user_pk, "legacy-pass").unwrap();
        assert_eq!(&*recovered.seed_bytes(), &[0x33; 32]);
    }

    #[test]
    fn test_recovery_vault_roundtrip_and_errors() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x66; 48]);
        let user_pk = user_sk.public_key_bytes();
        let wrong_pk = IdentitySigningKey::from_v2_master_seed(&[0x77; 48]).public_key_bytes();
        let passphrase = "correct horse battery staple!";

        // Empty passphrase rejected on encrypt
        assert!(encrypt_recovery_vault(&user_sk, "", ScryptParams { log_n: 10, r: 8, p: 1 }).is_err());

        // Excessive KDF params rejected on encrypt
        assert!(
            encrypt_recovery_vault(&user_sk, passphrase, ScryptParams { log_n: 25, r: 8, p: 1 })
                .is_err()
        );

        // Fast roundtrip (log_n = 10) emits v2 vault
        let fast_params = ScryptParams {
            log_n: 10,
            r: 8,
            p: 1,
        };
        let blob = encrypt_recovery_vault(&user_sk, passphrase, fast_params).unwrap();
        assert_eq!(blob.version, 2);
        let blob_json = serde_json::to_string(&blob).unwrap();
        let blob_parsed: RecoveryVaultBlob = serde_json::from_str(&blob_json).unwrap();

        let recovered = decrypt_recovery_vault(&blob_parsed, &user_pk, passphrase).unwrap();
        assert_eq!(&*recovered.seed_bytes(), &*user_sk.seed_bytes());

        // Wrong passphrase -> WrongPassphrase
        assert!(matches!(
            decrypt_recovery_vault(&blob_parsed, &user_pk, "wrong passphrase"),
            Err(VaultDecryptError::WrongPassphrase)
        ));
        assert!(matches!(
            decrypt_recovery_vault(&blob_parsed, &user_pk, ""),
            Err(VaultDecryptError::WrongPassphrase)
        ));

        // Wrong expected_user_pubkey -> rejected
        assert!(decrypt_recovery_vault(&blob_parsed, &wrong_pk, passphrase).is_err());

        // Excessive KDF params rejected on decrypt
        let mut bad_kdf = blob_parsed.clone();
        bad_kdf.kdf_params.log_n = 25;
        assert!(matches!(
            decrypt_recovery_vault(&bad_kdf, &user_pk, passphrase),
            Err(VaultDecryptError::InvalidFormat(_))
        ));

        // Invalid version / kdf_alg rejected
        let mut bad_ver = blob_parsed.clone();
        bad_ver.version = 99;
        assert!(matches!(
            decrypt_recovery_vault(&bad_ver, &user_pk, passphrase),
            Err(VaultDecryptError::InvalidFormat(_))
        ));
        let mut mismatched_ver = blob_parsed.clone();
        mismatched_ver.version = 1;
        assert!(decrypt_recovery_vault(&mismatched_ver, &user_pk, passphrase).is_err());

        let mut bad_alg = blob_parsed;
        bad_alg.kdf_alg = "argon2id".to_string();
        assert!(matches!(
            decrypt_recovery_vault(&bad_alg, &user_pk, passphrase),
            Err(VaultDecryptError::InvalidFormat(_))
        ));

        // Default ScryptParams (log_n = 15, r = 8, p = 1) roundtrip
        let default_params = ScryptParams::default();
        assert_eq!(default_params, ScryptParams { log_n: 15, r: 8, p: 1 });
        let default_blob = encrypt_recovery_vault(&user_sk, passphrase, default_params).unwrap();
        let default_recovered = decrypt_recovery_vault(&default_blob, &user_pk, passphrase).unwrap();
        assert_eq!(&*default_recovered.seed_bytes(), &*user_sk.seed_bytes());
    }

    #[test]
    fn test_rfc8439_chacha20_poly1305_vector() {
        // RFC 8439 Section 2.8.2 Test Vector
        let key = hex::decode(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )
        .unwrap();
        let key: [u8; 32] = key.try_into().unwrap();
        let nonce: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();

        let mut buf = plaintext.to_vec();
        chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(&buf[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&buf[plaintext.len()..], expected_tag.as_slice());

        let opened = chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn test_rfc7748_x25519_and_rfc5869_hkdf_vectors() {
        // RFC 7748 Section 6.1 Test Vector
        let alice_priv: [u8; 32] = hex::decode(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let alice_pub_expected: [u8; 32] = hex::decode(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(x25519_public_from_secret(&alice_priv), alice_pub_expected);

        let bob_priv: [u8; 32] = hex::decode(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let bob_pub_expected: [u8; 32] = hex::decode(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(x25519_public_from_secret(&bob_priv), bob_pub_expected);

        let shared_expected: [u8; 32] = hex::decode(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert_eq!(*x25519_diffie_hellman(&alice_priv, &bob_pub_expected).unwrap(), shared_expected);
        assert_eq!(*x25519_diffie_hellman(&bob_priv, &alice_pub_expected).unwrap(), shared_expected);

        // Low-order point (all-zero) must be rejected
        assert!(x25519_diffie_hellman(&alice_priv, &[0u8; 32]).is_err());

        // RFC 5869 Appendix A.1 Test Case 1 (first 32 bytes of OKM)
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(&*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_sha256_expand_32(&prk, &[&info]);
        assert_eq!(
            hex::encode(&*okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    #[test]
    fn test_pure_rust_crypto_cross_compat_with_ring() {
        use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
        use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
        use ring::hkdf::{Salt, HKDF_SHA256};
        use ring::rand::SystemRandom;

        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        for aad_len in [0usize, 1, 15, 16, 17, 65] {
            for pt_len in [0usize, 1, 15, 16, 17, 32, 114, 500] {
                let aad: Vec<u8> = (0..aad_len).map(|i| i as u8).collect();
                let pt: Vec<u8> = (0..pt_len).map(|i| (i.wrapping_mul(7)) as u8).collect();

                // Pure-Rust seal -> ring open
                let mut pure_buf = pt.clone();
                chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut pure_buf);
                let ring_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
                let mut ring_open_buf = pure_buf.clone();
                let opened = ring_key
                    .open_in_place(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        &mut ring_open_buf,
                    )
                    .unwrap();
                assert_eq!(opened, pt.as_slice());

                // ring seal -> Pure-Rust open
                let mut ring_buf = pt.clone();
                ring_key
                    .seal_in_place_append_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(aad.as_slice()),
                        &mut ring_buf,
                    )
                    .unwrap();
                assert_eq!(ring_buf, pure_buf);
                let pure_opened =
                    chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut ring_buf).unwrap();
                assert_eq!(pure_opened, pt.as_slice());
            }
        }

        // X25519 + HKDF-SHA256 cross-compat with ring
        let rng = SystemRandom::new();
        let ring_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let ring_pub: [u8; 32] = ring_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let pure_priv = [0x91u8; 32];
        let pure_pub = x25519_public_from_secret(&pure_priv);
        let salt = [0x55u8; 32];
        let info_a = b"sshcast-pair-handoff-v1\x00";
        let info_b = b"pair-id-123";

        let ring_derived: Vec<u8> = agree_ephemeral(
            ring_priv,
            &UnparsedPublicKey::new(&X25519, &pure_pub),
            |shared| {
                let prk = Salt::new(HKDF_SHA256, &salt).extract(shared);
                let info = [info_a.as_slice(), info_b.as_slice()];
                let okm = prk
                    .expand(&info, &CHACHA20_POLY1305)
                    .unwrap();
                let mut r_key = Vec::new();
                // Seal a test block with ring's derived key
                let less = LessSafeKey::new(UnboundKey::from(okm));
                r_key.extend_from_slice(b"cross-compat-check");
                less.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key([0x11u8; 12]),
                    Aad::from(b"aad".as_slice()),
                    &mut r_key,
                )
                .unwrap();
                Ok::<_, anyhow::Error>(r_key)
            },
        )
        .unwrap()
        .unwrap();

        let shared = x25519_diffie_hellman(&pure_priv, &ring_pub).unwrap();
        let prk = hkdf_sha256_extract(&salt, &*shared);
        let pure_key = hkdf_sha256_expand_32(&prk, &[info_a.as_slice(), info_b.as_slice()]);
        let mut ct = ring_derived;
        let dec = chacha20_poly1305_open_in_place(&pure_key, &[0x11u8; 12], b"aad", &mut ct).unwrap();
        assert_eq!(dec, b"cross-compat-check");
    }

    #[test]
    fn test_recovery_vault_derived_key_split_roundtrip() {
        let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x66; 48]);
        let user_pk = user_sk.public_key_bytes();
        let params = ScryptParams {
            log_n: 10,
            r: 8,
            p: 1,
        };
        let salt = [0x31u8; 16];
        let nonce = [0x42u8; 12];
        let passphrase = "split-worker-passphrase";

        let dk = derive_recovery_vault_key(passphrase, &salt, params).unwrap();
        let blob = encrypt_recovery_vault_with_derived_key(&user_sk, &dk, params, salt, nonce).unwrap();
        assert_eq!(blob.version, 2);

        // Standard decrypt_recovery_vault opens worker-encrypted blob
        let rec1 = decrypt_recovery_vault(&blob, &user_pk, passphrase).unwrap();
        assert_eq!(&*rec1.seed_bytes(), &*user_sk.seed_bytes());

        // Split decrypt opens standard encrypted blob
        let rec2 = decrypt_recovery_vault_with_derived_key(&blob, &user_pk, &dk).unwrap();
        assert_eq!(&*rec2.seed_bytes(), &*user_sk.seed_bytes());
    }
}
