use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use prost::Message;
use serde::{Deserialize, Serialize};
use sshcast_proto::bundle::EnrollmentBundle;
use sshcast_proto::crypto::{sign_node_grant, IdentitySigningKey};
use sshcast_proto::e2ee::{
    derive_user_e2ee_keys, validate_hybrid_kem_pubkey, HybridKemKeypair, SYMMETRIC_KEY_LEN,
};
use sshcast_proto::v1::NodeGrant;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const DPAPI_SECRET_PREFIX: &str = "dpapi:";

fn default_heartbeat_secs() -> u64 {
    25 // 25 seconds (keeps Cloudflare/Nginx HTTP/2 streams warm)
}

fn default_true() -> bool {
    true
}

pub fn default_zellij_listen_port() -> u16 {
    18080
}

pub fn default_stun_servers() -> Vec<String> {
    sshcast_proto::p2p::DEFAULT_STUN_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Protects a secret string for local persistence (Windows DPAPI `CryptProtectData` with `dpapi:` prefix; passthrough on Unix).
pub fn protect_secret_for_storage(plain: &str) -> Result<String> {
    #[cfg(windows)]
    {
        if plain.is_empty() || plain.starts_with(DPAPI_SECRET_PREFIX) {
            return Ok(plain.to_string());
        }
        return win_dpapi::protect(plain.as_bytes()).map(|b| format!("{DPAPI_SECRET_PREFIX}{}", URL_SAFE_NO_PAD.encode(b)));
    }
    #[cfg(not(windows))]
    {
        Ok(plain.to_string())
    }
}

/// Unprotects a secret string loaded from local persistence.
/// Returns `(plaintext, needs_migration)` where `needs_migration` is true on Windows when a legacy plaintext secret was read.
pub fn unprotect_secret_from_storage(stored: &str) -> Result<(Zeroizing<String>, bool)> {
    #[cfg(windows)]
    {
        if let Some(b64) = stored.strip_prefix(DPAPI_SECRET_PREFIX) {
            let ct = URL_SAFE_NO_PAD
                .decode(b64.trim())
                .context("invalid base64 in DPAPI-protected secret")?;
            let pt_bytes = win_dpapi::unprotect(&ct)?;
            let pt_str = String::from_utf8(pt_bytes.to_vec())
                .context("DPAPI-decrypted secret is not valid UTF-8")?;
            return Ok((Zeroizing::new(pt_str), false));
        }
        return Ok((Zeroizing::new(stored.to_string()), !stored.is_empty()));
    }
    #[cfg(not(windows))]
    {
        Ok((Zeroizing::new(stored.to_string()), false))
    }
}

/// Applies owner-only permissions (Unix `0700`/`0600` or Windows protected NTFS DACL granting full control only to the current user SID).
pub fn restrict_path_to_current_user(path: &Path, is_dir: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("failed to set {mode:o} permissions on {}", path.display()))?;
    }
    #[cfg(windows)]
    {
        win_dpapi::restrict_dacl_to_current_user(path, is_dir)?;
    }
    Ok(())
}

/// Best-effort overwrites a file with zeros and deletes it.
pub fn wipe_file_if_exists(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len().min(4 * 1024 * 1024) as usize;
        if len > 0 {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
                use std::io::Write;
                let zeros = vec![0u8; len.min(64 * 1024)];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = f.flush();
            }
        }
    }
    std::fs::remove_file(path)
        .with_context(|| format!("failed to delete {}", path.display()))?;
    Ok(true)
}

/// Deletes `client.toml` and `user_key.toml` (and removes the parent config dir if now empty).
pub fn wipe_local_config_files(
    config_path: Option<&Path>,
    user_key_path: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let cfg_p = match config_path {
        Some(p) => p.to_path_buf(),
        None => default_client_config_path()?,
    };
    let key_p = match user_key_path {
        Some(p) => p.to_path_buf(),
        None => cfg_p
            .parent()
            .map(|d| d.join("user_key.toml"))
            .unwrap_or(default_user_key_path()?),
    };
    let mut removed = Vec::new();
    if wipe_file_if_exists(&cfg_p)? {
        removed.push(cfg_p.clone());
    }
    if key_p != cfg_p && wipe_file_if_exists(&key_p)? {
        removed.push(key_p.clone());
    }
    if let Some(parent) = cfg_p.parent() {
        let _ = std::fs::remove_dir(parent); // Only succeeds if empty
    }
    Ok(removed)
}

/// Terminal echo restoration guard (Unix termios + Windows SetConsoleMode).
pub mod terminal_echo {
    use zeroize::Zeroizing;

    #[cfg(unix)]
    use std::sync::Mutex;

    #[cfg(unix)]
    static SAVED_TERMIOS: Mutex<Option<libc::termios>> = Mutex::new(None);
    #[cfg(windows)]
    static SAVED_WIN_MODE: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

    pub fn restore_terminal_echo() {
        #[cfg(unix)]
        {
            if let Ok(mut guard) = SAVED_TERMIOS.lock() {
                if let Some(orig) = guard.take() {
                    unsafe {
                        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            if let Ok(mut guard) = SAVED_WIN_MODE.lock() {
                if let Some(orig) = guard.take() {
                    unsafe {
                        let handle = windows_sys::Win32::System::Console::GetStdHandle(
                            windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
                        );
                        if !handle.is_null() && handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                            windows_sys::Win32::System::Console::SetConsoleMode(handle, orig);
                        }
                    }
                }
            }
        }
    }

    pub struct EchoGuard {
        #[cfg(unix)]
        original: Option<libc::termios>,
        #[cfg(windows)]
        original: Option<u32>,
    }

    impl EchoGuard {
        pub fn disable() -> Self {
            #[cfg(unix)]
            {
                let mut termios = unsafe { std::mem::zeroed::<libc::termios>() };
                let ok = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut termios) } == 0;
                if ok {
                    let orig = termios;
                    if let Ok(mut guard) = SAVED_TERMIOS.lock() {
                        *guard = Some(orig);
                    }
                    termios.c_lflag &= !libc::ECHO;
                    unsafe {
                        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &termios);
                    }
                    return Self {
                        original: Some(orig),
                    };
                }
                Self { original: None }
            }
            #[cfg(windows)]
            {
                unsafe {
                    let handle = windows_sys::Win32::System::Console::GetStdHandle(
                        windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
                    );
                    if !handle.is_null() && handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                        let mut mode: u32 = 0;
                        if windows_sys::Win32::System::Console::GetConsoleMode(handle, &mut mode) != 0 {
                            let orig = mode;
                            if let Ok(mut guard) = SAVED_WIN_MODE.lock() {
                                *guard = Some(orig);
                            }
                            let new_mode = mode & !windows_sys::Win32::System::Console::ENABLE_ECHO_INPUT;
                            windows_sys::Win32::System::Console::SetConsoleMode(handle, new_mode);
                            return Self {
                                original: Some(orig),
                            };
                        }
                    }
                }
                Self { original: None }
            }
            #[cfg(not(any(unix, windows)))]
            {
                Self {}
            }
        }
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                if let Some(orig) = self.original.take() {
                    if let Ok(mut guard) = SAVED_TERMIOS.lock() {
                        *guard = None;
                    }
                    unsafe {
                        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
                    }
                }
            }
            #[cfg(windows)]
            {
                if let Some(orig) = self.original.take() {
                    if let Ok(mut guard) = SAVED_WIN_MODE.lock() {
                        *guard = None;
                    }
                    unsafe {
                        let handle = windows_sys::Win32::System::Console::GetStdHandle(
                            windows_sys::Win32::System::Console::STD_INPUT_HANDLE,
                        );
                        if !handle.is_null() && handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                            windows_sys::Win32::System::Console::SetConsoleMode(handle, orig);
                        }
                    }
                }
            }
        }
    }

    pub fn read_passphrase_hidden(prompt: &str) -> std::io::Result<Zeroizing<String>> {
        use std::io::Write;
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let _guard = EchoGuard::disable();
        let mut buf = Zeroizing::new(String::new());
        let res = std::io::stdin().read_line(&mut buf);
        eprintln!();
        res?;
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        Ok(buf)
    }
}

#[cfg(windows)]
mod win_dpapi {
    use anyhow::{bail, Context, Result};
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL,
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PROTECTED_DACL_SECURITY_INFORMATION,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use zeroize::{Zeroize, Zeroizing};

    const DPAPI_ENTROPY: &[u8] = b"sshcast-client-dpapi-v1";
    const SDDL_REVISION_1: u32 = 1;

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plain.len() as u32,
            pbData: plain.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            bail!("Windows DPAPI CryptProtectData failed");
        }
        let out = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }
            .to_vec();
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(out)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: DPAPI_ENTROPY.len() as u32,
            pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            bail!("Windows DPAPI CryptUnprotectData failed");
        }
        let slice = unsafe { std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
        let plain = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        unsafe {
            LocalFree(out_blob.pbData as _);
        }
        Ok(plain)
    }

    pub fn restrict_dacl_to_current_user(path: &Path, is_dir: bool) -> Result<()> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            bail!("OpenProcessToken failed");
        }

        let mut needed: u32 = 0;
        unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            unsafe { CloseHandle(token) };
            bail!("GetTokenInformation size query failed");
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as _,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            bail!("GetTokenInformation(TokenUser) failed");
        }

        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_wstr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) } == 0
            || sid_wstr.is_null()
        {
            bail!("ConvertSidToStringSidW failed");
        }

        let sid_str = unsafe {
            let mut len = 0usize;
            while *sid_wstr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wstr, len));
            LocalFree(sid_wstr as _);
            s
        };

        let sddl = if is_dir {
            format!("D:P(A;OICI;FA;;;{sid_str})")
        } else {
            format!("D:P(A;;FA;;;{sid_str})")
        };
        let mut sddl_w: Vec<u16> = sddl.encode_utf16().collect();
        sddl_w.push(0);

        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        let dacl_ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if dacl_ok == 0 || dacl_present == 0 {
            unsafe { LocalFree(sd as _) };
            bail!("GetSecurityDescriptorDacl failed");
        }

        use std::os::windows::ffi::OsStrExt;
        let mut path_w: Vec<u16> = path.as_os_str().encode_wide().collect();
        path_w.push(0);
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        unsafe { LocalFree(sd as _) };
        if status != 0 {
            return Err(anyhow::anyhow!(
                "SetNamedSecurityInfoW failed with error {status} on {}",
                path.display()
            ))
            .context("failed to apply owner-only NTFS DACL");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyFilterConfig {
    /// If non-empty, only export local SSH keys whose SHA256 fingerprint matches one of these values.
    #[serde(default)]
    pub allowed_fingerprints: Vec<String>,
    /// If non-empty, only export local SSH keys whose comment contains one of these substrings.
    #[serde(default)]
    pub allowed_comment_substrings: Vec<String>,
    /// Fingerprints explicitly excluded from export to remote relays.
    #[serde(default)]
    pub excluded_fingerprints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserKeyFile {
    pub user_id: String,
    /// `sc_pub2_<b64url>` (or legacy `sc_pub_<hex>`) representation for `server.toml` `allowed_user_pubkeys` or operator signing
    pub user_pubkey_token: String,
    /// Base64 URL-safe encoded 49-byte v2 hybrid master seed (or 32-byte legacy Ed25519 seed); DPAPI-wrapped on Windows.
    pub user_privkey_seed_b64: String,
    /// Optional operator-signed `sc_cert_<base64>` user certificate token
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_cert_token: Option<String>,
}

impl UserKeyFile {
    pub fn load(path: Option<&Path>) -> Result<(PathBuf, Self)> {
        let p = match path {
            Some(p) => p.to_path_buf(),
            None => default_user_key_path()?,
        };
        let raw = std::fs::read_to_string(&p)
            .with_context(|| format!("failed to read user root key {}", p.display()))?;
        let mut parsed: Self =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", p.display()))?;
        let (seed, migrated) = unprotect_secret_from_storage(&parsed.user_privkey_seed_b64)?;
        parsed.user_privkey_seed_b64 = (*seed).clone();
        if migrated {
            let _ = parsed.save(Some(&p));
        }
        Ok((p, parsed))
    }

    pub fn save(&self, path: Option<&Path>) -> Result<PathBuf> {
        let p = match path {
            Some(p) => p.to_path_buf(),
            None => default_user_key_path()?,
        };
        let mut disk = self.clone();
        disk.user_privkey_seed_b64 = protect_secret_for_storage(&self.user_privkey_seed_b64)?;
        let toml_str = toml::to_string_pretty(&disk).context("failed to serialize user_key.toml")?;
        atomic_write_private_file(&p, &toml_str)?;
        Ok(p)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfigFile {
    /// Coordinator server URLs (e.g. ["https://coord1.example.com", "https://coord2.example.com"])
    pub servers: Vec<String>,
    /// Base64 URL-safe encoded 49-byte v2 hybrid master seed (or 32-byte legacy Ed25519 seed); DPAPI-wrapped on Windows.
    pub node_privkey_seed_b64: String,
    /// Base64 URL-safe encoded protobuf `NodeGrant` (`role = NODE_ROLE_CLIENT`)
    pub grant_proto_b64: String,
    /// Base64 URL-safe encoded 32-byte user E2EE KEM seed (required if `user_key.toml` is absent); DPAPI-wrapped on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_enc_seed_b64: Option<String>,
    /// Base64 URL-safe encoded 32-byte symmetric identities key; DPAPI-wrapped on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identities_key_b64: Option<String>,
    /// Optional local SSH agent socket path override (defaults to `$SSH_AUTH_SOCK` on Unix or `\\.\pipe\openssh-ssh-agent` on Windows)
    #[serde(default)]
    pub local_agent_socket: Option<String>,
    /// Application heartbeat interval in seconds (default: 25s)
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_interval_secs: u64,
    /// Force this workstation to be treated as active regardless of idle time
    #[serde(default)]
    pub force_active: bool,
    /// Report keyboard/mouse idle timestamp and OS name to coordinators (default: true)
    #[serde(default = "default_true")]
    pub report_presence: bool,
    /// Continuously long-poll the operator for incoming device pairing requests when `user_key.toml` is present (default: true)
    #[serde(default = "default_true")]
    pub enable_pairing_poll: bool,
    /// Optional key filtering rules
    #[serde(default)]
    pub key_filter: KeyFilterConfig,
    /// Local loopback HTTP port for Zellij Web dashboard & tunneling (`http://localhost:18080/`; 0 = disabled)
    #[serde(default = "default_zellij_listen_port")]
    pub zellij_listen_port: u16,
    /// Optional STUN servers for direct P2P hole-punching (`None` = defaults, `Some([])` = disabled)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stun_servers: Option<Vec<String>>,
    /// Optional explicit DNS resolvers for `_sshcast.<domain>` TXT lookup (empty = OS DNS only)
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Optional paths to OpenSSH private key files to load into the built-in SSH agent
    #[serde(default)]
    pub ssh_key_files: Vec<String>,
    /// Optional inline OpenSSH private keys; DPAPI-wrapped on Windows.
    #[serde(default)]
    pub ssh_keys_inline: Vec<String>,
    /// Disable querying the external OS SSH agent (`$SSH_AUTH_SOCK` / Windows `openssh-ssh-agent`) and use only built-in keys
    #[serde(default)]
    pub disable_os_agent: bool,
    /// Optional explicit Operator URL (e.g. `https://op.sshcast.net`) overriding DNS discovery for UserCert renewal
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub servers: Vec<String>,
    pub node_signing_key: IdentitySigningKey,
    pub grant: NodeGrant,
    pub user_enc_seed: Option<Zeroizing<[u8; 32]>>,
    pub user_enc_keypair: Option<HybridKemKeypair>,
    pub identities_key: Option<Zeroizing<[u8; SYMMETRIC_KEY_LEN]>>,
    pub local_agent_socket: Option<String>,
    pub heartbeat_interval_secs: u64,
    pub force_active: bool,
    pub report_presence: bool,
    pub enable_pairing_poll: bool,
    pub key_filter: KeyFilterConfig,
    pub zellij_listen_port: u16,
    pub stun_servers: Vec<String>,
    pub dns_servers: Vec<String>,
    pub ssh_key_files: Vec<String>,
    pub ssh_keys_inline: Vec<String>,
    pub disable_os_agent: bool,
    pub operator_url: Option<String>,
    pub config_path: Option<PathBuf>,
}

impl ClientConfig {
    /// Returns the loaded or `user_key.toml`-derived E2EE Hybrid KEM keypair, failing if unavailable.
    pub fn require_e2ee_keys(&self) -> Result<(&HybridKemKeypair, &[u8; SYMMETRIC_KEY_LEN])> {
        let kp = self
            .user_enc_keypair
            .as_ref()
            .context("missing v3 E2EE user decryption key (re-enroll with v0.3.0 or ensure user_key.toml is present)")?;
        let ik = self
            .identities_key
            .as_deref()
            .context("missing v3 E2EE identities_key (re-enroll with v0.3.0 or ensure user_key.toml is present)")?;
        Ok((kp, ik))
    }
}

/// Atomically writes `content` to `path` with owner-only permissions (race-free `0600` on Unix, protected NTFS DACL on Windows).
pub fn atomic_write_private_file(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
        let _ = restrict_path_to_current_user(parent, true);
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("sshcast");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("failed to create private temp file {}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to sync temp file {}", tmp_path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, content)
            .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
        let _ = restrict_path_to_current_user(&tmp_path, false);
    }

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to rename {} to {}", tmp_path.display(), path.display()))?;
    #[cfg(windows)]
    {
        let _ = restrict_path_to_current_user(path, false);
    }
    Ok(())
}

impl ClientConfigFile {
    pub fn from_bundle(bundle: &EnrollmentBundle) -> Self {
        let mut grant_bytes = Vec::new();
        bundle
            .grant
            .encode(&mut grant_bytes)
            .expect("prost encode cannot fail on Vec");
        Self {
            servers: bundle.servers.clone(),
            node_privkey_seed_b64: URL_SAFE_NO_PAD.encode(&*bundle.node_signing_key.seed_bytes()),
            grant_proto_b64: URL_SAFE_NO_PAD.encode(grant_bytes),
            user_enc_seed_b64: bundle.user_enc_seed_b64.clone(),
            identities_key_b64: bundle.identities_key_b64.clone(),
            local_agent_socket: None,
            heartbeat_interval_secs: default_heartbeat_secs(),
            force_active: false,
            report_presence: true,
            enable_pairing_poll: true,
            key_filter: KeyFilterConfig::default(),
            zellij_listen_port: default_zellij_listen_port(),
            stun_servers: None,
            dns_servers: Vec::new(),
            ssh_key_files: Vec::new(),
            ssh_keys_inline: Vec::new(),
            disable_os_agent: false,
            operator_url: None,
        }
    }

    pub fn load(path: Option<&Path>) -> Result<(PathBuf, Self)> {
        let cfg_path = match path {
            Some(p) => p.to_path_buf(),
            None => default_client_config_path()?,
        };
        let raw = std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read client config {}", cfg_path.display()))?;
        let mut parsed: Self = toml::from_str(&raw).context("failed to parse client.toml")?;
        let mut migrated = false;

        let (node_seed, m) = unprotect_secret_from_storage(&parsed.node_privkey_seed_b64)?;
        parsed.node_privkey_seed_b64 = (*node_seed).clone();
        migrated |= m;

        if let Some(ref enc_s) = parsed.user_enc_seed_b64 {
            let (plain, m) = unprotect_secret_from_storage(enc_s)?;
            parsed.user_enc_seed_b64 = Some((*plain).clone());
            migrated |= m;
        }
        if let Some(ref id_s) = parsed.identities_key_b64 {
            let (plain, m) = unprotect_secret_from_storage(id_s)?;
            parsed.identities_key_b64 = Some((*plain).clone());
            migrated |= m;
        }
        let mut decoded_inline = Vec::with_capacity(parsed.ssh_keys_inline.len());
        for pem in &parsed.ssh_keys_inline {
            let (plain, m) = unprotect_secret_from_storage(pem)?;
            decoded_inline.push((*plain).clone());
            migrated |= m;
        }
        parsed.ssh_keys_inline = decoded_inline;

        if migrated {
            let _ = parsed.save(Some(&cfg_path));
        }
        Ok((cfg_path, parsed))
    }

    pub fn save(&self, path: Option<&Path>) -> Result<PathBuf> {
        if self.servers.is_empty() {
            anyhow::bail!("client configuration must specify at least one coordinator server URL");
        }
        let cfg_path = match path {
            Some(p) => p.to_path_buf(),
            None => default_client_config_path()?,
        };
        let mut disk = self.clone();
        disk.node_privkey_seed_b64 = protect_secret_for_storage(&self.node_privkey_seed_b64)?;
        if let Some(ref enc_s) = self.user_enc_seed_b64 {
            disk.user_enc_seed_b64 = Some(protect_secret_for_storage(enc_s)?);
        }
        if let Some(ref id_s) = self.identities_key_b64 {
            disk.identities_key_b64 = Some(protect_secret_for_storage(id_s)?);
        }
        disk.ssh_keys_inline = self
            .ssh_keys_inline
            .iter()
            .map(|p| protect_secret_for_storage(p))
            .collect::<Result<Vec<_>>>()?;

        let toml_str = toml::to_string_pretty(&disk).context("failed to serialize client.toml")?;
        atomic_write_private_file(&cfg_path, &toml_str)?;
        Ok(cfg_path)
    }
}

impl ClientConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let (cfg_path, mut file) = ClientConfigFile::load(path)?;
        let mut cfg = Self::from_config_file(file.clone())?;
        let grant_missing_enc = validate_hybrid_kem_pubkey(&cfg.grant.user_enc_pubkey).is_err();
        // If E2EE keys or grant.user_enc_pubkey are missing (e.g. upgraded from < v0.3.0),
        // derive them from sibling/default user_key.toml, re-sign the NodeGrant in-place, and persist.
        if cfg.user_enc_keypair.is_none() || cfg.identities_key.is_none() || grant_missing_enc {
            let sibling_uk = cfg_path.parent().map(|p| p.join("user_key.toml"));
            let uk_loaded = sibling_uk
                .as_deref()
                .and_then(|p| {
                    if p.exists() {
                        UserKeyFile::load(Some(p)).ok()
                    } else {
                        None
                    }
                })
                .or_else(|| UserKeyFile::load(None).ok());
            if let Some((_, uk)) = uk_loaded {
                if let Ok(seed_vec) = URL_SAFE_NO_PAD.decode(uk.user_privkey_seed_b64.trim()) {
                    let seed_z = Zeroizing::new(seed_vec);
                    if let Ok(sk) = IdentitySigningKey::from_seed_bytes(&seed_z) {
                        if sk.public_key_bytes() == cfg.grant.user_pubkey {
                            let e2ee = derive_user_e2ee_keys(&seed_z);
                            let enc_pub = e2ee.user_enc_keypair.public_key_bytes();
                            let mut upgraded = false;
                            if cfg.user_enc_keypair.is_none() {
                                file.user_enc_seed_b64 =
                                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.user_enc_seed));
                                cfg.user_enc_seed = Some(e2ee.user_enc_seed.clone());
                                cfg.user_enc_keypair = Some(e2ee.user_enc_keypair);
                                upgraded = true;
                            }
                            if cfg.identities_key.is_none() {
                                file.identities_key_b64 =
                                    Some(URL_SAFE_NO_PAD.encode(&*e2ee.identities_key));
                                cfg.identities_key = Some(e2ee.identities_key);
                                upgraded = true;
                            }
                            if grant_missing_enc {
                                cfg.grant.user_enc_pubkey = enc_pub;
                                sign_node_grant(&mut cfg.grant, &sk);
                                let mut grant_bytes = Vec::new();
                                cfg.grant
                                    .encode(&mut grant_bytes)
                                    .expect("prost encode cannot fail on Vec");
                                file.grant_proto_b64 = URL_SAFE_NO_PAD.encode(grant_bytes);
                                upgraded = true;
                            }
                            if upgraded {
                                match file.save(Some(&cfg_path)) {
                                    Ok(saved_path) => tracing::info!(
                                        "Upgraded client config {} to v0.3.0 E2EE grant",
                                        saved_path.display()
                                    ),
                                    Err(e) => tracing::warn!(
                                        "Failed to persist upgraded v0.3.0 E2EE client config {}: {e:#}",
                                        cfg_path.display()
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        }
        cfg.config_path = Some(cfg_path);
        Ok(cfg)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let mut file: ClientConfigFile =
            toml::from_str(raw).context("failed to parse client.toml")?;
        let (node_seed, _) = unprotect_secret_from_storage(&file.node_privkey_seed_b64)?;
        file.node_privkey_seed_b64 = (*node_seed).clone();
        if let Some(ref enc_s) = file.user_enc_seed_b64 {
            let (plain, _) = unprotect_secret_from_storage(enc_s)?;
            file.user_enc_seed_b64 = Some((*plain).clone());
        }
        if let Some(ref id_s) = file.identities_key_b64 {
            let (plain, _) = unprotect_secret_from_storage(id_s)?;
            file.identities_key_b64 = Some((*plain).clone());
        }
        let mut decoded_inline = Vec::with_capacity(file.ssh_keys_inline.len());
        for pem in &file.ssh_keys_inline {
            let (plain, _) = unprotect_secret_from_storage(pem)?;
            decoded_inline.push((*plain).clone());
        }
        file.ssh_keys_inline = decoded_inline;
        Self::from_config_file(file)
    }

    pub fn from_config_file(file: ClientConfigFile) -> Result<Self> {
        if file.servers.is_empty() {
            anyhow::bail!("client configuration must specify at least one coordinator server URL");
        }
        let mut seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(file.node_privkey_seed_b64.trim())
                .context("invalid base64 in node_privkey_seed_b64")?,
        );
        let node_signing_key = IdentitySigningKey::from_seed_bytes(&seed_vec).map_err(|_| {
            anyhow::anyhow!(
                "node_privkey_seed_b64 must decode to a 49-byte v2 hybrid seed or 32-byte Ed25519 seed"
            )
        })?;
        seed_vec.zeroize();

        let grant_bytes = URL_SAFE_NO_PAD
            .decode(file.grant_proto_b64.trim())
            .context("invalid base64 in grant_proto_b64")?;
        let grant = NodeGrant::decode(grant_bytes.as_slice())
            .context("failed to decode NodeGrant protobuf")?;

        let (user_enc_seed, user_enc_keypair) = if let Some(ref enc_b64) = file.user_enc_seed_b64 {
            let raw = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(enc_b64.trim())
                    .context("invalid base64 in user_enc_seed_b64")?,
            );
            if raw.len() != 32 {
                anyhow::bail!("user_enc_seed_b64 must decode to 32 bytes");
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&raw);
            let kp = HybridKemKeypair::from_seed_32(&arr);
            (Some(arr), Some(kp))
        } else {
            (None, None)
        };

        let identities_key = if let Some(ref id_b64) = file.identities_key_b64 {
            let raw = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(id_b64.trim())
                    .context("invalid base64 in identities_key_b64")?,
            );
            if raw.len() != SYMMETRIC_KEY_LEN {
                anyhow::bail!("identities_key_b64 must decode to {SYMMETRIC_KEY_LEN} bytes");
            }
            let mut arr = Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
            arr.copy_from_slice(&raw);
            Some(arr)
        } else {
            None
        };

        let stun_servers = match file.stun_servers {
            None => default_stun_servers(),
            Some(list) => list, // Empty Vec explicitly disables STUN!
        };

        Ok(Self {
            servers: file.servers,
            node_signing_key,
            grant,
            user_enc_seed,
            user_enc_keypair,
            identities_key,
            local_agent_socket: file.local_agent_socket,
            heartbeat_interval_secs: file.heartbeat_interval_secs.max(1),
            force_active: file.force_active,
            report_presence: file.report_presence,
            enable_pairing_poll: file.enable_pairing_poll,
            key_filter: file.key_filter,
            zellij_listen_port: file.zellij_listen_port,
            stun_servers,
            dns_servers: file.dns_servers,
            ssh_key_files: file.ssh_key_files,
            ssh_keys_inline: file.ssh_keys_inline,
            disable_os_agent: file.disable_os_agent,
            operator_url: file.operator_url,
            config_path: None,
        })
    }
}

pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        if let Ok(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(trimmed)
}

pub fn home_dir() -> Result<PathBuf> {
    if let Some(h) = std::env::var_os("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    if let Some(up) = std::env::var_os("USERPROFILE") {
        if !up.is_empty() {
            return Ok(PathBuf::from(up));
        }
    }
    anyhow::bail!("neither HOME nor USERPROFILE environment variable is set")
}

pub fn default_config_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("sshcast"));
        }
    }
    Ok(home_dir()?.join(".config").join("sshcast"))
}

pub fn default_user_key_path() -> Result<PathBuf> {
    Ok(default_config_dir()?.join("user_key.toml"))
}

pub fn default_client_config_path() -> Result<PathBuf> {
    Ok(default_config_dir()?.join("client.toml"))
}
