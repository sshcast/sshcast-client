use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Sel};
use objc2::{define_class, msg_send, sel, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSBackingStoreType, NSBox, NSBoxType, NSButton, NSColor,
    NSControlStateValueOff, NSControlStateValueOn, NSFont, NSImage, NSImageView, NSPasteboard,
    NSPasteboardTypeString, NSPopUpButton, NSTextField, NSTitlePosition, NSView, NSWindow,
    NSWindowStyleMask,
};
use objc2_core_foundation::{CGFloat, CGPoint, CGRect, CGSize};
use objc2_foundation::{
    NSData, NSObject, NSObjectProtocol, NSPoint, NSProcessInfo, NSRect, NSSize, NSString,
};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use sshcast_proto::bundle::{BUNDLE_PREFIX, BUNDLE_PREFIX_V2, USER_CERT_PREFIX};
use sshcast_proto::crypto::{format_operator_pubkey_token, IdentitySigningKey};
use sshcast_proto::v1::NodeRole;

use crate::config::{default_client_config_path, ClientConfig, ClientConfigFile, UserKeyFile};
use crate::enroll::{
    decode_enrollment_bundle_token, encode_enrollment_bundle_token, export_user_root_key,
    import_user_cert, import_user_root_key, load_user_cert, load_user_signing_key,
    mint_enrollment_bundle, run_keygen, write_client_config_and_optional_root_key,
    write_client_config_from_bundle, USER_KEY_TOKEN_PREFIX, USER_KEY_TOKEN_PREFIX_V2,
};
use crate::mac_native::{
    confirm_action_dialog, confirm_overwrite_dialog, get_tray_context, reload_tray_configuration,
    resolve_tray_user_key_path, run_on_main_async, show_tray_error_dialog, TraySharedContext,
};
use crate::operator::{
    cancel_enrollment_pairing, complete_paired_enrollment, confirm_replace_lost_root_key,
    delete_recovery_vault_http, finalize_new_or_same_key_enrollment,
    get_recovery_vault_status_http, is_terminal_enroll_error, poll_enrollment_once,
    resolve_operator_url, start_github_enrollment, unlock_with_recovery_passphrase,
    upload_recovery_vault_http, EnrollPollStep, LoginOutcome, PendingPairingInfo,
};
use crate::pairing::{encrypt_recovery_vault, ScryptParams, VaultDecryptError};

const FOOTER_HEIGHT: CGFloat = 52.0;

fn top_rect(win_h: CGFloat, x: CGFloat, y: CGFloat, w: CGFloat, h: CGFloat) -> NSRect {
    NSRect::new(NSPoint::new(x, win_h - y - h), NSSize::new(w, h))
}

fn top_cgrect(win_h: CGFloat, x: CGFloat, y: CGFloat, w: CGFloat, h: CGFloat) -> CGRect {
    CGRect::new(CGPoint::new(x, win_h - y - h), CGSize::new(w, h))
}

pub fn copy_to_clipboard(text: &str) -> bool {
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    let ns_str = NSString::from_str(text);
    unsafe { pb.setString_forType(&ns_str, NSPasteboardTypeString) }
}

/// Copies a sensitive secret (`scu2_`, `sc2_`, `.rk_`) to the macOS pasteboard marked concealed &
/// transient so clipboard managers ignore it.
pub fn copy_secret_to_clipboard(text: &str) -> bool {
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    let ns_str = NSString::from_str(text);
    let ok = unsafe { pb.setString_forType(&ns_str, NSPasteboardTypeString) };
    if ok {
        let empty = NSData::new();
        let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
        let transient = NSString::from_str("org.nspasteboard.TransientType");
        unsafe {
            let _ = pb.setData_forType(Some(&empty), &concealed);
            let _ = pb.setData_forType(Some(&empty), &transient);
        }
    }
    ok
}

pub fn paste_from_clipboard() -> Option<String> {
    let pb = NSPasteboard::generalPasteboard();
    let ns_str = unsafe { pb.stringForType(NSPasteboardTypeString) }?;
    Some(ns_str.to_string())
}

fn parse_servers_input(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n', '\r', ' '])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn format_root_key_allowlist() -> Option<String> {
    if let Ok((_, uk)) = UserKeyFile::load(None) {
        Some(uk.user_pubkey_token)
    } else {
        None
    }
}

fn format_user_cert_status(cfg_path: Option<&std::path::Path>) -> Option<String> {
    let cert = load_user_cert(None, cfg_path)?;
    let op_tok = format_operator_pubkey_token(&cert.operator_pubkey)
        .unwrap_or_else(|_| format!("sc_op_pub_{}", hex::encode(&cert.operator_pubkey)));
    let short_op = &op_tok[..22.min(op_tok.len())];
    Some(format!(
        "Certified by {short_op}... (User: {})",
        cert.user_id
    ))
}

fn is_valid_coordinator_entry(trimmed: &str) -> bool {
    ((trimmed.starts_with("http://") || trimmed.starts_with("https://")) && trimmed.len() > 8)
        || sshcast_proto::dns::is_dns_discovery_entry(trimmed).is_some()
}

fn default_workstation_node_name(ctx: Option<&TraySharedContext>) -> String {
    if let Some(c) = ctx {
        if let Some(cfg) = c.current_config() {
            if !cfg.grant.node_id.is_empty() {
                return cfg.grant.node_id;
            }
        }
    }
    let host = NSProcessInfo::processInfo().hostName().to_string();
    let cleaned = host
        .strip_suffix(".local")
        .unwrap_or(&host)
        .trim()
        .to_lowercase();
    if cleaned.is_empty() {
        "workstation".to_string()
    } else {
        cleaned
    }
}

fn default_servers_csv(ctx: Option<&TraySharedContext>) -> String {
    if let Some(c) = ctx {
        if let Some(cfg) = c.current_config() {
            if !cfg.servers.is_empty() {
                return cfg.servers.join(", ");
            }
        }
    }
    "sshcast.net".to_string()
}

fn add_window_chrome(
    mtm: MainThreadMarker,
    content_view: &NSView,
    win_w: CGFloat,
    win_h: CGFloat,
    header_title: &str,
    divider_ys: &[CGFloat],
) {
    let sym = NSString::from_str("lock.shield");
    let desc = NSString::from_str("Sshcast");
    if let Some(img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(&sym, Some(&desc))
    {
        let iv = NSImageView::imageViewWithImage(&img, mtm);
        iv.setFrame(top_cgrect(win_h, 24.0, 16.0, 28.0, 28.0));
        let accent = NSColor::controlAccentColor();
        iv.setContentTintColor(Some(&accent));
        content_view.addSubview(&iv);
    }

    let title_label = NSTextField::labelWithString(&NSString::from_str(header_title), mtm);
    title_label.setFrame(top_cgrect(win_h, 58.0, 16.0, win_w - 82.0, 28.0));
    let title_font = NSFont::systemFontOfSize_weight(18.0, 0.3);
    title_label.setFont(Some(&title_font));
    let title_color = NSColor::labelColor();
    title_label.setTextColor(Some(&title_color));
    content_view.addSubview(&title_label);

    for &y in divider_ys {
        let sep = NSBox::initWithFrame(mtm.alloc(), top_rect(win_h, 24.0, y, win_w - 48.0, 1.0));
        sep.setBoxType(NSBoxType::Separator);
        content_view.addSubview(&sep);
    }

    let footer_sep = NSBox::initWithFrame(
        mtm.alloc(),
        top_rect(win_h, 0.0, win_h - FOOTER_HEIGHT, win_w, 1.0),
    );
    footer_sep.setBoxType(NSBoxType::Separator);
    content_view.addSubview(&footer_sep);
}

#[allow(clippy::too_many_arguments)]
fn add_section_header(
    mtm: MainThreadMarker,
    parent: &NSView,
    win_h: CGFloat,
    text: &str,
    x: CGFloat,
    y: CGFloat,
    w: CGFloat,
    h: CGFloat,
) -> Retained<NSTextField> {
    let lbl = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    lbl.setFrame(top_cgrect(win_h, x, y, w, h));
    let font = NSFont::systemFontOfSize_weight(13.5, 0.3);
    lbl.setFont(Some(&font));
    let color = NSColor::labelColor();
    lbl.setTextColor(Some(&color));
    parent.addSubview(&lbl);
    lbl
}

#[allow(clippy::too_many_arguments)]
fn add_label(
    mtm: MainThreadMarker,
    parent: &NSView,
    win_h: CGFloat,
    text: &str,
    x: CGFloat,
    y: CGFloat,
    w: CGFloat,
    h: CGFloat,
) -> Retained<NSTextField> {
    let lbl = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    lbl.setFrame(top_cgrect(win_h, x, y, w, h));
    let font = NSFont::systemFontOfSize(12.5);
    lbl.setFont(Some(&font));
    let color = NSColor::secondaryLabelColor();
    lbl.setTextColor(Some(&color));
    parent.addSubview(&lbl);
    lbl
}

#[allow(clippy::too_many_arguments)]
fn add_edit_field(
    mtm: MainThreadMarker,
    parent: &NSView,
    win_h: CGFloat,
    text: &str,
    placeholder: &str,
    readonly: bool,
    monospaced: bool,
    x: CGFloat,
    y: CGFloat,
    w: CGFloat,
    h: CGFloat,
) -> Retained<NSTextField> {
    let tf = NSTextField::initWithFrame(mtm.alloc(), top_rect(win_h, x, y, w, h));
    tf.setStringValue(&NSString::from_str(text));
    if !placeholder.is_empty() && !readonly {
        tf.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    }
    tf.setEditable(!readonly);
    tf.setSelectable(true);
    tf.setBezeled(true);
    tf.setDrawsBackground(true);
    if readonly {
        let bg = NSColor::quaternarySystemFillColor();
        tf.setBackgroundColor(Some(&bg));
    } else {
        let bg = NSColor::textBackgroundColor();
        tf.setBackgroundColor(Some(&bg));
    }
    let font = if monospaced {
        NSFont::monospacedSystemFontOfSize_weight(12.0, 0.0)
    } else {
        NSFont::systemFontOfSize(12.5)
    };
    tf.setFont(Some(&font));
    parent.addSubview(&tf);
    tf
}

#[allow(clippy::too_many_arguments)]
fn add_push_button(
    mtm: MainThreadMarker,
    parent: &NSView,
    win_h: CGFloat,
    title: &str,
    target: &AnyObject,
    action: Sel,
    is_default: bool,
    x: CGFloat,
    y: CGFloat,
    w: CGFloat,
    h: CGFloat,
) -> Retained<NSButton> {
    let btn = unsafe {
        NSButton::buttonWithTitle_target_action(
            &NSString::from_str(title),
            Some(target),
            Some(action),
            mtm,
        )
    };
    btn.setFrame(top_cgrect(win_h, x, y, w, h));
    if is_default {
        btn.setKeyEquivalent(&NSString::from_str("\r"));
    }
    parent.addSubview(&btn);
    btn
}

#[allow(clippy::too_many_arguments)]
fn add_action_card_button(
    mtm: MainThreadMarker,
    parent: &NSView,
    win_h: CGFloat,
    title: &str,
    subtitle: &str,
    target: &AnyObject,
    action: Sel,
    is_default: bool,
    x: CGFloat,
    y: CGFloat,
    w: CGFloat,
    h: CGFloat,
) -> Retained<NSButton> {
    let card = NSBox::initWithFrame(mtm.alloc(), top_rect(win_h, x, y, w, h));
    card.setBoxType(NSBoxType::Primary);
    card.setTitlePosition(NSTitlePosition::NoTitle);
    parent.addSubview(&card);

    let sub_lbl = NSTextField::labelWithString(&NSString::from_str(subtitle), mtm);
    sub_lbl.setFrame(top_cgrect(win_h, x + 14.0, y + 32.0, w - 28.0, 18.0));
    let sub_font = NSFont::systemFontOfSize(11.5);
    sub_lbl.setFont(Some(&sub_font));
    let sub_color = NSColor::secondaryLabelColor();
    sub_lbl.setTextColor(Some(&sub_color));
    parent.addSubview(&sub_lbl);

    let btn = unsafe {
        NSButton::buttonWithTitle_target_action(
            &NSString::from_str(title),
            Some(target),
            Some(action),
            mtm,
        )
    };
    btn.setFrame(top_cgrect(win_h, x + 10.0, y + 5.0, (w - 20.0).min(260.0), 28.0));
    if is_default {
        btn.setKeyEquivalent(&NSString::from_str("\r"));
    }
    parent.addSubview(&btn);
    btn
}

fn create_window_with_style(
    mtm: MainThreadMarker,
    title: &str,
    win_w: CGFloat,
    win_h: CGFloat,
    closable: bool,
) -> Retained<NSWindow> {
    let style = if closable {
        NSWindowStyleMask::Titled | NSWindowStyleMask::Closable | NSWindowStyleMask::Miniaturizable
    } else {
        NSWindowStyleMask::Titled | NSWindowStyleMask::Miniaturizable
    };
    let rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(win_w, win_h));
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            mtm.alloc(),
            rect,
            style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    window.setTitle(&NSString::from_str(title));
    unsafe {
        window.setReleasedWhenClosed(false);
    }
    window.center();
    window
}

fn create_centered_window(
    mtm: MainThreadMarker,
    title: &str,
    win_w: CGFloat,
    win_h: CGFloat,
) -> Retained<NSWindow> {
    create_window_with_style(mtm, title, win_w, win_h, true)
}

fn create_nonclosable_centered_window(
    mtm: MainThreadMarker,
    title: &str,
    win_w: CGFloat,
    win_h: CGFloat,
) -> Retained<NSWindow> {
    create_window_with_style(mtm, title, win_w, win_h, false)
}

// ============================================================================
// 1. INITIALIZE / ENROLL WORKSTATION WINDOW (640 x 600)
// ============================================================================

struct EnrollWindowWidgets {
    window: Retained<NSWindow>,
    root_key_edit: Retained<NSTextField>,
    cert_edit: Retained<NSTextField>,
    node_edit: Retained<NSTextField>,
    servers_edit: Retained<NSTextField>,
    bundle_edit: Retained<NSTextField>,
    footer_status: Retained<NSTextField>,
    _handler: Retained<EnrollWindowHandler>,
}

enum PairingUiAction {
    Unlock(Zeroizing<String>),
    Reset,
    Cancel,
}

static GITHUB_LOGIN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static LOGIN_SESSION_GEN: AtomicU64 = AtomicU64::new(0);
static ACTIVE_PAIRING_TX: Mutex<Option<mpsc::UnboundedSender<PairingUiAction>>> = Mutex::new(None);
static RECOVERY_OP_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static RECOVERY_STATUS_GEN: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static ENROLL_WINDOW: RefCell<Option<EnrollWindowWidgets>> = const { RefCell::new(None) };
    static PAIRING_WINDOW: RefCell<Option<PairingWaitWindowWidgets>> = const { RefCell::new(None) };
    static RECOVERY_WINDOW: RefCell<Option<RecoveryWindowWidgets>> = const { RefCell::new(None) };
    static BUNDLE_WINDOW: RefCell<Option<BundleWindowWidgets>> = const { RefCell::new(None) };
    static BACKENDS_WINDOW: RefCell<Option<BackendsWindowWidgets>> = const { RefCell::new(None) };
    static SSH_KEYS_WINDOW: RefCell<Option<SshKeysWindowWidgets>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct EmptyIvars {}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastEnrollWindowHandler"]
    #[ivars = EmptyIvars]
    struct EnrollWindowHandler;

    unsafe impl NSObjectProtocol for EnrollWindowHandler {}

    impl EnrollWindowHandler {
        #[unsafe(method(onKeygen:))]
        fn on_keygen(&self, _sender: Option<&AnyObject>) {
            let exists = format_root_key_allowlist().is_some();
            if exists
                && !confirm_overwrite_dialog(
                    "Overwrite User Root Key?",
                    "A user root key (user_key.toml) already exists.",
                    "Generating a new user root key will invalidate previous certificates and allowlist entries. Overwrite user_key.toml?",
                )
            {
                return;
            }
            match run_keygen(None, true) {
                Ok(out) => {
                    let status = format!("Generated root key (User ID: {}).", out.user_id);
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.root_key_edit
                                .setStringValue(&NSString::from_str(&out.user_pubkey_token));
                            w.cert_edit.setStringValue(&NSString::from_str(""));
                            w.footer_status.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Keygen Failed",
                        "Failed to generate user_key.toml",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onCopyPubkey:))]
        fn on_copy_pubkey(&self, _sender: Option<&AnyObject>) {
            let msg = if let Some(pubkey) = format_root_key_allowlist() {
                if copy_to_clipboard(&pubkey) {
                    "Copied sc_pub_... public key to clipboard!"
                } else {
                    "Failed to copy to clipboard."
                }
            } else {
                "Generate a root key first before copying."
            };
            ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.footer_status.setStringValue(&NSString::from_str(msg));
                }
            });
        }

        #[unsafe(method(onPasteCert:))]
        fn on_paste_cert(&self, _sender: Option<&AnyObject>) {
            if let Some(clip) = paste_from_clipboard() {
                let token = clip
                    .split_whitespace()
                    .find(|w| w.starts_with(USER_CERT_PREFIX))
                    .unwrap_or(clip.trim());
                ENROLL_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        w.cert_edit.setStringValue(&NSString::from_str(token));
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Pasted certificate token from clipboard. Click 'Import Cert' to apply.",
                        ));
                    }
                });
            }
        }

        #[unsafe(method(onImportCert:))]
        fn on_import_cert(&self, _sender: Option<&AnyObject>) {
            let raw_edit = ENROLL_WINDOW.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|w| w.cert_edit.stringValue().to_string())
                    .unwrap_or_default()
            });
            let mut token = raw_edit
                .split_whitespace()
                .find(|w| w.starts_with(USER_CERT_PREFIX))
                .unwrap_or("")
                .to_string();
            if token.is_empty() {
                if let Some(clip) = paste_from_clipboard() {
                    if let Some(found) =
                        clip.split_whitespace().find(|w| w.starts_with(USER_CERT_PREFIX))
                    {
                        token = found.to_string();
                    }
                }
            }
            if token.is_empty() {
                show_tray_error_dialog(
                    "No Certificate Token Found",
                    "Please paste an sc_cert_<base64> token first",
                    "Sign your sc_pub_... key in the Operator Console, copy the sc_cert_... token, and click 'Paste Cert' or 'Import Cert'.",
                );
                return;
            }
            let cfg_path = get_tray_context()
                .and_then(|c| c.config_path.clone())
                .or_else(|| default_client_config_path().ok());
            match import_user_cert(&token, None, cfg_path.as_deref()) {
                Ok((_, updated_cfg, cert)) => {
                    if updated_cfg.is_some() {
                        reload_tray_configuration();
                    }
                    let status = format_user_cert_status(cfg_path.as_deref());
                    let msg = format!("Imported operator certificate for {}!", cert.user_id);
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            if let Some(ref s) = status {
                                w.cert_edit.setStringValue(&NSString::from_str(s));
                            }
                            w.footer_status.setStringValue(&NSString::from_str(&msg));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Certificate Import Failed",
                        "Failed to import sc_cert_ operator certificate",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onGithubLogin:))]
        fn on_github_login(&self, _sender: Option<&AnyObject>) {
            if GITHUB_LOGIN_IN_FLIGHT
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                let has_active_pairing = ACTIVE_PAIRING_TX
                    .lock()
                    .ok()
                    .map(|g| g.is_some())
                    .unwrap_or(false);
                if has_active_pairing {
                    PAIRING_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.window.makeKeyAndOrderFront(None);
                        }
                    });
                }
                ENROLL_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        let msg = if has_active_pairing {
                            "Device pairing is waiting — complete or cancel in the Approve This Workstation window."
                        } else {
                            "GitHub sign-in is already in progress in your browser..."
                        };
                        w.footer_status.setStringValue(&NSString::from_str(msg));
                    }
                });
                return;
            }

            let (node_name, servers_raw) = ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    (
                        w.node_edit.stringValue().to_string(),
                        w.servers_edit.stringValue().to_string(),
                    )
                } else {
                    (String::new(), String::new())
                }
            });
            let servers = parse_servers_input(&servers_raw);
            let cfg_path = get_tray_context()
                .and_then(|c| c.config_path.clone())
                .or_else(|| default_client_config_path().ok());
            let explicit_op = get_tray_context()
                .and_then(|c| c.current_config())
                .and_then(|c| c.operator_url);

            let session_gen = LOGIN_SESSION_GEN.fetch_add(1, Ordering::SeqCst) + 1;

            ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Opening browser for GitHub sign-in... Complete login in browser.",
                    ));
                }
            });

            std::thread::spawn(move || {
                let res = {
                    let _flight_guard = GithubLoginFlightGuard { session_gen };
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => rt
                            .block_on(run_github_enrollment_actor(
                                servers,
                                explicit_op,
                                node_name,
                                cfg_path.clone(),
                                session_gen,
                            ))
                            .map_err(|e| format!("{e:#}")),
                        Err(e) => Err(format!("failed to start async runtime: {e}")),
                    }
                };

                run_on_main_async(move |_mtm| {
                    if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                        return;
                    }
                    match res {
                        Ok(Some(outcome)) => {
                            reload_tray_configuration();
                            apply_login_outcome_to_enroll_window(&outcome, cfg_path.as_deref());
                            PAIRING_WINDOW.with(|cell| {
                                if let Some(ref w) = *cell.borrow() {
                                    if let Some(ref pass_edit) = w.pass_edit {
                                        pass_edit.setStringValue(&NSString::from_str(""));
                                    }
                                    if w.window.isVisible() {
                                        w.window.close();
                                    }
                                }
                            });
                        }
                        Ok(None) => {
                            PAIRING_WINDOW.with(|cell| {
                                if let Some(ref w) = *cell.borrow() {
                                    if let Some(ref pass_edit) = w.pass_edit {
                                        pass_edit.setStringValue(&NSString::from_str(""));
                                    }
                                    if w.window.isVisible() {
                                        w.window.close();
                                    }
                                }
                            });
                            ENROLL_WINDOW.with(|cell| {
                                if let Some(ref w) = *cell.borrow() {
                                    w.footer_status.setStringValue(&NSString::from_str(
                                        "GitHub sign-in canceled.",
                                    ));
                                }
                            });
                        }
                        Err(err_msg) => {
                            PAIRING_WINDOW.with(|cell| {
                                if let Some(ref mut w) = *cell.borrow_mut() {
                                    w.is_terminal = true;
                                    w.footer_status.setStringValue(&NSString::from_str(&err_msg));
                                    if let Some(ref btn) = w.unlock_btn {
                                        btn.setEnabled(false);
                                    }
                                    w.reset_btn.setEnabled(false);
                                    w.cancel_btn.setTitle(&NSString::from_str("Close"));
                                }
                            });
                            ENROLL_WINDOW.with(|cell| {
                                if let Some(ref w) = *cell.borrow() {
                                    w.footer_status.setStringValue(&NSString::from_str(
                                        "GitHub sign-in failed.",
                                    ));
                                }
                            });
                            show_tray_error_dialog(
                                "GitHub Sign-In Failed",
                                "Could not complete GitHub OAuth enrollment",
                                &err_msg,
                            );
                        }
                    }
                });
            });
        }

        #[unsafe(method(onEnrollPrimary:))]
        fn on_enroll_primary(&self, _sender: Option<&AnyObject>) {
            let (node_name, servers_raw, raw_cert_edit) = ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    (
                        w.node_edit.stringValue().to_string(),
                        w.servers_edit.stringValue().to_string(),
                        w.cert_edit.stringValue().to_string(),
                    )
                } else {
                    (String::new(), String::new(), String::new())
                }
            });

            let servers = parse_servers_input(&servers_raw);
            if node_name.trim().is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "Workstation Name is required",
                    "Please enter a workstation identifier (e.g. 'bandura').",
                );
                return;
            }
            if servers.is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "At least one Coordinator Domain or URL is required",
                    "Please enter your coordinator domain (e.g. 'sshcast.net') or URL (e.g. 'https://c1.sshcast.net').",
                );
                return;
            }

            if format_root_key_allowlist().is_none() {
                if let Err(e) = run_keygen(None, false) {
                    show_tray_error_dialog(
                        "Keygen Failed",
                        "Failed to create user_key.toml",
                        &format!("{e:#}"),
                    );
                    return;
                }
                if let Some(pubkey) = format_root_key_allowlist() {
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.root_key_edit.setStringValue(&NSString::from_str(&pubkey));
                        }
                    });
                }
            }

            let cfg_path = get_tray_context()
                .and_then(|c| c.config_path.clone())
                .or_else(|| default_client_config_path().ok());

            if let Some(cert_tok) = raw_cert_edit
                .split_whitespace()
                .find(|w| w.starts_with(USER_CERT_PREFIX))
            {
                if let Err(e) = import_user_cert(cert_tok, None, cfg_path.as_deref()) {
                    show_tray_error_dialog(
                        "Certificate Import Failed",
                        "Failed to import pasted sc_cert_ operator certificate",
                        &format!("{e:#}"),
                    );
                    return;
                }
                if let Some(status) = format_user_cert_status(cfg_path.as_deref()) {
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.cert_edit.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
            }

            if let Some(ref p) = cfg_path {
                if p.exists()
                    && !confirm_overwrite_dialog(
                        "Overwrite Existing Workstation Config?",
                        "A client.toml file already exists for this workstation.",
                        &format!(
                            "Do you want to overwrite {} and re-enroll as '{}'?",
                            p.display(),
                            node_name.trim()
                        ),
                    )
                {
                    return;
                }
            }

            let res = (|| -> anyhow::Result<std::path::PathBuf> {
                let user_sk = load_user_signing_key(None)?;
                let bundle = mint_enrollment_bundle(
                    &user_sk,
                    node_name.trim(),
                    NodeRole::Client,
                    servers,
                    0,
                )?;
                write_client_config_from_bundle(&bundle, cfg_path.as_deref(), true)
            })();

            match res {
                Ok(_path) => {
                    reload_tray_configuration();
                    let msg = format!(
                        "Enrolled '{}' and saved client.toml — connecting now!",
                        node_name.trim()
                    );
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.footer_status.setStringValue(&NSString::from_str(&msg));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Enrollment Failed",
                        "Failed to enroll workstation",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onPasteBundle:))]
        fn on_paste_bundle(&self, _sender: Option<&AnyObject>) {
            if let Some(clip) = paste_from_clipboard() {
                let token = clip
                    .split_whitespace()
                    .find(|w| {
                        w.starts_with(BUNDLE_PREFIX_V2)
                            || w.starts_with(BUNDLE_PREFIX)
                            || w.starts_with(USER_KEY_TOKEN_PREFIX_V2)
                            || w.starts_with(USER_KEY_TOKEN_PREFIX)
                            || w.starts_with(USER_CERT_PREFIX)
                    })
                    .unwrap_or(clip.trim());
                ENROLL_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        w.bundle_edit.setStringValue(&NSString::from_str(token));
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Pasted token from clipboard.",
                        ));
                    }
                });
            }
        }

        #[unsafe(method(onInitBundle:))]
        fn on_init_bundle(&self, _sender: Option<&AnyObject>) {
            let raw_input = ENROLL_WINDOW.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|w| w.bundle_edit.stringValue().to_string())
                    .unwrap_or_default()
            });
            let token = raw_input
                .split_whitespace()
                .find(|w| {
                    w.starts_with(BUNDLE_PREFIX_V2)
                        || w.starts_with(BUNDLE_PREFIX)
                        || w.starts_with(USER_KEY_TOKEN_PREFIX_V2)
                        || w.starts_with(USER_KEY_TOKEN_PREFIX)
                        || w.starts_with(USER_CERT_PREFIX)
                })
                .unwrap_or(raw_input.trim());
            if token.is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "Enrollment Bundle is empty",
                    "Please paste an sc2_/sc1_ client enrollment bundle (or scu2_/scu1_ root key / sc_cert_ certificate) first.",
                );
                return;
            }

            let cfg_path = get_tray_context()
                .and_then(|c| c.config_path.clone())
                .or_else(|| default_client_config_path().ok());

            if token.starts_with(USER_CERT_PREFIX) {
                match import_user_cert(token, None, cfg_path.as_deref()) {
                    Ok((_, updated_cfg, cert)) => {
                        if updated_cfg.is_some() {
                            reload_tray_configuration();
                        }
                        let status = format_user_cert_status(cfg_path.as_deref());
                        let msg = format!("Imported operator certificate for {}!", cert.user_id);
                        ENROLL_WINDOW.with(|cell| {
                            if let Some(ref w) = *cell.borrow() {
                                if let Some(ref s) = status {
                                    w.cert_edit.setStringValue(&NSString::from_str(s));
                                }
                                w.footer_status.setStringValue(&NSString::from_str(&msg));
                            }
                        });
                    }
                    Err(e) => {
                        show_tray_error_dialog(
                            "Certificate Import Failed",
                            "Failed to import sc_cert_ operator certificate",
                            &format!("{e:#}"),
                        );
                    }
                }
                return;
            }

            if token.starts_with(USER_KEY_TOKEN_PREFIX_V2)
                || token.starts_with(USER_KEY_TOKEN_PREFIX)
            {
                match import_user_root_key(token, None, cfg_path.as_deref(), true) {
                    Ok(out) => {
                        let status = format_user_cert_status(cfg_path.as_deref());
                        let msg = format!(
                            "Imported user root key (User ID: {})!",
                            out.user_id
                        );
                        ENROLL_WINDOW.with(|cell| {
                            if let Some(ref w) = *cell.borrow() {
                                w.root_key_edit
                                    .setStringValue(&NSString::from_str(&out.user_pubkey_token));
                                if let Some(ref s) = status {
                                    w.cert_edit.setStringValue(&NSString::from_str(s));
                                }
                                w.footer_status.setStringValue(&NSString::from_str(&msg));
                            }
                        });
                    }
                    Err(e) => {
                        show_tray_error_dialog(
                            "Root Key Import Failed",
                            "Failed to import user root key",
                            &format!("{e:#}"),
                        );
                    }
                }
                return;
            }

            let (decoded, maybe_root_key) = match decode_enrollment_bundle_token(token) {
                Ok(pair) => pair,
                Err(e) => {
                    show_tray_error_dialog(
                        "Invalid Bundle",
                        "Failed to decode enrollment bundle",
                        &format!("{e:#}"),
                    );
                    return;
                }
            };

            if let Some(ref p) = cfg_path {
                if p.exists()
                    && !confirm_overwrite_dialog(
                        "Overwrite Existing Workstation Config?",
                        "A client.toml file already exists for this workstation.",
                        &format!(
                            "Overwrite {} with bundle for workstation '{}'?",
                            p.display(),
                            decoded.grant.node_id
                        ),
                    )
                {
                    return;
                }
            }

            match write_client_config_and_optional_root_key(
                &decoded,
                maybe_root_key.as_ref(),
                cfg_path.as_deref(),
                None,
                true,
            ) {
                Ok((_cfg_path, maybe_key_path)) => {
                    reload_tray_configuration();
                    let msg = if maybe_key_path.is_some() {
                        format!(
                            "Initialized workstation '{}' (with root key) — connecting now!",
                            decoded.grant.node_id
                        )
                    } else {
                        format!(
                            "Initialized workstation '{}' — connecting now!",
                            decoded.grant.node_id
                        )
                    };
                    let pubkey = format_root_key_allowlist();
                    let status = format_user_cert_status(cfg_path.as_deref());
                    ENROLL_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            if let Some(ref pk) = pubkey {
                                w.root_key_edit.setStringValue(&NSString::from_str(pk));
                            }
                            if let Some(ref s) = status {
                                w.cert_edit.setStringValue(&NSString::from_str(s));
                            }
                            w.footer_status.setStringValue(&NSString::from_str(&msg));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Initialization Failed",
                        "Failed to write client.toml from bundle",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onClose:))]
        fn on_close(&self, _sender: Option<&AnyObject>) {
            ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.window.close();
                }
            });
        }
    }
);

impl EnrollWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

pub fn show_enroll_window() {
    run_on_main_async(|mtm| {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let maybe_ctx = get_tray_context();
        let cfg_path = maybe_ctx
            .as_ref()
            .and_then(|c| c.config_path.clone())
            .or_else(|| default_client_config_path().ok());

        let already_created = ENROLL_WINDOW.with(|cell| {
            if let Some(ref w) = *cell.borrow() {
                if let Some(pubkey) = format_root_key_allowlist() {
                    w.root_key_edit.setStringValue(&NSString::from_str(&pubkey));
                }
                if let Some(status) = format_user_cert_status(cfg_path.as_deref()) {
                    w.cert_edit.setStringValue(&NSString::from_str(&status));
                }
                w.window.makeKeyAndOrderFront(None);
                true
            } else {
                false
            }
        });
        if already_created {
            return;
        }

        let win_w: CGFloat = 640.0;
        let win_h: CGFloat = 600.0;
        let window = create_centered_window(
            mtm,
            "Sshcast — Initialize / Enroll Workstation",
            win_w,
            win_h,
        );
        let content_view = window.contentView().expect("window has contentView");
        let handler = EnrollWindowHandler::new(mtm);

        add_window_chrome(
            mtm,
            &content_view,
            win_w,
            win_h,
            "Initialize or Enroll This Workstation",
            &[56.0, 360.0],
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "1. Enroll Primary Workstation Using Local Root Key",
            24.0,
            68.0,
            592.0,
            22.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "User Root Public Key (sc_pub_...):",
            24.0,
            94.0,
            400.0,
            18.0,
        );

        let root_str = format_root_key_allowlist().unwrap_or_else(|| {
            "No user_key.toml yet — click 'Generate Key' or 'Enroll' below".to_string()
        });
        let root_key_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &root_str,
            "",
            true,
            true,
            24.0,
            115.0,
            376.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Generate Key",
            &handler,
            sel!(onKeygen:),
            false,
            408.0,
            113.0,
            102.0,
            28.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Copy Public Key",
            &handler,
            sel!(onCopyPubkey:),
            false,
            514.0,
            113.0,
            102.0,
            28.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Operator Signed Certificate (sc_cert_...):",
            24.0,
            150.0,
            400.0,
            18.0,
        );
        let cert_initial =
            format_user_cert_status(cfg_path.as_deref()).unwrap_or_default();
        let cert_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &cert_initial,
            "Paste sc_cert_... token from Operator Console",
            false,
            true,
            24.0,
            171.0,
            376.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Paste Cert",
            &handler,
            sel!(onPasteCert:),
            false,
            408.0,
            169.0,
            102.0,
            28.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Import Cert",
            &handler,
            sel!(onImportCert:),
            false,
            514.0,
            169.0,
            102.0,
            28.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Workstation Name:",
            24.0,
            208.0,
            190.0,
            18.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Coordinator Domain or URL(s) (comma-separated):",
            228.0,
            208.0,
            388.0,
            18.0,
        );

        let node_default = default_workstation_node_name(maybe_ctx.as_deref());
        let node_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &node_default,
            "e.g. bandura",
            false,
            false,
            24.0,
            229.0,
            192.0,
            24.0,
        );

        let servers_default = default_servers_csv(maybe_ctx.as_deref());
        let servers_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &servers_default,
            "sshcast.net or https://sshcast.example.com",
            false,
            true,
            228.0,
            229.0,
            388.0,
            24.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Sign in with GitHub",
            "Open browser OAuth to get an auto-renewing cert & enroll",
            &handler,
            sel!(onGithubLogin:),
            true,
            24.0,
            268.0,
            288.0,
            58.0,
        );
        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Enroll This Workstation",
            "Mint grant with local root key & save client.toml",
            &handler,
            sel!(onEnrollPrimary:),
            false,
            328.0,
            268.0,
            288.0,
            58.0,
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "2. Or Initialize Secondary Workstation from an Enrollment Bundle",
            24.0,
            372.0,
            592.0,
            22.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Client Enrollment Bundle Token (sc1_<base64>):",
            24.0,
            398.0,
            400.0,
            18.0,
        );
        let bundle_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "Paste sc1_... client bundle token here",
            false,
            true,
            24.0,
            419.0,
            460.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Paste Clipboard",
            &handler,
            sel!(onPasteBundle:),
            false,
            492.0,
            417.0,
            124.0,
            28.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Initialize Workstation from Bundle",
            "Verify the pasted sc1_ token, write ~/.config/sshcast/client.toml, and connect immediately",
            &handler,
            sel!(onInitBundle:),
            false,
            24.0,
            458.0,
            592.0,
            58.0,
        );

        let footer_status = add_label(
            mtm,
            &content_view,
            win_h,
            "Ready.",
            24.0,
            564.0,
            470.0,
            20.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Close",
            &handler,
            sel!(onClose:),
            false,
            516.0,
            558.0,
            100.0,
            28.0,
        );

        window.makeKeyAndOrderFront(None);

        ENROLL_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(EnrollWindowWidgets {
                window,
                root_key_edit,
                cert_edit,
                node_edit,
                servers_edit,
                bundle_edit,
                footer_status,
                _handler: handler,
            });
        });
    });
}

// ============================================================================
// 2. GENERATE ENROLLMENT BUNDLE WINDOW (640 x 560)
// ============================================================================

struct BundleWindowWidgets {
    window: Retained<NSWindow>,
    root_pubkey_edit: Retained<NSTextField>,
    root_key_action_btn: Retained<NSButton>,
    radio_relay: Retained<NSButton>,
    radio_client: Retained<NSButton>,
    node_edit: Retained<NSTextField>,
    servers_edit: Retained<NSTextField>,
    expires_edit: Retained<NSTextField>,
    token_out_edit: Retained<NSTextField>,
    cmd_out_edit: Retained<NSTextField>,
    footer_status: Retained<NSTextField>,
    _handler: Retained<BundleWindowHandler>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastBundleWindowHandler"]
    #[ivars = EmptyIvars]
    struct BundleWindowHandler;

    unsafe impl NSObjectProtocol for BundleWindowHandler {}

    impl BundleWindowHandler {
        #[unsafe(method(onSelectRelay:))]
        fn on_select_relay(&self, _sender: Option<&AnyObject>) {
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.radio_relay.setState(NSControlStateValueOn);
                    w.radio_client.setState(NSControlStateValueOff);
                }
            });
        }

        #[unsafe(method(onSelectClient:))]
        fn on_select_client(&self, _sender: Option<&AnyObject>) {
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.radio_relay.setState(NSControlStateValueOff);
                    w.radio_client.setState(NSControlStateValueOn);
                }
            });
        }

        #[unsafe(method(onCopyPubkey:))]
        fn on_copy_pubkey(&self, _sender: Option<&AnyObject>) {
            let msg = if let Some(pubkey) = format_root_key_allowlist() {
                if copy_to_clipboard(&pubkey) {
                    "Copied sc_pub_... public key to clipboard!"
                } else {
                    "Failed to copy to clipboard."
                }
            } else {
                "Import or generate a root key first before copying."
            };
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.footer_status.setStringValue(&NSString::from_str(msg));
                }
            });
        }

        #[unsafe(method(onImportCert:))]
        fn on_import_cert(&self, _sender: Option<&AnyObject>) {
            let Some(clip) = paste_from_clipboard() else {
                show_tray_error_dialog(
                    "Clipboard Empty",
                    "No sc_cert_ operator certificate token found on clipboard",
                    "Sign your sc_pub_... key in the Operator Console, copy the sc_cert_... token to clipboard, and click 'Import Cert'.",
                );
                return;
            };
            let token = clip
                .split_whitespace()
                .find(|w| w.starts_with(USER_CERT_PREFIX))
                .unwrap_or(clip.trim());
            let cfg_path = get_tray_context()
                .and_then(|c| c.config_path.clone())
                .or_else(|| default_client_config_path().ok());
            match import_user_cert(token, None, cfg_path.as_deref()) {
                Ok((_, updated_cfg, cert)) => {
                    if updated_cfg.is_some() {
                        reload_tray_configuration();
                    }
                    let msg = format!("Imported operator certificate for {}!", cert.user_id);
                    BUNDLE_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.footer_status.setStringValue(&NSString::from_str(&msg));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Certificate Import Failed",
                        "Failed to import sc_cert_ operator certificate from clipboard",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onRootKeyAction:))]
        fn on_root_key_action(&self, _sender: Option<&AnyObject>) {
            if format_root_key_allowlist().is_some() {
                match export_user_root_key(None) {
                    Ok(tok) => {
                        let msg = if copy_secret_to_clipboard(&tok) {
                            "Copied user root key to clipboard (paste on secondary workstation)!"
                        } else {
                            "Failed to copy root key to clipboard."
                        };
                        BUNDLE_WINDOW.with(|cell| {
                            if let Some(ref w) = *cell.borrow() {
                                w.footer_status.setStringValue(&NSString::from_str(msg));
                            }
                        });
                    }
                    Err(e) => {
                        show_tray_error_dialog(
                            "Export Failed",
                            "Failed to export user root key",
                            &format!("{e:#}"),
                        );
                    }
                }
            } else {
                let Some(clip) = paste_from_clipboard() else {
                    show_tray_error_dialog(
                        "Clipboard Empty",
                        "No scu2_/scu1_ root key token found on clipboard",
                        "On your primary workstation, open 'Generate Enrollment Bundle' and click 'Copy Root Key', then click 'Paste Root Key' here.",
                    );
                    return;
                };
                let cfg_path = get_tray_context()
                    .and_then(|c| c.config_path.clone())
                    .or_else(|| default_client_config_path().ok());
                match import_user_root_key(&clip, None, cfg_path.as_deref(), true) {
                    Ok(out) => {
                        let msg = format!(
                            "Imported root key (User ID: {}) and saved user_key.toml!",
                            out.user_id
                        );
                        BUNDLE_WINDOW.with(|cell| {
                            if let Some(ref w) = *cell.borrow() {
                                w.root_pubkey_edit
                                    .setStringValue(&NSString::from_str(&out.user_pubkey_token));
                                w.root_key_action_btn
                                    .setTitle(&NSString::from_str("Copy Root Key"));
                                w.footer_status.setStringValue(&NSString::from_str(&msg));
                            }
                        });
                    }
                    Err(e) => {
                        show_tray_error_dialog(
                            "Import Root Key Failed",
                            "Failed to import user root key from clipboard",
                            &format!("{e:#}"),
                        );
                    }
                }
            }
        }

        #[unsafe(method(onGenerate:))]
        fn on_generate(&self, _sender: Option<&AnyObject>) {
            let (node_name, servers_raw, expires_str, is_relay) = BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    (
                        w.node_edit.stringValue().to_string(),
                        w.servers_edit.stringValue().to_string(),
                        w.expires_edit.stringValue().to_string(),
                        w.radio_relay.state() == NSControlStateValueOn,
                    )
                } else {
                    (String::new(), String::new(), String::new(), true)
                }
            });

            let servers = parse_servers_input(&servers_raw);
            if node_name.trim().is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "Target Hostname / Node ID is required",
                    "Enter the relay hostname (e.g. 'server-x.infra.local') or workstation name.",
                );
                return;
            }
            if servers.is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "At least one Coordinator URL is required",
                    "Enter at least one coordinator domain or URL (e.g. 'sshcast.net' or 'https://c1.sshcast.net').",
                );
                return;
            }
            let expires_days: u64 = match expires_str.trim().parse() {
                Ok(v) => v,
                Err(_) => {
                    show_tray_error_dialog(
                        "Validation Error",
                        "Invalid Expiration Days",
                        "Expiration days must be a non-negative integer (0 = never expires).",
                    );
                    return;
                }
            };

            if format_root_key_allowlist().is_none() {
                show_tray_error_dialog(
                    "User Root Key Required",
                    "No user_key.toml found on this workstation",
                    "On your primary workstation, open 'Generate Enrollment Bundle' and click 'Copy Root Key', then click 'Paste Root Key' above on this workstation.",
                );
                return;
            }

            let role = if is_relay {
                NodeRole::Relay
            } else {
                NodeRole::Client
            };

            let res = (|| -> anyhow::Result<String> {
                let user_sk = load_user_signing_key(None)?;
                let bundle = mint_enrollment_bundle(
                    &user_sk,
                    node_name.trim(),
                    role,
                    servers,
                    expires_days,
                )?;
                let include_rk = if is_relay { None } else { Some(&user_sk) };
                encode_enrollment_bundle_token(&bundle, include_rk)
            })();

            match res {
                Ok(token) => {
                    let cli_cmd = if is_relay {
                        format!("sshcast-relay init --bundle {token}")
                    } else {
                        format!("sshcast-client init --bundle {token}")
                    };
                    let _ = copy_secret_to_clipboard(&cli_cmd);
                    let status = format!(
                        "Minted bundle for '{}' & copied CLI command to clipboard!",
                        node_name.trim()
                    );
                    BUNDLE_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.token_out_edit.setStringValue(&NSString::from_str(&token));
                            w.cmd_out_edit.setStringValue(&NSString::from_str(&cli_cmd));
                            w.footer_status.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Bundle Generation Failed",
                        "Failed to mint enrollment bundle",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onCopyToken:))]
        fn on_copy_token(&self, _sender: Option<&AnyObject>) {
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    let tok = w.token_out_edit.stringValue().to_string();
                    if !tok.is_empty() && copy_secret_to_clipboard(&tok) {
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Copied sc2_ bundle token to clipboard!",
                        ));
                    }
                }
            });
        }

        #[unsafe(method(onCopyCmd:))]
        fn on_copy_cmd(&self, _sender: Option<&AnyObject>) {
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    let cmd = w.cmd_out_edit.stringValue().to_string();
                    if !cmd.is_empty() && copy_secret_to_clipboard(&cmd) {
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Copied CLI command to clipboard!",
                        ));
                    }
                }
            });
        }

        #[unsafe(method(onClose:))]
        fn on_close(&self, _sender: Option<&AnyObject>) {
            BUNDLE_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.window.close();
                }
            });
        }
    }
);

impl BundleWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

pub fn show_bundle_generator_window() {
    let is_enrolled = get_tray_context()
        .and_then(|c| c.current_config())
        .is_some();
    if !is_enrolled {
        show_enroll_window();
        return;
    }

    run_on_main_async(|mtm| {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let already_created = BUNDLE_WINDOW.with(|cell| {
            if let Some(ref w) = *cell.borrow() {
                if let Some(allow) = format_root_key_allowlist() {
                    w.root_pubkey_edit
                        .setStringValue(&NSString::from_str(&allow));
                    w.root_key_action_btn
                        .setTitle(&NSString::from_str("Copy Root Key"));
                } else {
                    w.root_key_action_btn
                        .setTitle(&NSString::from_str("Paste Root Key"));
                }
                w.window.makeKeyAndOrderFront(None);
                true
            } else {
                false
            }
        });
        if already_created {
            return;
        }

        let win_w: CGFloat = 640.0;
        let win_h: CGFloat = 560.0;
        let window = create_centered_window(
            mtm,
            "Sshcast — Generate Enrollment Bundle",
            win_w,
            win_h,
        );
        let content_view = window.contentView().expect("window has contentView");
        let handler = BundleWindowHandler::new(mtm);
        let maybe_ctx = get_tray_context();

        add_window_chrome(
            mtm,
            &content_view,
            win_w,
            win_h,
            "Generate Signed Enrollment Bundle",
            &[56.0, 146.0, 368.0],
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "User Root Public Key & Operator Certificate:",
            24.0,
            68.0,
            464.0,
            20.0,
        );
        let has_root_key = format_root_key_allowlist().is_some();
        let root_str = format_root_key_allowlist().unwrap_or_else(|| {
            "No user_key.toml found — click 'Paste Root Key' to import scu1_ key".to_string()
        });
        let root_pubkey_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &root_str,
            "",
            true,
            true,
            24.0,
            95.0,
            270.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Copy Public Key",
            &handler,
            sel!(onCopyPubkey:),
            false,
            302.0,
            93.0,
            100.0,
            28.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Import Cert",
            &handler,
            sel!(onImportCert:),
            false,
            408.0,
            93.0,
            100.0,
            28.0,
        );
        let root_action_label = if has_root_key {
            "Copy Root Key"
        } else {
            "Paste Root Key"
        };
        let root_key_action_btn = add_push_button(
            mtm,
            &content_view,
            win_h,
            root_action_label,
            &handler,
            sel!(onRootKeyAction:),
            false,
            514.0,
            93.0,
            102.0,
            28.0,
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Target Node & Coordinator Configuration",
            24.0,
            158.0,
            592.0,
            22.0,
        );

        let radio_relay = unsafe {
            NSButton::radioButtonWithTitle_target_action(
                &NSString::from_str("Remote Linux Server Relay (sshcast-relay)"),
                Some(&handler),
                Some(sel!(onSelectRelay:)),
                mtm,
            )
        };
        radio_relay.setFrame(top_cgrect(win_h, 24.0, 186.0, 290.0, 22.0));
        radio_relay.setState(NSControlStateValueOn);
        content_view.addSubview(&radio_relay);

        let radio_client = unsafe {
            NSButton::radioButtonWithTitle_target_action(
                &NSString::from_str("Secondary Workstation (sshcast-client)"),
                Some(&handler),
                Some(sel!(onSelectClient:)),
                mtm,
            )
        };
        radio_client.setFrame(top_cgrect(win_h, 326.0, 186.0, 290.0, 22.0));
        radio_client.setState(NSControlStateValueOff);
        content_view.addSubview(&radio_client);

        add_label(
            mtm,
            &content_view,
            win_h,
            "Target Hostname / Node ID:",
            24.0,
            218.0,
            190.0,
            18.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Coordinator URL(s):",
            226.0,
            218.0,
            274.0,
            18.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Expires (days):",
            512.0,
            218.0,
            104.0,
            18.0,
        );

        let node_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "e.g. server-x.infra.local",
            false,
            false,
            24.0,
            239.0,
            190.0,
            24.0,
        );
        let servers_default = default_servers_csv(maybe_ctx.as_deref());
        let servers_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            &servers_default,
            "https://sshcast.example.com",
            false,
            true,
            226.0,
            239.0,
            274.0,
            24.0,
        );
        let expires_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "0",
            "0 = never",
            false,
            false,
            512.0,
            239.0,
            104.0,
            24.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Generate Signed Enrollment Bundle",
            "Sign a NodeGrant with your root key and copy the ready-to-run init command to clipboard",
            &handler,
            sel!(onGenerate:),
            true,
            24.0,
            280.0,
            592.0,
            58.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Generated Bundle Token (sc1_...):",
            24.0,
            380.0,
            400.0,
            18.0,
        );
        let token_out_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "",
            true,
            true,
            24.0,
            401.0,
            460.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Copy Token",
            &handler,
            sel!(onCopyToken:),
            false,
            492.0,
            399.0,
            124.0,
            28.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Ready-to-Run CLI Command:",
            24.0,
            436.0,
            400.0,
            18.0,
        );
        let cmd_out_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "",
            true,
            true,
            24.0,
            457.0,
            460.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Copy Command",
            &handler,
            sel!(onCopyCmd:),
            false,
            492.0,
            455.0,
            124.0,
            28.0,
        );

        let footer_status = add_label(
            mtm,
            &content_view,
            win_h,
            "Enter target hostname and click 'Generate Signed Enrollment Bundle'.",
            24.0,
            524.0,
            470.0,
            20.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Close",
            &handler,
            sel!(onClose:),
            false,
            516.0,
            518.0,
            100.0,
            28.0,
        );

        window.makeKeyAndOrderFront(None);

        BUNDLE_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(BundleWindowWidgets {
                window,
                root_pubkey_edit,
                root_key_action_btn,
                radio_relay,
                radio_client,
                node_edit,
                servers_edit,
                expires_edit,
                token_out_edit,
                cmd_out_edit,
                footer_status,
                _handler: handler,
            });
        });
    });
}

// ============================================================================
// 3. MANAGE COORDINATOR BACKENDS WINDOW (560 x 420)
// ============================================================================

struct BackendsWindowWidgets {
    window: Retained<NSWindow>,
    servers: Vec<String>,
    servers_display: Retained<NSTextField>,
    server_popup: Retained<NSPopUpButton>,
    add_edit: Retained<NSTextField>,
    footer_status: Retained<NSTextField>,
    _handler: Retained<BackendsWindowHandler>,
}

impl BackendsWindowWidgets {
    fn sync_ui(&self) {
        self.server_popup.removeAllItems();
        for srv in &self.servers {
            self.server_popup.addItemWithTitle(&NSString::from_str(srv));
        }
        let summary = if self.servers.is_empty() {
            "(No coordinator servers in list)".to_string()
        } else {
            self.servers
                .iter()
                .enumerate()
                .map(|(i, s)| format!("  {}. {}", i + 1, s))
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.servers_display
            .setStringValue(&NSString::from_str(&summary));
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastBackendsWindowHandler"]
    #[ivars = EmptyIvars]
    struct BackendsWindowHandler;

    unsafe impl NSObjectProtocol for BackendsWindowHandler {}

    impl BackendsWindowHandler {
        #[unsafe(method(onAddServer:))]
        fn on_add_server(&self, _sender: Option<&AnyObject>) {
            BACKENDS_WINDOW.with(|cell| {
                if let Some(ref mut w) = *cell.borrow_mut() {
                    let raw = w.add_edit.stringValue().to_string();
                    let trimmed = raw.trim();
                    if !is_valid_coordinator_entry(trimmed) {
                        show_tray_error_dialog(
                            "Invalid Coordinator Entry",
                            "Enter a domain name (_sshcast DNS TXT) or an http(s):// URL",
                            "Example: sshcast.net or https://c1.sshcast.net",
                        );
                        return;
                    }
                    if w.servers.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
                        w.footer_status.setStringValue(&NSString::from_str(
                            "That coordinator entry is already in the list.",
                        ));
                        return;
                    }
                    w.servers.push(trimmed.to_string());
                    w.sync_ui();
                    let last_idx = (w.servers.len() as isize) - 1;
                    if last_idx >= 0 {
                        w.server_popup.selectItemAtIndex(last_idx);
                    }
                    w.add_edit.setStringValue(&NSString::from_str(""));
                    w.footer_status.setStringValue(&NSString::from_str(&format!(
                        "Added '{trimmed}'. Click Save Backends to apply."
                    )));
                }
            });
        }

        #[unsafe(method(onRemoveServer:))]
        fn on_remove_server(&self, _sender: Option<&AnyObject>) {
            BACKENDS_WINDOW.with(|cell| {
                if let Some(ref mut w) = *cell.borrow_mut() {
                    let sel_idx = w.server_popup.indexOfSelectedItem();
                    if sel_idx >= 0 && (sel_idx as usize) < w.servers.len() {
                        w.servers.remove(sel_idx as usize);
                        w.sync_ui();
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Removed selected server. Click Save Backends to apply.",
                        ));
                    }
                }
            });
        }

        #[unsafe(method(onSaveBackends:))]
        fn on_save_backends(&self, _sender: Option<&AnyObject>) {
            let servers = BACKENDS_WINDOW.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|w| w.servers.clone())
                    .unwrap_or_default()
            });
            if servers.is_empty() {
                show_tray_error_dialog(
                    "Validation Error",
                    "At least one Coordinator Server URL is required",
                    "Please add at least one coordinator server before saving.",
                );
                return;
            }
            let cfg_path = get_tray_context().and_then(|c| c.config_path.clone());
            match ClientConfigFile::load(cfg_path.as_deref()) {
                Ok((_, mut cfg_file)) => {
                    cfg_file.servers = servers.clone();
                    match cfg_file.save(cfg_path.as_deref()) {
                        Ok(_saved_path) => {
                            reload_tray_configuration();
                            let msg = format!(
                                "Saved {} server(s) to client.toml & reconnecting!",
                                servers.len()
                            );
                            BACKENDS_WINDOW.with(|cell| {
                                if let Some(ref mut w) = *cell.borrow_mut() {
                                    w.servers = servers;
                                    w.sync_ui();
                                    w.footer_status.setStringValue(&NSString::from_str(&msg));
                                }
                            });
                        }
                        Err(e) => {
                            show_tray_error_dialog(
                                "Save Failed",
                                "Failed to save client.toml",
                                &format!("{e:#}"),
                            );
                        }
                    }
                }
                Err(_) => {
                    show_tray_error_dialog(
                        "Workstation Not Enrolled Yet",
                        "client.toml does not exist yet",
                        "Please enroll or initialize this workstation first via 'Initialize / Enroll Workstation...'.",
                    );
                }
            }
        }

        #[unsafe(method(onClose:))]
        fn on_close(&self, _sender: Option<&AnyObject>) {
            BACKENDS_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.window.close();
                }
            });
        }
    }
);

impl BackendsWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

pub fn show_backends_window() {
    let is_enrolled = get_tray_context()
        .and_then(|c| c.current_config())
        .is_some();
    if !is_enrolled {
        show_enroll_window();
        return;
    }

    run_on_main_async(|mtm| {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let initial_servers = get_tray_context()
            .and_then(|c| c.current_config())
            .map(|cfg| cfg.servers)
            .unwrap_or_default();

        let already_created = BACKENDS_WINDOW.with(|cell| {
            if let Some(ref mut w) = *cell.borrow_mut() {
                w.servers = initial_servers.clone();
                w.sync_ui();
                w.window.makeKeyAndOrderFront(None);
                true
            } else {
                false
            }
        });
        if already_created {
            return;
        }

        let win_w: CGFloat = 560.0;
        let win_h: CGFloat = 420.0;
        let window = create_centered_window(
            mtm,
            "Sshcast — Manage Coordinator Backends",
            win_w,
            win_h,
        );
        let content_view = window.contentView().expect("window has contentView");
        let handler = BackendsWindowHandler::new(mtm);

        add_window_chrome(
            mtm,
            &content_view,
            win_w,
            win_h,
            "Coordinator Backend Servers",
            &[56.0],
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Active Coordinator gRPC URLs (Workstation connects to all concurrently):",
            24.0,
            68.0,
            512.0,
            18.0,
        );

        let servers_display = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "",
            true,
            true,
            24.0,
            90.0,
            512.0,
            88.0,
        );

        let server_popup = NSPopUpButton::initWithFrame_pullsDown(
            mtm.alloc(),
            top_rect(win_h, 24.0, 186.0, 380.0, 28.0),
            false,
        );
        content_view.addSubview(&server_popup);

        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Remove Selected",
            &handler,
            sel!(onRemoveServer:),
            false,
            412.0,
            186.0,
            124.0,
            28.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Add Coordinator Domain (_sshcast TXT) or Server URL (https://):",
            24.0,
            224.0,
            512.0,
            18.0,
        );
        let add_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "sshcast.net or https://sshcast.example.com",
            false,
            true,
            24.0,
            245.0,
            380.0,
            24.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Add Server",
            &handler,
            sel!(onAddServer:),
            false,
            412.0,
            243.0,
            124.0,
            28.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Save Backends & Reconnect Now",
            "Write updated coordinator URLs to client.toml and immediately reconnect active streams",
            &handler,
            sel!(onSaveBackends:),
            true,
            24.0,
            288.0,
            512.0,
            58.0,
        );

        let footer_status = add_label(
            mtm,
            &content_view,
            win_h,
            "Add or remove coordinator URLs, then click Save.",
            24.0,
            384.0,
            396.0,
            20.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Close",
            &handler,
            sel!(onClose:),
            false,
            436.0,
            378.0,
            100.0,
            28.0,
        );

        let widgets = BackendsWindowWidgets {
            window,
            servers: initial_servers,
            servers_display,
            server_popup,
            add_edit,
            footer_status,
            _handler: handler,
        };
        widgets.sync_ui();
        widgets.window.makeKeyAndOrderFront(None);

        BACKENDS_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(widgets);
        });
    });
}

// ============================================================================
// 4. MANAGE SSH KEYS WINDOW (620 x 490)
// ============================================================================

struct SshKeysWindowWidgets {
    window: Retained<NSWindow>,
    items: Vec<crate::local_agent::HeldKeyDisplayItem>,
    keys_display: Retained<NSTextField>,
    key_popup: Retained<NSPopUpButton>,
    radio_hybrid: Retained<NSButton>,
    radio_builtin_only: Retained<NSButton>,
    path_edit: Retained<NSTextField>,
    pass_edit: Retained<NSTextField>,
    footer_status: Retained<NSTextField>,
    _handler: Retained<SshKeysWindowHandler>,
}

impl SshKeysWindowWidgets {
    fn refresh_from_agent(&mut self) {
        if let Some(ctx) = get_tray_context() {
            let disable_os = ctx.local_agent.is_os_agent_disabled();
            self.radio_hybrid.setState(if disable_os {
                NSControlStateValueOff
            } else {
                NSControlStateValueOn
            });
            self.radio_builtin_only.setState(if disable_os {
                NSControlStateValueOn
            } else {
                NSControlStateValueOff
            });
            self.items = ctx.local_agent.query_held_keys_for_ui();
        } else {
            self.items.clear();
        }

        self.key_popup.removeAllItems();
        for item in &self.items {
            self.key_popup
                .addItemWithTitle(&NSString::from_str(&item.display_line));
        }

        let summary = if self.items.is_empty() {
            "(No SSH keys currently loaded in Built-in Agent or available in OS ssh-agent)"
                .to_string()
        } else {
            self.items
                .iter()
                .enumerate()
                .map(|(i, item)| format!("  {}. {}", i + 1, item.display_line))
                .collect::<Vec<_>>()
                .join("\n")
        };
        self.keys_display
            .setStringValue(&NSString::from_str(&summary));
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastSshKeysWindowHandler"]
    #[ivars = EmptyIvars]
    struct SshKeysWindowHandler;

    unsafe impl NSObjectProtocol for SshKeysWindowHandler {}

    impl SshKeysWindowHandler {
        #[unsafe(method(onRefreshKeys:))]
        fn on_refresh_keys(&self, _sender: Option<&AnyObject>) {
            SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref mut w) = *cell.borrow_mut() {
                    w.refresh_from_agent();
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Refreshed built-in and OS ssh-agent key list.",
                    ));
                }
            });
        }

        #[unsafe(method(onSelectHybrid:))]
        fn on_select_hybrid(&self, _sender: Option<&AnyObject>) {
            if let Some(ctx) = get_tray_context() {
                if let Err(e) = ctx
                    .local_agent
                    .ui_set_disable_os_agent(false, ctx.config_path.as_deref())
                {
                    show_tray_error_dialog(
                        "Failed to Save Setting",
                        "Could not update disable_os_agent in client.toml",
                        &format!("{e:#}"),
                    );
                }
                reload_tray_configuration();
            }
            SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref mut w) = *cell.borrow_mut() {
                    w.refresh_from_agent();
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Enabled Hybrid mode (Built-in + OS ssh-agent keys).",
                    ));
                }
            });
        }

        #[unsafe(method(onSelectBuiltinOnly:))]
        fn on_select_builtin_only(&self, _sender: Option<&AnyObject>) {
            if let Some(ctx) = get_tray_context() {
                if let Err(e) = ctx
                    .local_agent
                    .ui_set_disable_os_agent(true, ctx.config_path.as_deref())
                {
                    show_tray_error_dialog(
                        "Failed to Save Setting",
                        "Could not update disable_os_agent in client.toml",
                        &format!("{e:#}"),
                    );
                }
                reload_tray_configuration();
            }
            SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref mut w) = *cell.borrow_mut() {
                    w.refresh_from_agent();
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Enabled Built-in Keys Only mode (OS ssh-agent disabled).",
                    ));
                }
            });
        }

        #[unsafe(method(onRemoveKey:))]
        fn on_remove_key(&self, _sender: Option<&AnyObject>) {
            let selected_item = SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    let idx = w.key_popup.indexOfSelectedItem();
                    if idx >= 0 && (idx as usize) < w.items.len() {
                        Some(w.items[idx as usize].clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            });
            let Some(item) = selected_item else {
                return;
            };
            let Some(ctx) = get_tray_context() else {
                return;
            };
            match ctx
                .local_agent
                .ui_remove_builtin_key(&item, ctx.config_path.as_deref())
            {
                Ok(_) => {
                    reload_tray_configuration();
                    let status = format!(
                        "Removed built-in key {} ({}).",
                        item.fingerprint_sha256, item.comment
                    );
                    SSH_KEYS_WINDOW.with(|cell| {
                        if let Some(ref mut w) = *cell.borrow_mut() {
                            w.refresh_from_agent();
                            w.footer_status.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Cannot Remove Key",
                        "Selected key is managed by the external OS ssh-agent",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onAddKeyFile:))]
        fn on_add_key_file(&self, _sender: Option<&AnyObject>) {
            let (raw_path, passphrase) = SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    (
                        w.path_edit.stringValue().to_string(),
                        w.pass_edit.stringValue().to_string(),
                    )
                } else {
                    (String::new(), String::new())
                }
            });
            let Some(ctx) = get_tray_context() else {
                return;
            };
            match ctx.local_agent.ui_add_key_from_file(
                &raw_path,
                &passphrase,
                ctx.config_path.as_deref(),
            ) {
                Ok(pk) => {
                    reload_tray_configuration();
                    let status = format!(
                        "Loaded built-in key {} ({})!",
                        pk.fingerprint_sha256, pk.comment
                    );
                    SSH_KEYS_WINDOW.with(|cell| {
                        if let Some(ref mut w) = *cell.borrow_mut() {
                            w.pass_edit.setStringValue(&NSString::from_str(""));
                            w.refresh_from_agent();
                            w.footer_status.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Failed to Load SSH Key",
                        "Could not load OpenSSH private key file",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onPasteKeyPem:))]
        fn on_paste_key_pem(&self, _sender: Option<&AnyObject>) {
            let Some(clip_pem) = paste_from_clipboard() else {
                show_tray_error_dialog(
                    "Clipboard Empty",
                    "No text found on the clipboard",
                    "Copy an OpenSSH private key (-----BEGIN OPENSSH PRIVATE KEY-----) to the clipboard first.",
                );
                return;
            };
            let passphrase = SSH_KEYS_WINDOW.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .map(|w| w.pass_edit.stringValue().to_string())
                    .unwrap_or_default()
            });
            let Some(ctx) = get_tray_context() else {
                return;
            };
            match ctx.local_agent.ui_add_key_from_pem(
                &clip_pem,
                &passphrase,
                ctx.config_path.as_deref(),
            ) {
                Ok(pk) => {
                    reload_tray_configuration();
                    let status = format!(
                        "Imported inline SSH key {} ({}) from clipboard!",
                        pk.fingerprint_sha256, pk.comment
                    );
                    SSH_KEYS_WINDOW.with(|cell| {
                        if let Some(ref mut w) = *cell.borrow_mut() {
                            w.pass_edit.setStringValue(&NSString::from_str(""));
                            w.refresh_from_agent();
                            w.footer_status.setStringValue(&NSString::from_str(&status));
                        }
                    });
                }
                Err(e) => {
                    show_tray_error_dialog(
                        "Failed to Import SSH Key",
                        "Clipboard does not contain a valid OpenSSH private key or passphrase is required",
                        &format!("{e:#}"),
                    );
                }
            }
        }

        #[unsafe(method(onClose:))]
        fn on_close(&self, _sender: Option<&AnyObject>) {
            SSH_KEYS_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.window.close();
                }
            });
        }
    }
);

impl SshKeysWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

pub fn show_ssh_keys_window() {
    run_on_main_async(|mtm| {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let already_created = SSH_KEYS_WINDOW.with(|cell| {
            if let Some(ref mut w) = *cell.borrow_mut() {
                w.refresh_from_agent();
                w.window.makeKeyAndOrderFront(None);
                true
            } else {
                false
            }
        });
        if already_created {
            return;
        }

        let win_w: CGFloat = 620.0;
        let win_h: CGFloat = 490.0;
        let window = create_centered_window(mtm, "Sshcast — Manage SSH Keys", win_w, win_h);
        let content_view = window.contentView().expect("window has contentView");
        let handler = SshKeysWindowHandler::new(mtm);

        add_window_chrome(
            mtm,
            &content_view,
            win_w,
            win_h,
            "Manage SSH Agent Keys (Built-in & OS Agent)",
            &[56.0, 260.0],
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Held SSH Keys ([Built-in] in-memory keys & [OS Agent] keys):",
            24.0,
            68.0,
            572.0,
            20.0,
        );

        let keys_display = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "",
            true,
            true,
            24.0,
            92.0,
            572.0,
            84.0,
        );

        let key_popup = NSPopUpButton::initWithFrame_pullsDown(
            mtm.alloc(),
            top_rect(win_h, 24.0, 184.0, 326.0, 28.0),
            false,
        );
        content_view.addSubview(&key_popup);

        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Remove Selected",
            &handler,
            sel!(onRemoveKey:),
            false,
            358.0,
            184.0,
            124.0,
            28.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Refresh List",
            &handler,
            sel!(onRefreshKeys:),
            false,
            488.0,
            184.0,
            108.0,
            28.0,
        );

        let radio_hybrid = unsafe {
            NSButton::radioButtonWithTitle_target_action(
                &NSString::from_str("Hybrid Mode (Built-in + OS ssh-agent)"),
                Some(&handler),
                Some(sel!(onSelectHybrid:)),
                mtm,
            )
        };
        radio_hybrid.setFrame(top_cgrect(win_h, 24.0, 224.0, 280.0, 22.0));
        radio_hybrid.setState(NSControlStateValueOn);
        content_view.addSubview(&radio_hybrid);

        let radio_builtin_only = unsafe {
            NSButton::radioButtonWithTitle_target_action(
                &NSString::from_str("Built-in Keys Only (Disable OS ssh-agent)"),
                Some(&handler),
                Some(sel!(onSelectBuiltinOnly:)),
                mtm,
            )
        };
        radio_builtin_only.setFrame(top_cgrect(win_h, 312.0, 224.0, 284.0, 22.0));
        radio_builtin_only.setState(NSControlStateValueOff);
        content_view.addSubview(&radio_builtin_only);

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Add OpenSSH Private Key to Built-in Agent",
            24.0,
            272.0,
            572.0,
            20.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Private Key File Path (e.g. ~/.ssh/id_ecdsa or ~/.ssh/id_ed25519):",
            24.0,
            298.0,
            356.0,
            18.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Passphrase (if encrypted):",
            392.0,
            298.0,
            204.0,
            18.0,
        );

        let path_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "~/.ssh/id_ed25519",
            "~/.ssh/id_ed25519",
            false,
            true,
            24.0,
            318.0,
            356.0,
            24.0,
        );
        let pass_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "Optional passphrase",
            false,
            false,
            392.0,
            318.0,
            204.0,
            24.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Add Key File to Built-in Agent",
            "Load private key into memory and save path in client.toml",
            &handler,
            sel!(onAddKeyFile:),
            true,
            24.0,
            356.0,
            356.0,
            58.0,
        );

        add_action_card_button(
            mtm,
            &content_view,
            win_h,
            "Paste PEM Key",
            "Import key from clipboard",
            &handler,
            sel!(onPasteKeyPem:),
            false,
            392.0,
            356.0,
            204.0,
            58.0,
        );

        let footer_status = add_label(
            mtm,
            &content_view,
            win_h,
            "Manage built-in SSH private keys or view OS ssh-agent keys.",
            24.0,
            454.0,
            456.0,
            20.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Close",
            &handler,
            sel!(onClose:),
            false,
            496.0,
            448.0,
            100.0,
            28.0,
        );

        let mut widgets = SshKeysWindowWidgets {
            window,
            items: Vec::new(),
            keys_display,
            key_popup,
            radio_hybrid,
            radio_builtin_only,
            path_edit,
            pass_edit,
            footer_status,
            _handler: handler,
        };
        widgets.refresh_from_agent();
        widgets.window.makeKeyAndOrderFront(None);

        SSH_KEYS_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(widgets);
        });
    });
}

// ============================================================================
// 5. DEVICE PAIRING WAIT & RECOVERY UNLOCK WINDOW (580 x 472)
// ============================================================================

struct GithubLoginFlightGuard {
    session_gen: u64,
}

impl Drop for GithubLoginFlightGuard {
    fn drop(&mut self) {
        if LOGIN_SESSION_GEN.load(Ordering::SeqCst) == self.session_gen {
            if let Ok(mut guard) = ACTIVE_PAIRING_TX.lock() {
                *guard = None;
            }
            GITHUB_LOGIN_IN_FLIGHT.store(false, Ordering::SeqCst);
        }
    }
}

fn load_tray_user_key_file(
    config_path: Option<&std::path::Path>,
) -> anyhow::Result<(std::path::PathBuf, UserKeyFile)> {
    if let Some(sibling) = resolve_tray_user_key_path(config_path) {
        if let Ok(loaded) = UserKeyFile::load(Some(&sibling)) {
            return Ok(loaded);
        }
    }
    UserKeyFile::load(None)
}

fn load_tray_user_signing_key(
    config_path: Option<&std::path::Path>,
) -> anyhow::Result<IdentitySigningKey> {
    if let Some(sibling) = resolve_tray_user_key_path(config_path) {
        if let Ok(sk) = load_user_signing_key(Some(&sibling)) {
            return Ok(sk);
        }
    }
    load_user_signing_key(None)
}

fn is_wrong_passphrase_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<VaultDecryptError>(),
            Some(VaultDecryptError::WrongPassphrase)
        )
    })
}

fn apply_login_outcome_to_enroll_window(
    outcome: &LoginOutcome,
    fallback_cfg_path: Option<&std::path::Path>,
) {
    let status = format_user_cert_status(Some(&outcome.config_path))
        .or_else(|| format_user_cert_status(fallback_cfg_path));
    let msg = format!(
        "Signed in via GitHub as '{}' — connecting!",
        outcome.user_id
    );
    ENROLL_WINDOW.with(|cell| {
        if let Some(ref w) = *cell.borrow() {
            w.root_key_edit
                .setStringValue(&NSString::from_str(&outcome.user_pubkey_token));
            if let Some(ref s) = status {
                w.cert_edit.setStringValue(&NSString::from_str(s));
            }
            w.footer_status.setStringValue(&NSString::from_str(&msg));
        }
    });
}

fn set_pairing_status_text(msg: &str) {
    PAIRING_WINDOW.with(|cell| {
        if let Some(ref w) = *cell.borrow() {
            w.footer_status.setStringValue(&NSString::from_str(msg));
        }
    });
}

async fn run_github_enrollment_actor(
    servers: Vec<String>,
    explicit_op: Option<String>,
    node_name: String,
    cfg_path: Option<std::path::PathBuf>,
    session_gen: u64,
) -> anyhow::Result<Option<LoginOutcome>> {
    let key_file = resolve_tray_user_key_path(cfg_path.as_deref());
    let started = start_github_enrollment(
        &servers,
        explicit_op.as_deref(),
        Some(node_name.trim()).filter(|s| !s.is_empty()),
        key_file.as_deref(),
        cfg_path.as_deref(),
        true,
        |_| {},
    )
    .await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut logged_awaiting = false;

    let mut pairing_info = loop {
        if tokio::time::Instant::now() >= deadline {
            let _ = cancel_enrollment_pairing(&started).await;
            anyhow::bail!("timed out waiting for GitHub OAuth enrollment completion");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;

        let step = match poll_enrollment_once(&started).await {
            Ok(s) => s,
            Err(e) if is_terminal_enroll_error(&e) => return Err(e),
            Err(e) => {
                tracing::debug!("Enrollment poll transient error: {e:#}");
                continue;
            }
        };

        match step {
            EnrollPollStep::Pending => {}
            EnrollPollStep::AwaitingApproval => {
                if !logged_awaiting {
                    logged_awaiting = true;
                    run_on_main_async(move |_mtm| {
                        if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                            return;
                        }
                        ENROLL_WINDOW.with(|cell| {
                            if let Some(ref w) = *cell.borrow() {
                                w.footer_status.setStringValue(&NSString::from_str(
                                    "GitHub sign-in completed; waiting for operator approval...",
                                ));
                            }
                        });
                    });
                }
            }
            EnrollPollStep::Approved { cert_token } => {
                let outcome = finalize_new_or_same_key_enrollment(&started, &cert_token)?;
                return Ok(Some(outcome));
            }
            EnrollPollStep::Paired {
                pairing_id,
                existing_user_pubkey,
                envelope,
                ..
            } => {
                let outcome = complete_paired_enrollment(
                    started,
                    &existing_user_pubkey,
                    &pairing_id,
                    &envelope,
                )
                .await?;
                return Ok(Some(outcome));
            }
            EnrollPollStep::PairingRequired(info) => break info,
            EnrollPollStep::Denied(reason) => {
                anyhow::bail!("enrollment rejected ({reason})");
            }
        }
    };

    if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
        let _ = cancel_enrollment_pairing(&started).await;
        return Ok(None);
    }

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<PairingUiAction>();
    if let Ok(mut guard) = ACTIVE_PAIRING_TX.lock() {
        *guard = Some(action_tx);
    }
    let info_clone = pairing_info.clone();
    run_on_main_async(move |_mtm| {
        if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
            return;
        }
        show_pairing_wait_window(info_clone);
    });

    let mut poll_interval = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(2),
        Duration::from_secs(2),
    );
    poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let deadline_sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    loop {
        tokio::select! {
            _ = &mut deadline_sleep => {
                let _ = cancel_enrollment_pairing(&started).await;
                anyhow::bail!("timed out waiting for device pairing approval");
            }
            _ = poll_interval.tick() => {
                let step = match poll_enrollment_once(&started).await {
                    Ok(s) => s,
                    Err(e) if is_terminal_enroll_error(&e) => return Err(e),
                    Err(e) => {
                        tracing::debug!("Pairing poll transient error: {e:#}");
                        continue;
                    }
                };
                match step {
                    EnrollPollStep::Paired {
                        pairing_id,
                        existing_user_pubkey,
                        envelope,
                        ..
                    } => {
                        let outcome = complete_paired_enrollment(
                            started,
                            &existing_user_pubkey,
                            &pairing_id,
                            &envelope,
                        )
                        .await?;
                        return Ok(Some(outcome));
                    }
                    EnrollPollStep::Approved { cert_token } => {
                        let outcome = finalize_new_or_same_key_enrollment(&started, &cert_token)?;
                        return Ok(Some(outcome));
                    }
                    EnrollPollStep::PairingRequired(new_info) => {
                        pairing_info = new_info;
                    }
                    EnrollPollStep::Denied(reason) => {
                        anyhow::bail!("enrollment rejected ({reason})");
                    }
                    EnrollPollStep::Pending | EnrollPollStep::AwaitingApproval => {}
                }
            }
            maybe_action = action_rx.recv() => {
                match maybe_action {
                    Some(PairingUiAction::Unlock(pass)) => {
                        match unlock_with_recovery_passphrase(&started, &pairing_info, &pass).await {
                            Ok(outcome) => return Ok(Some(outcome)),
                            Err(e) => {
                                let msg = if is_wrong_passphrase_error(&e) {
                                    "Incorrect recovery passphrase. Please try again.".to_string()
                                } else {
                                    format!("Unlock failed: {e:#}")
                                };
                                run_on_main_async(move |_mtm| {
                                    if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                                        return;
                                    }
                                    PAIRING_WINDOW.with(|cell| {
                                        if let Some(ref w) = *cell.borrow() {
                                            w.footer_status.setStringValue(&NSString::from_str(&msg));
                                            if let Some(ref btn) = w.unlock_btn {
                                                btn.setEnabled(true);
                                            }
                                            w.reset_btn.setEnabled(true);
                                        }
                                    });
                                });
                            }
                        }
                    }
                    Some(PairingUiAction::Reset) => {
                        match confirm_replace_lost_root_key(&started).await {
                            Ok(outcome) => return Ok(Some(outcome)),
                            Err(e) => {
                                let err_str = format!("{e:#}");
                                let status_msg = format!("Reset failed: {err_str}");
                                run_on_main_async(move |_mtm| {
                                    if LOGIN_SESSION_GEN.load(Ordering::SeqCst) != session_gen {
                                        return;
                                    }
                                    PAIRING_WINDOW.with(|cell| {
                                        if let Some(ref w) = *cell.borrow() {
                                            w.footer_status.setStringValue(&NSString::from_str(&status_msg));
                                            w.reset_btn.setEnabled(true);
                                            if let Some(ref btn) = w.unlock_btn {
                                                btn.setEnabled(true);
                                            }
                                        }
                                    });
                                    show_tray_error_dialog(
                                        "Root Key Reset Failed",
                                        "Could not replace account root key",
                                        &err_str,
                                    );
                                });
                            }
                        }
                    }
                    Some(PairingUiAction::Cancel) | None => {
                        let _ = cancel_enrollment_pairing(&started).await;
                        return Ok(None);
                    }
                }
            }
        }
    }
}

struct PairingWaitWindowWidgets {
    window: Retained<NSWindow>,
    pass_edit: Option<Retained<NSTextField>>,
    unlock_btn: Option<Retained<NSButton>>,
    reset_btn: Retained<NSButton>,
    cancel_btn: Retained<NSButton>,
    footer_status: Retained<NSTextField>,
    is_terminal: bool,
    _handler: Retained<PairingWaitWindowHandler>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastPairingWaitWindowHandler"]
    #[ivars = EmptyIvars]
    struct PairingWaitWindowHandler;

    unsafe impl NSObjectProtocol for PairingWaitWindowHandler {}

    impl PairingWaitWindowHandler {
        #[unsafe(method(onUnlock:))]
        fn on_unlock(&self, _sender: Option<&AnyObject>) {
            let pass = PAIRING_WINDOW.with(|cell| {
                Zeroizing::new(
                    cell.borrow()
                        .as_ref()
                        .and_then(|w| w.pass_edit.as_ref())
                        .map(|p| p.stringValue().to_string())
                        .unwrap_or_default(),
                )
            });
            if pass.is_empty() {
                set_pairing_status_text("Please enter your recovery passphrase.");
                return;
            }
            let maybe_tx = ACTIVE_PAIRING_TX.lock().ok().and_then(|g| g.clone());
            let Some(tx) = maybe_tx else {
                set_pairing_status_text("Pairing session has ended. Start GitHub sign-in again.");
                return;
            };
            PAIRING_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    if let Some(ref btn) = w.unlock_btn {
                        btn.setEnabled(false);
                    }
                    w.reset_btn.setEnabled(false);
                    w.footer_status
                        .setStringValue(&NSString::from_str("Decrypting recovery vault..."));
                }
            });
            if tx.send(PairingUiAction::Unlock(pass)).is_err() {
                PAIRING_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        if let Some(ref btn) = w.unlock_btn {
                            btn.setEnabled(true);
                        }
                        w.reset_btn.setEnabled(true);
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Pairing session has ended. Start GitHub sign-in again.",
                        ));
                    }
                });
            }
        }

        #[unsafe(method(onResetAccount:))]
        fn on_reset_account(&self, _sender: Option<&AnyObject>) {
            let has_tx = ACTIVE_PAIRING_TX
                .lock()
                .ok()
                .map(|g| g.is_some())
                .unwrap_or(false);
            if !has_tx {
                set_pairing_status_text("Pairing session has ended. Start GitHub sign-in again.");
                return;
            }
            if !confirm_action_dialog(
                "Reset Account & Replace Root Key?",
                "Replace your lost Sshcast root key on the operator?",
                "Warning: Existing workstations and relays will lose certificate renewal access and will need to be re-enrolled with your new root key.",
                "Replace Root Key",
            ) {
                return;
            }
            let maybe_tx = ACTIVE_PAIRING_TX.lock().ok().and_then(|g| g.clone());
            let Some(tx) = maybe_tx else {
                set_pairing_status_text("Pairing session has ended. Start GitHub sign-in again.");
                return;
            };
            PAIRING_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.reset_btn.setEnabled(false);
                    if let Some(ref btn) = w.unlock_btn {
                        btn.setEnabled(false);
                    }
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Replacing account root key on operator...",
                    ));
                }
            });
            if tx.send(PairingUiAction::Reset).is_err() {
                PAIRING_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        w.reset_btn.setEnabled(true);
                        if let Some(ref btn) = w.unlock_btn {
                            btn.setEnabled(true);
                        }
                        w.footer_status.setStringValue(&NSString::from_str(
                            "Pairing session has ended. Start GitHub sign-in again.",
                        ));
                    }
                });
            }
        }

        #[unsafe(method(onCancel:))]
        fn on_cancel(&self, _sender: Option<&AnyObject>) {
            let is_terminal = PAIRING_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    if let Some(ref pass_edit) = w.pass_edit {
                        pass_edit.setStringValue(&NSString::from_str(""));
                    }
                    w.is_terminal
                } else {
                    false
                }
            });
            if is_terminal {
                PAIRING_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        if w.window.isVisible() {
                            w.window.close();
                        }
                    }
                });
                return;
            }
            LOGIN_SESSION_GEN.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut guard) = ACTIVE_PAIRING_TX.lock() {
                if let Some(tx) = guard.take() {
                    let _ = tx.send(PairingUiAction::Cancel);
                }
            }
            GITHUB_LOGIN_IN_FLIGHT.store(false, Ordering::SeqCst);
            PAIRING_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    if w.window.isVisible() {
                        w.window.close();
                    }
                }
            });
            ENROLL_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.footer_status
                        .setStringValue(&NSString::from_str("GitHub sign-in canceled."));
                }
            });
        }
    }
);

impl PairingWaitWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

fn show_pairing_wait_window_on_main(mtm: MainThreadMarker, info: PendingPairingInfo) {
    let app = NSApplication::sharedApplication(mtm);
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);

    let old = PAIRING_WINDOW.with(|cell| cell.borrow_mut().take());
    if let Some(old) = old {
        if old.window.isVisible() {
            old.window.close();
        }
    }

    let win_w: CGFloat = 580.0;
    let win_h: CGFloat = 472.0;
    let window =
        create_nonclosable_centered_window(mtm, "Sshcast — Approve This Workstation", win_w, win_h);
    let content_view = window.contentView().expect("window has contentView");
    let handler = PairingWaitWindowHandler::new(mtm);

    add_window_chrome(
        mtm,
        &content_view,
        win_w,
        win_h,
        "Approve This Workstation",
        &[56.0, 220.0, 318.0],
    );

    let account_header = if info.github_login.is_empty() {
        "Existing Sshcast Account Root Key:".to_string()
    } else {
        format!(
            "Existing GitHub Account (@{}) Root Key:",
            info.github_login
        )
    };
    add_label(
        mtm,
        &content_view,
        win_h,
        &account_header,
        24.0,
        68.0,
        532.0,
        18.0,
    );
    add_edit_field(
        mtm,
        &content_view,
        win_h,
        &info.existing_user_pubkey_token,
        "",
        true,
        true,
        24.0,
        90.0,
        532.0,
        24.0,
    );

    add_section_header(
        mtm,
        &content_view,
        win_h,
        "Verification Code:",
        24.0,
        124.0,
        532.0,
        20.0,
    );
    let sas_field = add_edit_field(
        mtm,
        &content_view,
        win_h,
        &info.sas_code,
        "",
        true,
        true,
        24.0,
        148.0,
        180.0,
        34.0,
    );
    let sas_font = NSFont::monospacedSystemFontOfSize_weight(20.0, 0.4);
    let sas_color = NSColor::controlAccentColor();
    sas_field.setFont(Some(&sas_font));
    sas_field.setTextColor(Some(&sas_color));

    add_label(
        mtm,
        &content_view,
        win_h,
        "Confirm this code matches and click Approve on an existing Sshcast workstation.",
        24.0,
        188.0,
        532.0,
        22.0,
    );

    let (pass_edit, unlock_btn) = if info.has_recovery_vault {
        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Or Unlock Offline with Recovery Passphrase",
            24.0,
            230.0,
            532.0,
            20.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "Enter your recovery passphrase to decrypt your root key locally:",
            24.0,
            254.0,
            532.0,
            18.0,
        );
        let pass_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "Recovery passphrase",
            false,
            false,
            24.0,
            276.0,
            338.0,
            24.0,
        );
        let unlock_btn = add_push_button(
            mtm,
            &content_view,
            win_h,
            "Unlock with Passphrase",
            &handler,
            sel!(onUnlock:),
            true,
            370.0,
            274.0,
            186.0,
            28.0,
        );
        (Some(pass_edit), Some(unlock_btn))
    } else {
        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Offline Recovery Passphrase",
            24.0,
            230.0,
            532.0,
            20.0,
        );
        add_label(
            mtm,
            &content_view,
            win_h,
            "No recovery passphrase set on this account.\nApprove pairing from an existing workstation, or reset your account root key below.",
            24.0,
            256.0,
            532.0,
            38.0,
        );
        (None, None)
    };

    add_section_header(
        mtm,
        &content_view,
        win_h,
        "Lost Access to All Old Devices?",
        24.0,
        328.0,
        532.0,
        20.0,
    );
    add_label(
        mtm,
        &content_view,
        win_h,
        "Replace your lost root key on the operator (old workstations and relays lose renewal access).",
        24.0,
        350.0,
        532.0,
        18.0,
    );
    let reset_btn = add_push_button(
        mtm,
        &content_view,
        win_h,
        "Lost Old Devices? Reset Account...",
        &handler,
        sel!(onResetAccount:),
        false,
        24.0,
        374.0,
        266.0,
        28.0,
    );

    let footer_status = add_label(
        mtm,
        &content_view,
        win_h,
        "Waiting for pairing approval on an existing workstation...",
        24.0,
        436.0,
        420.0,
        20.0,
    );
    let cancel_btn = add_push_button(
        mtm,
        &content_view,
        win_h,
        "Cancel",
        &handler,
        sel!(onCancel:),
        false,
        456.0,
        430.0,
        100.0,
        28.0,
    );

    window.makeKeyAndOrderFront(None);

    PAIRING_WINDOW.with(|cell| {
        *cell.borrow_mut() = Some(PairingWaitWindowWidgets {
            window,
            pass_edit,
            unlock_btn,
            reset_btn,
            cancel_btn,
            footer_status,
            is_terminal: false,
            _handler: handler,
        });
    });
}

/// Displays the native macOS pairing wait, recovery-passphrase unlock, and root-key reset window.
pub fn show_pairing_wait_window(info: PendingPairingInfo) {
    if let Some(mtm) = MainThreadMarker::new() {
        show_pairing_wait_window_on_main(mtm, info);
    } else {
        run_on_main_async(move |mtm| {
            show_pairing_wait_window_on_main(mtm, info);
        });
    }
}

// ============================================================================
// 6. RECOVERY PASSPHRASE MANAGEMENT WINDOW (580 x 376)
// ============================================================================

struct RecoveryOpGuard;

impl Drop for RecoveryOpGuard {
    fn drop(&mut self) {
        RECOVERY_OP_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

struct RecoveryWindowWidgets {
    window: Retained<NSWindow>,
    status_label: Retained<NSTextField>,
    pass_edit: Retained<NSTextField>,
    confirm_edit: Retained<NSTextField>,
    save_btn: Retained<NSButton>,
    remove_btn: Retained<NSButton>,
    footer_status: Retained<NSTextField>,
    _handler: Retained<RecoveryWindowHandler>,
}

async fn resolve_recovery_operator_url(cfg: &ClientConfig) -> anyhow::Result<String> {
    let explicit = cfg.operator_url.clone();
    let servers = cfg.servers.clone();
    tokio::task::spawn_blocking(move || resolve_operator_url(explicit.as_deref(), &servers))
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "could not discover operator URL via _sshcast DNS TXT for {:?}; configure operator_url in client.toml",
                cfg.servers
            )
        })
}

fn format_vault_configured_status(updated_at: i64) -> String {
    if updated_at > 0 {
        format!("Configured (updated unix {updated_at})")
    } else {
        "Configured".to_string()
    }
}

fn spawn_recovery_status_refresh() {
    let gen = RECOVERY_STATUS_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let cfg_path = get_tray_context().and_then(|c| c.config_path.clone());

    std::thread::spawn(move || {
        let res = (|| -> anyhow::Result<(bool, i64, String)> {
            let cfg = ClientConfig::load(cfg_path.as_deref())?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let op_url = resolve_recovery_operator_url(&cfg).await?;
                let (configured, updated_at) =
                    get_recovery_vault_status_http(&op_url, &cfg.grant, &cfg.node_signing_key)
                        .await?;
                Ok((configured, updated_at, op_url))
            })
        })()
        .map_err(|e| format!("{e:#}"));

        run_on_main_async(move |_mtm| {
            if RECOVERY_STATUS_GEN.load(Ordering::SeqCst) != gen {
                return;
            }
            RECOVERY_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    match res {
                        Ok((true, updated_at, op_url)) => {
                            let status = format_vault_configured_status(updated_at);
                            w.status_label.setStringValue(&NSString::from_str(&status));
                            w.footer_status.setStringValue(&NSString::from_str(&format!(
                                "Operator: {op_url}"
                            )));
                        }
                        Ok((false, _, op_url)) => {
                            w.status_label
                                .setStringValue(&NSString::from_str("Not configured"));
                            w.footer_status.setStringValue(&NSString::from_str(&format!(
                                "Operator: {op_url} — no recovery passphrase set yet."
                            )));
                        }
                        Err(err_msg) => {
                            w.status_label
                                .setStringValue(&NSString::from_str("Status unavailable"));
                            w.footer_status.setStringValue(&NSString::from_str(&format!(
                                "Status check failed: {err_msg}"
                            )));
                        }
                    }
                }
            });
        });
    });
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "SshcastRecoveryWindowHandler"]
    #[ivars = EmptyIvars]
    struct RecoveryWindowHandler;

    unsafe impl NSObjectProtocol for RecoveryWindowHandler {}

    impl RecoveryWindowHandler {
        #[unsafe(method(onSaveRecovery:))]
        fn on_save_recovery(&self, _sender: Option<&AnyObject>) {
            let (pass1, pass2) = RECOVERY_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    (
                        Zeroizing::new(w.pass_edit.stringValue().to_string()),
                        Zeroizing::new(w.confirm_edit.stringValue().to_string()),
                    )
                } else {
                    (Zeroizing::new(String::new()), Zeroizing::new(String::new()))
                }
            });

            if pass1.chars().count() < 8 {
                show_tray_error_dialog(
                    "Validation Error",
                    "Recovery passphrase is too short",
                    "Recovery passphrase must be at least 8 characters long.",
                );
                return;
            }
            if *pass1 != *pass2 {
                show_tray_error_dialog(
                    "Validation Error",
                    "Passphrases do not match",
                    "Please make sure both recovery passphrase fields match.",
                );
                return;
            }
            if RECOVERY_OP_IN_FLIGHT
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                RECOVERY_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        w.footer_status.setStringValue(&NSString::from_str(
                            "A recovery vault operation is already in progress...",
                        ));
                    }
                });
                return;
            }

            RECOVERY_STATUS_GEN.fetch_add(1, Ordering::SeqCst);
            RECOVERY_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.save_btn.setEnabled(false);
                    w.remove_btn.setEnabled(false);
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Encrypting root key and uploading recovery vault...",
                    ));
                }
            });

            let cfg_path = get_tray_context().and_then(|c| c.config_path.clone());
            drop(pass2);

            std::thread::spawn(move || {
                let res = {
                    let _op_guard = RecoveryOpGuard;
                    (|| -> anyhow::Result<(i64, String)> {
                        let cfg = ClientConfig::load(cfg_path.as_deref())?;
                        let user_sk = load_tray_user_signing_key(cfg_path.as_deref())?;
                        if user_sk.public_key_bytes().as_slice()
                            != cfg.grant.user_pubkey.as_slice()
                        {
                            anyhow::bail!(
                                "local user_key.toml does not match this workstation's enrolled user ({}) in client.toml",
                                cfg.grant.user_id
                            );
                        }

                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(async move {
                            let op_url = resolve_recovery_operator_url(&cfg).await?;
                            let sk_clone = user_sk.clone();
                            let vault = tokio::task::spawn_blocking(move || {
                                encrypt_recovery_vault(&sk_clone, &pass1, ScryptParams::default())
                            })
                            .await??;
                            let updated_at = upload_recovery_vault_http(
                                &op_url,
                                &cfg.grant,
                                &cfg.node_signing_key,
                                &vault,
                            )
                            .await?;
                            Ok((updated_at, op_url))
                        })
                    })()
                    .map_err(|e| format!("{e:#}"))
                };

                run_on_main_async(move |_mtm| {
                    RECOVERY_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.save_btn.setEnabled(true);
                            w.remove_btn.setEnabled(true);
                            match &res {
                                Ok((updated_at, op_url)) => {
                                    w.pass_edit.setStringValue(&NSString::from_str(""));
                                    w.confirm_edit.setStringValue(&NSString::from_str(""));
                                    let status = format_vault_configured_status(*updated_at);
                                    w.status_label.setStringValue(&NSString::from_str(&status));
                                    w.footer_status.setStringValue(&NSString::from_str(&format!(
                                        "Saved recovery passphrase to {op_url}!"
                                    )));
                                }
                                Err(_) => {
                                    w.footer_status.setStringValue(&NSString::from_str(
                                        "Failed to save recovery passphrase.",
                                    ));
                                }
                            }
                        }
                    });
                    if let Err(err_msg) = res {
                        show_tray_error_dialog(
                            "Save Failed",
                            "Could not save recovery passphrase",
                            &err_msg,
                        );
                    }
                });
            });
        }

        #[unsafe(method(onRemoveRecovery:))]
        fn on_remove_recovery(&self, _sender: Option<&AnyObject>) {
            if RECOVERY_OP_IN_FLIGHT.load(Ordering::SeqCst) {
                RECOVERY_WINDOW.with(|cell| {
                    if let Some(ref w) = *cell.borrow() {
                        w.footer_status.setStringValue(&NSString::from_str(
                            "A recovery vault operation is already in progress...",
                        ));
                    }
                });
                return;
            }
            if !confirm_action_dialog(
                "Remove Recovery Passphrase?",
                "Remove your encrypted recovery vault from the operator?",
                "If removed, you will need an existing online workstation to approve pairing for any new device (unless you reset your root key).",
                "Remove",
            ) {
                return;
            }
            if RECOVERY_OP_IN_FLIGHT
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }

            RECOVERY_STATUS_GEN.fetch_add(1, Ordering::SeqCst);
            RECOVERY_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.save_btn.setEnabled(false);
                    w.remove_btn.setEnabled(false);
                    w.footer_status.setStringValue(&NSString::from_str(
                        "Removing recovery vault from operator...",
                    ));
                }
            });

            let cfg_path = get_tray_context().and_then(|c| c.config_path.clone());

            std::thread::spawn(move || {
                let res = {
                    let _op_guard = RecoveryOpGuard;
                    (|| -> anyhow::Result<String> {
                        let cfg = ClientConfig::load(cfg_path.as_deref())?;
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(async move {
                            let op_url = resolve_recovery_operator_url(&cfg).await?;
                            delete_recovery_vault_http(
                                &op_url,
                                &cfg.grant,
                                &cfg.node_signing_key,
                            )
                            .await?;
                            Ok(op_url)
                        })
                    })()
                    .map_err(|e| format!("{e:#}"))
                };

                run_on_main_async(move |_mtm| {
                    RECOVERY_WINDOW.with(|cell| {
                        if let Some(ref w) = *cell.borrow() {
                            w.save_btn.setEnabled(true);
                            w.remove_btn.setEnabled(true);
                            match &res {
                                Ok(op_url) => {
                                    w.pass_edit.setStringValue(&NSString::from_str(""));
                                    w.confirm_edit.setStringValue(&NSString::from_str(""));
                                    w.status_label
                                        .setStringValue(&NSString::from_str("Not configured"));
                                    w.footer_status.setStringValue(&NSString::from_str(&format!(
                                        "Removed recovery vault from {op_url}."
                                    )));
                                }
                                Err(_) => {
                                    w.footer_status.setStringValue(&NSString::from_str(
                                        "Failed to remove recovery passphrase.",
                                    ));
                                }
                            }
                        }
                    });
                    if let Err(err_msg) = res {
                        show_tray_error_dialog(
                            "Removal Failed",
                            "Could not remove recovery passphrase",
                            &err_msg,
                        );
                    }
                });
            });
        }

        #[unsafe(method(onClose:))]
        fn on_close(&self, _sender: Option<&AnyObject>) {
            RECOVERY_WINDOW.with(|cell| {
                if let Some(ref w) = *cell.borrow() {
                    w.pass_edit.setStringValue(&NSString::from_str(""));
                    w.confirm_edit.setStringValue(&NSString::from_str(""));
                    if w.window.isVisible() {
                        w.window.close();
                    }
                }
            });
        }
    }
);

impl RecoveryWindowHandler {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = mtm.alloc::<Self>().set_ivars(EmptyIvars::default());
        unsafe { msg_send![super(this), init] }
    }
}

/// Displays the native macOS Recovery Passphrase management window.
pub fn show_recovery_window() {
    let maybe_ctx = get_tray_context();
    let is_enrolled = maybe_ctx
        .as_ref()
        .and_then(|c| c.current_config())
        .is_some();
    if !is_enrolled {
        show_enroll_window();
        return;
    }

    let cfg_path = maybe_ctx.as_ref().and_then(|c| c.config_path.clone());
    if load_tray_user_key_file(cfg_path.as_deref()).is_err() {
        show_tray_error_dialog(
            "User Root Key Required",
            "No user_key.toml found on this workstation",
            "A local user root key (user_key.toml) is required to configure an encrypted recovery passphrase.",
        );
        return;
    }

    run_on_main_async(|mtm| {
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let already_created = RECOVERY_WINDOW.with(|cell| {
            if let Some(ref w) = *cell.borrow() {
                if !RECOVERY_OP_IN_FLIGHT.load(Ordering::SeqCst) {
                    w.pass_edit.setStringValue(&NSString::from_str(""));
                    w.confirm_edit.setStringValue(&NSString::from_str(""));
                    w.status_label.setStringValue(&NSString::from_str(
                        "Checking operator recovery vault status...",
                    ));
                    w.footer_status.setStringValue(&NSString::from_str("Ready."));
                    spawn_recovery_status_refresh();
                }
                w.window.makeKeyAndOrderFront(None);
                true
            } else {
                false
            }
        });
        if already_created {
            return;
        }

        let win_w: CGFloat = 580.0;
        let win_h: CGFloat = 376.0;
        let window = create_centered_window(
            mtm,
            "Sshcast — Recovery Passphrase",
            win_w,
            win_h,
        );
        let content_view = window.contentView().expect("window has contentView");
        let handler = RecoveryWindowHandler::new(mtm);

        add_window_chrome(
            mtm,
            &content_view,
            win_w,
            win_h,
            "Recovery Passphrase (Offline Device Sync)",
            &[56.0, 154.0],
        );

        add_section_header(
            mtm,
            &content_view,
            win_h,
            "Operator Recovery Vault Status:",
            24.0,
            68.0,
            532.0,
            20.0,
        );
        let status_label = NSTextField::labelWithString(
            &NSString::from_str("Checking operator recovery vault status..."),
            mtm,
        );
        status_label.setFrame(top_cgrect(win_h, 24.0, 92.0, 532.0, 20.0));
        let status_font = NSFont::monospacedSystemFontOfSize_weight(12.5, 0.2);
        let status_color = NSColor::labelColor();
        status_label.setFont(Some(&status_font));
        status_label.setTextColor(Some(&status_color));
        status_label.setSelectable(true);
        content_view.addSubview(&status_label);

        add_label(
            mtm,
            &content_view,
            win_h,
            "Encrypts your local root key with scrypt before uploading so you can unlock new devices offline.",
            24.0,
            116.0,
            532.0,
            32.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "New Recovery Passphrase (min 8 chars):",
            24.0,
            166.0,
            532.0,
            18.0,
        );
        let pass_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "Enter recovery passphrase (min 8 chars)",
            false,
            false,
            24.0,
            187.0,
            532.0,
            24.0,
        );

        add_label(
            mtm,
            &content_view,
            win_h,
            "Confirm Passphrase:",
            24.0,
            220.0,
            532.0,
            18.0,
        );
        let confirm_edit = add_edit_field(
            mtm,
            &content_view,
            win_h,
            "",
            "Re-enter recovery passphrase",
            false,
            false,
            24.0,
            241.0,
            532.0,
            24.0,
        );

        let save_btn = add_push_button(
            mtm,
            &content_view,
            win_h,
            "Save Recovery Passphrase",
            &handler,
            sel!(onSaveRecovery:),
            true,
            24.0,
            278.0,
            210.0,
            28.0,
        );
        let remove_btn = add_push_button(
            mtm,
            &content_view,
            win_h,
            "Remove Recovery Passphrase",
            &handler,
            sel!(onRemoveRecovery:),
            false,
            244.0,
            278.0,
            224.0,
            28.0,
        );

        let footer_status = add_label(
            mtm,
            &content_view,
            win_h,
            "Ready.",
            24.0,
            340.0,
            420.0,
            20.0,
        );
        add_push_button(
            mtm,
            &content_view,
            win_h,
            "Close",
            &handler,
            sel!(onClose:),
            false,
            456.0,
            334.0,
            100.0,
            28.0,
        );

        window.makeKeyAndOrderFront(None);

        RECOVERY_WINDOW.with(|cell| {
            *cell.borrow_mut() = Some(RecoveryWindowWidgets {
                window,
                status_label,
                pass_edit,
                confirm_edit,
                save_btn,
                remove_btn,
                footer_status,
                _handler: handler,
            });
        });

        spawn_recovery_status_refresh();
    });
}
