#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use chrono::Local;
use csv::{ReaderBuilder, Trim, WriterBuilder};
use eframe::egui;
use pcsc::{Card, Context, Disposition, Error, Protocols, Scope, ShareMode, MAX_BUFFER_SIZE};
use std::collections::HashSet;
use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

mod license;

// === JEMBATAN MODUL LISENSI (SESUAI src/license.rs ANDA) ===
fn lic_get_hwid() -> String {
    license::get_hardware_id()
}

fn lic_verify(hwid: &str, key: &str) -> bool {
    license::verify_license_key(hwid, key)
}

fn lic_save(key: &str) -> Result<(), String> {
    license::save_license(key)
}

fn lic_guard_token(hwid: &str) -> u64 {
    license::session_guard_token(hwid)
}

const DEFAULT_LOG_PATH: &str = "output_log.csv";

const DEFAULT_MIFARE_KEYS_TEXT: &str = "\
FFFFFFFFFFFF
A0A1A2A3A4A5
D3F7D3F7D3F7
000000000000
B0B1B2B3B4B5
4D3A99C351DD
1A982C7E459A
AABBCCDDEEFF";

// Palet Warna Komersial Modern (60-30-10 Dark Slate • Linear / Vercel Style)
const BG_DARK: egui::Color32 = egui::Color32::from_rgb(15, 23, 42);        // Slate 900 (#0F172A) - 60% Canvas
const BG_CARD: egui::Color32 = egui::Color32::from_rgb(24, 34, 53);        // Slate 850 (#182235) - Card Surface
const BG_ELEVATED: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);    // Slate 800 (#1E293B) - Elevated Surface
const BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(51, 65, 85);  // Slate 700 (#334155) - Hairline Border

const ACCENT_PRIMARY: egui::Color32 = egui::Color32::from_rgb(56, 189, 248); // Sky 400 (#38BDF8) - 10% Primary Accent
const ACCENT_SUCCESS: egui::Color32 = egui::Color32::from_rgb(52, 211, 153); // Emerald 400 (Semantic Text/Badge)
const ACCENT_WARN: egui::Color32 = egui::Color32::from_rgb(251, 191, 36);    // Amber 400 (Semantic Text/Badge)
const ACCENT_DANGER: egui::Color32 = egui::Color32::from_rgb(248, 113, 113); // Rose 400 (Semantic Text/Destructive)
const ACCENT_PRO: egui::Color32 = egui::Color32::from_rgb(167, 139, 250);    // Soft Violet (Subtle PRO Badge)
const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(148, 163, 184);    // Slate 400 (#94A3B8)

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
    fn IsDebuggerPresent() -> i32;
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
union InputUnion {
    ki: KeybdInput,
    _padding: [u8; 32],
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct WinInput {
    input_type: u32,
    u: InputUnion,
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn SendInput(c_inputs: u32, p_inputs: *const WinInput, cb_size: i32) -> u32;
}

fn is_debugger_attached() -> bool {
    #[cfg(windows)]
    unsafe {
        IsDebuggerPresent() != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn play_beep(enabled: bool, is_error: bool) {
    if !enabled {
        return;
    }
    #[cfg(windows)]
    {
        thread::spawn(move || unsafe {
            if is_error {
                let _ = Beep(420, 140);
                thread::sleep(Duration::from_millis(40));
                let _ = Beep(320, 180);
            } else {
                let _ = Beep(1450, 95);
            }
        });
    }
}

fn send_hid_keystrokes(text: &str, suffix: HidSuffix) {
    #[cfg(windows)]
    {
        const INPUT_KEYBOARD: u32 = 1;
        const KEYEVENTF_KEYUP: u32 = 0x0002;
        const KEYEVENTF_UNICODE: u32 = 0x0004;
        const VK_RETURN: u16 = 0x0D;
        const VK_TAB: u16 = 0x09;

        let mut inputs: Vec<WinInput> = Vec::with_capacity(text.len() * 2 + 4);

        for unit in text.encode_utf16() {
            inputs.push(WinInput {
                input_type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KeybdInput {
                        w_vk: 0,
                        w_scan: unit,
                        dw_flags: KEYEVENTF_UNICODE,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
            inputs.push(WinInput {
                input_type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KeybdInput {
                        w_vk: 0,
                        w_scan: unit,
                        dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
        }

        let extra_vk = match suffix {
            HidSuffix::Enter => Some(VK_RETURN),
            HidSuffix::Tab => Some(VK_TAB),
            HidSuffix::None => None,
        };

        if let Some(vk) = extra_vk {
            inputs.push(WinInput {
                input_type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KeybdInput {
                        w_vk: vk,
                        w_scan: 0,
                        dw_flags: 0,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
            inputs.push(WinInput {
                input_type: INPUT_KEYBOARD,
                u: InputUnion {
                    ki: KeybdInput {
                        w_vk: vk,
                        w_scan: 0,
                        dw_flags: KEYEVENTF_KEYUP,
                        time: 0,
                        dw_extra_info: 0,
                    },
                },
            });
        }

        if !inputs.is_empty() {
            unsafe {
                let _ = SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<WinInput>() as i32,
                );
            }
        }
    }
}

fn dispatch_webhook_async(
    url: String,
    uid_hex: String,
    uid_dec: String,
    ndef_text: String,
    mode_tag: String,
) {
    let target = url.trim().to_string();
    if target.is_empty() {
        return;
    }
    thread::spawn(move || {
        let escaped_ndef = ndef_text
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let payload = format!(
            "{{\"uid_hex\":\"{}\",\"uid_dec\":\"{}\",\"ndef\":\"{}\",\"mode\":\"{}\",\"timestamp\":\"{}\"}}",
            uid_hex,
            uid_dec,
            escaped_ndef,
            mode_tag,
            Local::now().to_rfc3339()
        );
        let _ = ureq::post(&target)
            .set("Content-Type", "application/json")
            .timeout(Duration::from_secs(3))
            .send_string(&payload);
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppLang {
    Id,
    En,
}

impl AppLang {
    fn as_code(&self) -> &'static str {
        match self {
            AppLang::Id => "id",
            AppLang::En => "en",
        }
    }

    fn from_code(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" | "english" => AppLang::En,
            _ => AppLang::Id,
        }
    }
}

#[inline]
fn tr<'a>(lang: AppLang, id: &'a str, en: &'a str) -> &'a str {
    match lang {
        AppLang::Id => id,
        AppLang::En => en,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkMode {
    BatchEncode,
    InspectTag,
    SectorDump,
    QualityControl,
    EraseTag,
    UidLogger,
    AboutGuide,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SectorSubView {
    SpecReport,
    SectorBlocks,
    WriteRestoreCuid,
    KeyDictionary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SectorFilter {
    AllSectors,
    SectorZeroOnly,
    UnlockedOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    WriteOk,
    EraseOk,
    ReadOk,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordPreset {
    WebsiteUrl,
    WiFi,
    WhatsApp,
    Instagram,
    TikTok,
    VCardContact,
    GeoLocation,
    AndroidApp,
    Phone,
    Email,
    PlainText,
}

impl RecordPreset {
    fn label(&self, lang: AppLang) -> &'static str {
        match self {
            RecordPreset::WebsiteUrl => tr(lang, "Website / URL", "Website / URL"),
            RecordPreset::WiFi => tr(lang, "Wi-Fi Auto Connect", "Wi-Fi Auto Connect"),
            RecordPreset::WhatsApp => tr(lang, "WhatsApp Chat", "WhatsApp Chat"),
            RecordPreset::Instagram => tr(lang, "Instagram Profil", "Instagram Profile"),
            RecordPreset::TikTok => tr(lang, "TikTok Profil", "TikTok Profile"),
            RecordPreset::VCardContact => tr(lang, "Kontak vCard", "vCard Contact"),
            RecordPreset::GeoLocation => tr(lang, "Lokasi Maps (GPS)", "Maps Location (GPS)"),
            RecordPreset::AndroidApp => tr(lang, "Buka App Android", "Launch Android App"),
            RecordPreset::Phone => tr(lang, "Nomor Telepon", "Phone Number"),
            RecordPreset::Email => tr(lang, "Alamat Email", "Email Address"),
            RecordPreset::PlainText => tr(lang, "Teks Biasa", "Plain Text"),
        }
    }

    fn hint(&self, lang: AppLang) -> &'static str {
        match self {
            RecordPreset::WebsiteUrl => tr(
                lang,
                "contoh: tokoanda.com/cek?id={UID}",
                "e.g. yourstore.com/check?id={UID}",
            ),
            RecordPreset::WiFi => tr(lang, "Nama Wi-Fi (SSID)", "Wi-Fi Network Name (SSID)"),
            RecordPreset::WhatsApp => tr(
                lang,
                "Nomor WA (contoh: 081234567890)",
                "WhatsApp Number (e.g. 6281234567890)",
            ),
            RecordPreset::Instagram => tr(
                lang,
                "Username IG (contoh: @intelizer.id)",
                "Instagram Username (e.g. @intelizer.id)",
            ),
            RecordPreset::TikTok => tr(
                lang,
                "Username TikTok (contoh: @intelizer)",
                "TikTok Username (e.g. @intelizer)",
            ),
            RecordPreset::VCardContact => tr(lang, "Nama Lengkap Kontak", "Contact Full Name"),
            RecordPreset::GeoLocation => tr(
                lang,
                "Koordinat (contoh: -6.200000,106.816666)",
                "Coordinates (e.g. -6.200000,106.816666)",
            ),
            RecordPreset::AndroidApp => tr(
                lang,
                "Package Name (contoh: com.whatsapp)",
                "Package Name (e.g. com.whatsapp)",
            ),
            RecordPreset::Phone => tr(
                lang,
                "Nomor Telepon (contoh: +628123456789)",
                "Phone Number (e.g. +628123456789)",
            ),
            RecordPreset::Email => tr(
                lang,
                "Alamat Email (contoh: halo@domain.com)",
                "Email Address (e.g. hello@domain.com)",
            ),
            RecordPreset::PlainText => tr(
                lang,
                "Ketik teks bebas untuk ditulis ke kartu...",
                "Type plain text to write onto tag...",
            ),
        }
    }

    fn badge_info(&self) -> (&'static str, egui::Color32) {
        match self {
            RecordPreset::WebsiteUrl => ("WEB", egui::Color32::from_rgb(14, 165, 233)),
            RecordPreset::WiFi => ("WiFi", egui::Color32::from_rgb(16, 185, 129)),
            RecordPreset::WhatsApp => ("WA", egui::Color32::from_rgb(34, 197, 94)),
            RecordPreset::Instagram => ("IG", egui::Color32::from_rgb(236, 72, 153)),
            RecordPreset::TikTok => ("TT", egui::Color32::from_rgb(45, 212, 191)),
            RecordPreset::VCardContact => ("VC", egui::Color32::from_rgb(99, 102, 241)),
            RecordPreset::GeoLocation => ("GEO", egui::Color32::from_rgb(245, 158, 11)),
            RecordPreset::AndroidApp => ("APP", egui::Color32::from_rgb(132, 204, 22)),
            RecordPreset::Phone => ("TEL", egui::Color32::from_rgb(59, 130, 246)),
            RecordPreset::Email => ("@", egui::Color32::from_rgb(244, 63, 94)),
            RecordPreset::PlainText => ("TXT", egui::Color32::from_rgb(148, 163, 184)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UrlScheme {
    Https,
    HttpsWww,
    Http,
    HttpWww,
}

impl UrlScheme {
    fn prefix_str(&self) -> &'static str {
        match self {
            UrlScheme::Https => "https://",
            UrlScheme::HttpsWww => "https://www.",
            UrlScheme::Http => "http://",
            UrlScheme::HttpWww => "http://www.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WiFiAuthType {
    Wpa2Personal,
    Open,
}

impl WiFiAuthType {
    fn label(&self, lang: AppLang) -> &'static str {
        match self {
            WiFiAuthType::Wpa2Personal => "WPA / WPA2 Personal",
            WiFiAuthType::Open => tr(lang, "Open (Tanpa Sandi)", "Open (No Password)"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChipTargetPreset {
    AutoDetect,
    Ntag213,
    Ntag215,
    Ntag216,
}

impl ChipTargetPreset {
    fn label(&self, lang: AppLang) -> &'static str {
        match self {
            ChipTargetPreset::AutoDetect => tr(lang, "Auto-Deteksi Kartu", "Auto-Detect Tag"),
            ChipTargetPreset::Ntag213 => "NTAG213 (144 B)",
            ChipTargetPreset::Ntag215 => "NTAG215 (504 B)",
            ChipTargetPreset::Ntag216 => "NTAG216 (888 B)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordKind {
    Uri,
    PlainText,
    VCard,
    WiFi,
    AndroidApp,
    RawCloned,
}

impl RecordKind {
    fn as_code(self) -> &'static str {
        match self {
            RecordKind::Uri => "Uri",
            RecordKind::PlainText => "PlainText",
            RecordKind::VCard => "VCard",
            RecordKind::WiFi => "WiFi",
            RecordKind::AndroidApp => "AndroidApp",
            RecordKind::RawCloned => "RawCloned",
        }
    }

    fn from_code(s: &str) -> Self {
        match s.trim() {
            "PlainText" => RecordKind::PlainText,
            "VCard" => RecordKind::VCard,
            "WiFi" => RecordKind::WiFi,
            "AndroidApp" => RecordKind::AndroidApp,
            "RawCloned" => RecordKind::RawCloned,
            _ => RecordKind::Uri,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct UpdateCheckStatus {
    checking: bool,
    latest_version: Option<String>,
    release_url: Option<String>,
    manual_feedback: Option<(String, bool)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UidCopyFormat {
    Decimal10,
    HexColon,
    HexPlain,
    ReverseHex,
}

impl UidCopyFormat {
    fn label(&self, lang: AppLang) -> &'static str {
        match self {
            UidCopyFormat::Decimal10 => "Decimal 10-Digit (Wiegand)",
            UidCopyFormat::HexColon => "Hex Colon (04:A1:B2:C3)",
            UidCopyFormat::HexPlain => tr(lang, "Hex Polos (04A1B2C3)", "Plain Hex (04A1B2C3)"),
            UidCopyFormat::ReverseHex => "Reverse Hex (C3B2A104)",
        }
    }

    fn as_code(&self) -> &'static str {
        match self {
            UidCopyFormat::Decimal10 => "dec10",
            UidCopyFormat::HexColon => "hex_colon",
            UidCopyFormat::HexPlain => "hex_plain",
            UidCopyFormat::ReverseHex => "rev_hex",
        }
    }

    fn from_code(s: &str) -> Self {
        match s.trim() {
            "hex_colon" => UidCopyFormat::HexColon,
            "hex_plain" => UidCopyFormat::HexPlain,
            "rev_hex" => UidCopyFormat::ReverseHex,
            _ => UidCopyFormat::Decimal10,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HidSuffix {
    Enter,
    Tab,
    None,
}

impl HidSuffix {
    fn label(&self, lang: AppLang) -> &'static str {
        match self {
            HidSuffix::Enter => tr(lang, "Akhiri: ENTER", "Suffix: ENTER"),
            HidSuffix::Tab => tr(lang, "Akhiri: TAB", "Suffix: TAB"),
            HidSuffix::None => tr(lang, "Tanpa Tombol", "No Key"),
        }
    }

    fn badge(&self) -> &'static str {
        match self {
            HidSuffix::Enter => " [ENTER]",
            HidSuffix::Tab => " [TAB]",
            HidSuffix::None => "",
        }
    }

    fn as_code(&self) -> &'static str {
        match self {
            HidSuffix::Enter => "enter",
            HidSuffix::Tab => "tab",
            HidSuffix::None => "none",
        }
    }

    fn from_code(s: &str) -> Self {
        match s.trim() {
            "tab" => HidSuffix::Tab,
            "none" => HidSuffix::None,
            _ => HidSuffix::Enter,
        }
    }
}

#[derive(Clone, Debug)]
struct QcAuditRecord {
    seq_no: usize,
    timestamp: String,
    uid_hex: String,
    expected_payload: String,
    actual_ndef: String,
    lock_status: String,
    status: String,
    note: String,
}

#[derive(Clone, Debug)]
struct QueueItem {
    label: String,
    payload: String,
    secondary: String,
    is_open_wifi: bool,
    kind: RecordKind,
    raw_ndef_msg: Option<Vec<u8>>,
    done: bool,
}

impl QueueItem {
    fn display_summary(&self) -> String {
        if self.kind == RecordKind::VCard {
            summarize_vcard_one_line(&self.payload)
        } else {
            self.payload.clone()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagLockState {
    Writable,
    PasswordProtected(u8),
    OtpLocked,
}

#[derive(Clone, Debug)]
struct InspectedCardInfo {
    uid_hex: String,
    chip_type: String,
    lock_status: String,
    is_locked: bool,
    ndef_summary: String,
    raw_ndef_msg: Option<Vec<u8>>,
    memory_pages: Vec<String>,
}

impl Default for InspectedCardInfo {
    fn default() -> Self {
        Self {
            uid_hex: "-".into(),
            chip_type: "Tempelkan kartu untuk membaca...".into(),
            lock_status: "-".into(),
            is_locked: false,
            ndef_summary: "Belum ada kartu yang dibaca.".into(),
            raw_ndef_msg: None,
            memory_pages: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct SectorBlockRow {
    block_index: usize,
    role: String,
    hex_bytes: String,
    ascii_text: String,
}

#[derive(Clone, Debug)]
struct SectorDumpEntry {
    sector_index: usize,
    unlocked: bool,
    auth_note: String,
    blocks: Vec<SectorBlockRow>,
}

#[derive(Clone, Debug)]
struct SectorAnalysisResult {
    uid_hex: String,
    data_format: String,
    atqa_str: String,
    sak_str: String,
    bcc_status: String,
    sectors_unlocked: usize,
    sectors_total: usize,
    full_spec_report: String,
    sectors: Vec<SectorDumpEntry>,
}

impl Default for SectorAnalysisResult {
    fn default() -> Self {
        Self {
            uid_hex: "-".into(),
            data_format: "-".into(),
            atqa_str: "-".into(),
            sak_str: "-".into(),
            bcc_status: "-".into(),
            sectors_unlocked: 0,
            sectors_total: 0,
            full_spec_report: "Tempelkan kartu ke reader untuk menganalisis spesifikasi ISO 14443-3A, ATQA, SAK, Block 0, dan isi Sector.".into(),
            sectors: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct LogEntry {
    waktu: String,
    uid_hex: String,
    uid_dec: String,
    label: String,
    data: String,
    status: String,
    kind: LogKind,
}

struct SharedState {
    hardware_id: String,
    guard_token: u64,
    show_upgrade_modal: bool,
    upgrade_reason: String,
    license_input: String,
    license_error: String,

    lang: AppLang,
    mode: WorkMode,
    erase_once_armed: bool,
    erase_tab_armed: bool,
    erase_continuous: bool,
    force_rescan: bool,
    status_banner: (String, LogKind),

    available_readers: Vec<String>,
    selected_reader: Option<String>,
    reader_profile: String,

    selected_preset: RecordPreset,
    selected_scheme: UrlScheme,
    chip_target_preset: ChipTargetPreset,
    manual_input: String,
    manual_label: String,
    batch_gen_start: usize,
    batch_gen_count: usize,
    wifi_auth: WiFiAuthType,
    wifi_password: String,
    vcard_org: String,
    vcard_phone: String,
    vcard_email: String,
    vcard_website: String,
    vcard_address: String,

    queue: Vec<QueueItem>,
    current_idx: usize,
    prevent_duplicate_uid: bool,
    repeat_single_url: bool,
    lock_after_write: bool,
    show_lock_confirm_modal: bool,
    written_uids: HashSet<String>,

    ntag_pwd_enable: bool,
    ntag_pwd_text: String,
    ntag_remove_pwd_armed: bool,

    qc_expected_text: String,
    qc_require_locked: bool,
    qc_match_queue: bool,
    qc_audit_idx: usize,
    qc_pass_count: usize,
    qc_fail_count: usize,
    qc_last_verdict: String,
    qc_audit_records: Vec<QcAuditRecord>,

    inspected: InspectedCardInfo,

    sector_sub_view: SectorSubView,
    sector_filter: SectorFilter,
    custom_keys_text: String,
    sector_analysis: SectorAnalysisResult,
    cuid_target_uid_hex: String,
    cuid_write_armed: bool,
    restore_dump_armed: bool,
    skip_sector_trailer_restore: bool,

    last_uid_hex: String,
    last_uid_plain: String,
    last_uid_rev_hex: String,
    last_uid_dec: String,
    last_chip_info: String,
    last_max_bytes: usize,

    auto_copy_format: UidCopyFormat,
    auto_copy_uid: bool,
    hid_keyboard_mode: bool,
    hid_suffix: HidSuffix,
    hid_prefix: String,
    hid_custom_suffix: String,
    webhook_enabled: bool,
    webhook_url: String,
    sound_enabled: bool,
    pending_clipboard: Option<String>,
    recoverable_session: Option<(Vec<QueueItem>, usize)>,
    update_status: Arc<Mutex<UpdateCheckStatus>>,

    logs: Vec<LogEntry>,
}

impl SharedState {
    fn new() -> Self {
        let hw_id = lic_get_hwid();
        let guard = lic_guard_token(&hw_id);

        let mut st = Self {
            hardware_id: hw_id,
            guard_token: guard,
            show_upgrade_modal: false,
            upgrade_reason: String::new(),
            license_input: String::new(),
            license_error: String::new(),

            lang: AppLang::Id,
            mode: WorkMode::BatchEncode,
            erase_once_armed: false,
            erase_tab_armed: false,
            erase_continuous: false,
            force_rescan: false,
            status_banner: (default_ready_banner(AppLang::Id), LogKind::ReadOk),

            available_readers: Vec::new(),
            selected_reader: None,
            reader_profile: "Universal PC/SC".into(),

            selected_preset: RecordPreset::WebsiteUrl,
            selected_scheme: UrlScheme::Https,
            chip_target_preset: ChipTargetPreset::AutoDetect,
            manual_input: String::new(),
            manual_label: String::new(),
            batch_gen_start: 1,
            batch_gen_count: 10,
            wifi_auth: WiFiAuthType::Wpa2Personal,
            wifi_password: String::new(),
            vcard_org: String::new(),
            vcard_phone: String::new(),
            vcard_email: String::new(),
            vcard_website: String::new(),
            vcard_address: String::new(),

            queue: Vec::new(),
            current_idx: 0,
            prevent_duplicate_uid: true,
            repeat_single_url: false,
            lock_after_write: false,
            show_lock_confirm_modal: false,
            written_uids: HashSet::new(),

            ntag_pwd_enable: false,
            ntag_pwd_text: String::new(),
            ntag_remove_pwd_armed: false,

            qc_expected_text: String::new(),
            qc_require_locked: false,
            qc_match_queue: false,
            qc_audit_idx: 0,
            qc_pass_count: 0,
            qc_fail_count: 0,
            qc_last_verdict: "Belum ada kartu yang diuji QC.".into(),
            qc_audit_records: Vec::new(),

            inspected: InspectedCardInfo::default(),

            sector_sub_view: SectorSubView::SpecReport,
            sector_filter: SectorFilter::AllSectors,
            custom_keys_text: DEFAULT_MIFARE_KEYS_TEXT.to_string(),
            sector_analysis: SectorAnalysisResult::default(),
            cuid_target_uid_hex: String::new(),
            cuid_write_armed: false,
            restore_dump_armed: false,
            skip_sector_trailer_restore: true,

            last_uid_hex: "-".into(),
            last_uid_plain: "-".into(),
            last_uid_rev_hex: "-".into(),
            last_uid_dec: "-".into(),
            last_chip_info: "Belum ada kartu terdeteksi".into(),
            last_max_bytes: 0,

            auto_copy_format: UidCopyFormat::Decimal10,
            auto_copy_uid: false,
            hid_keyboard_mode: false,
            hid_suffix: HidSuffix::Enter,
            hid_prefix: String::new(),
            hid_custom_suffix: String::new(),
            webhook_enabled: false,
            webhook_url: "http://127.0.0.1:8080/nfc-tap".into(),
            sound_enabled: true,
            pending_clipboard: None,
            recoverable_session: None,
            update_status: Arc::new(Mutex::new(UpdateCheckStatus::default())),

            logs: Vec::new(),
        };

        load_persisted_settings(&mut st);
        st.recoverable_session = load_recoverable_queue_session();
        spawn_update_check(Arc::clone(&st.update_status), false);
        st.status_banner = (default_ready_banner(st.lang), LogKind::ReadOk);
        st
    }

    fn is_pro(&self) -> bool {
        let expected = lic_guard_token(&self.hardware_id);
        self.guard_token != 0 && expected != 0 && self.guard_token == expected
    }

    fn require_pro(&mut self, feature_name: &str) -> bool {
        if self.is_pro() {
            true
        } else {
            self.upgrade_reason = match self.lang {
                AppLang::Id => format!("Fitur '{}' tersedia pada versi PRO EDITION.", feature_name),
                AppLang::En => format!("Feature '{}' is available in PRO EDITION.", feature_name),
            };
            self.show_upgrade_modal = true;
            false
        }
    }
}

fn default_ready_banner(lang: AppLang) -> String {
    tr(
        lang,
        "SIAP DIGUNAKAN: Pilih jenis data, ketik konten, lalu tempelkan kartu NFC ke reader.",
        "READY TO USE: Choose data type, enter content, then tap an NFC tag on the reader.",
    )
    .to_string()
}

fn settings_file_path() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
    let mut path = PathBuf::from(base);
    path.push("Intelizer");
    let _ = fs::create_dir_all(&path);
    path.push("nfc_studio_settings.cfg");
    path
}

fn save_persisted_settings(st: &SharedState) {
    let payload = format!(
        "lang={}\nformat={}\nauto_copy={}\nhid_suffix={}\nhid_prefix={}\nhid_custom_suffix={}\nwebhook_url={}\nsound={}\n",
        st.lang.as_code(),
        st.auto_copy_format.as_code(),
        st.auto_copy_uid,
        st.hid_suffix.as_code(),
        st.hid_prefix,
        st.hid_custom_suffix,
        st.webhook_url,
        st.sound_enabled
    );
    let _ = fs::write(settings_file_path(), payload);
}

fn load_persisted_settings(st: &mut SharedState) {
    if let Ok(content) = fs::read_to_string(settings_file_path()) {
        for line in content.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "lang" => st.lang = AppLang::from_code(v),
                    "format" => st.auto_copy_format = UidCopyFormat::from_code(v),
                    "auto_copy" => st.auto_copy_uid = v.trim() == "true",
                    "hid_suffix" => st.hid_suffix = HidSuffix::from_code(v),
                    "hid_prefix" => st.hid_prefix = v.to_string(),
                    "hid_custom_suffix" => st.hid_custom_suffix = v.to_string(),
                    "webhook_url" if !v.trim().is_empty() => st.webhook_url = v.trim().to_string(),
                    "sound" => st.sound_enabled = v.trim() != "false",
                    _ => {}
                }
            }
        }
    }
}

const APP_CURRENT_VERSION: &str = "1.3.0";
const OFFICIAL_RELEASE_URL: &str = "https://intelizer.lynk.id/p/tulis-ribuan-kartu-nfc-sekali-klik-dari-pc";
const GITHUB_UPDATE_API_URL: &str = "https://api.github.com/repos/erikerik146-crypto/universal-nfc-batch-studio/releases/latest";

fn queue_session_file_path() -> PathBuf {
    let base = settings_file_path();
    if let Some(dir) = base.parent() {
        dir.join("queue_session_v13.csv")
    } else {
        PathBuf::from("queue_session_v13.csv")
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean = hex.trim();
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let val = u8::from_str_radix(pair, 16).ok()?;
        out.push(val);
        i += 2;
    }
    Some(out)
}

fn save_queue_session(queue: &[QueueItem], current_idx: usize) {
    if queue.len() <= 1 || current_idx >= queue.len() {
        clear_queue_session();
        return;
    }
    let path = queue_session_file_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut wtr) = WriterBuilder::new().from_path(&path) {
        let _ = wtr.write_record([
            "current_idx",
            "label",
            "payload",
            "secondary",
            "is_open_wifi",
            "kind",
            "raw_hex",
            "done",
        ]);
        for item in queue {
            let raw_hex = item
                .raw_ndef_msg
                .as_deref()
                .map(encode_hex_lower)
                .unwrap_or_default();
            let _ = wtr.write_record([
                current_idx.to_string(),
                item.label.clone(),
                item.payload.clone(),
                item.secondary.clone(),
                if item.is_open_wifi { "1".into() } else { "0".into() },
                item.kind.as_code().to_string(),
                raw_hex,
                if item.done { "1".into() } else { "0".into() },
            ]);
        }
        let _ = wtr.flush();
    }
}

fn clear_queue_session() {
    let _ = fs::remove_file(queue_session_file_path());
}

fn load_recoverable_queue_session() -> Option<(Vec<QueueItem>, usize)> {
    let path = queue_session_file_path();
    if !path.exists() {
        return None;
    }
    let mut rdr = ReaderBuilder::new()
        .has_headers(true)
        .trim(Trim::None)
        .from_path(&path)
        .ok()?;

    let mut items = Vec::new();
    let mut saved_idx: usize = 0;

    for rec in rdr.records().flatten() {
        if let Some(idx_str) = rec.get(0) {
            if let Ok(parsed) = idx_str.trim().parse::<usize>() {
                saved_idx = parsed;
            }
        }
        let label = rec.get(1).unwrap_or("").to_string();
        let payload = rec.get(2).unwrap_or("").to_string();
        let secondary = rec.get(3).unwrap_or("").to_string();
        let is_open_wifi = rec.get(4).unwrap_or("0").trim() == "1";
        let kind = RecordKind::from_code(rec.get(5).unwrap_or("Uri"));
        let raw_ndef_msg = rec.get(6).and_then(decode_hex_bytes);
        let done = rec.get(7).unwrap_or("0").trim() == "1";

        if !payload.is_empty() || raw_ndef_msg.is_some() {
            items.push(QueueItem {
                label,
                payload,
                secondary,
                is_open_wifi,
                kind,
                raw_ndef_msg,
                done,
            });
        }
    }

    if items.len() > 1 && saved_idx < items.len() {
        Some((items, saved_idx))
    } else {
        clear_queue_session();
        None
    }
}

fn parse_semver_tuple(ver: &str) -> Option<(u32, u32, u32)> {
    let clean = ver.trim().trim_start_matches(['v', 'V']);
    let main_part = clean.split('-').next().unwrap_or(clean);
    let mut parts = main_part.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let key_pos = json.find(&needle)?;
    let after_key = &json[key_pos + needle.len()..];
    let colon_pos = after_key.find(':')?;
    let after_colon = after_key[colon_pos + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let content = &after_colon[1..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in content.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn open_external_url(url: &str) {
    let _ = Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
}

fn spawn_update_check(status_arc: Arc<Mutex<UpdateCheckStatus>>, manual_trigger: bool) {
    {
        let mut st = status_arc.lock().unwrap();
        if st.checking {
            return;
        }
        st.checking = true;
        if manual_trigger {
            st.manual_feedback = None;
        }
    }

    thread::spawn(move || {
        let agent_header = format!("Universal-NFC-Batch-Studio/{}", APP_CURRENT_VERSION);
        let res = ureq::get(GITHUB_UPDATE_API_URL)
            .set("User-Agent", &agent_header)
            .set("Accept", "application/vnd.github+json")
            .timeout(Duration::from_secs(4))
            .call();

        let cur_tuple = parse_semver_tuple(APP_CURRENT_VERSION).unwrap_or((1, 3, 0));
        let mut st = status_arc.lock().unwrap();
        st.checking = false;

        match res {
            Ok(resp) => {
                if let Ok(body) = resp.into_string() {
                    if let Some(tag) = extract_json_string_field(&body, "tag_name") {
                        let remote_ver = tag.trim().trim_start_matches(['v', 'V']).to_string();
                        let html_url = extract_json_string_field(&body, "html_url")
                            .unwrap_or_else(|| OFFICIAL_RELEASE_URL.to_string());
                        if let Some(rem_tuple) = parse_semver_tuple(&remote_ver) {
                            if rem_tuple > cur_tuple {
                                st.latest_version = Some(remote_ver.clone());
                                st.release_url = Some(html_url);
                                if manual_trigger {
                                    st.manual_feedback = Some((
                                        format!("Pembaruan tersedia: v{} (Klik tombol Update di atas).", remote_ver),
                                        true,
                                    ));
                                }
                                return;
                            }
                        }
                    }
                }
                if manual_trigger {
                    st.manual_feedback = Some((
                        format!("Aplikasi sudah versi terbaru (v{}).", APP_CURRENT_VERSION),
                        true,
                    ));
                }
            }
            Err(_) => {
                if manual_trigger {
                    st.manual_feedback = Some((
                        format!(
                            "Versi terpasang: v{}. Tidak dapat terhubung ke server update (mode offline).",
                            APP_CURRENT_VERSION
                        ),
                        false,
                    ));
                }
            }
        }
    });
}

fn preview_uid_sample(st: &SharedState) -> String {
    match st.auto_copy_format {
        UidCopyFormat::HexColon => {
            if st.last_uid_hex != "-" {
                st.last_uid_hex.clone()
            } else {
                "04:A1:B2:C3".into()
            }
        }
        UidCopyFormat::HexPlain => {
            if st.last_uid_plain != "-" {
                st.last_uid_plain.clone()
            } else {
                "04A1B2C3".into()
            }
        }
        UidCopyFormat::ReverseHex => {
            if st.last_uid_rev_hex != "-" {
                st.last_uid_rev_hex.clone()
            } else {
                "C3B2A104".into()
            }
        }
        UidCopyFormat::Decimal10 => {
            if st.last_uid_dec != "-" {
                st.last_uid_dec.clone()
            } else {
                "3274875140".into()
            }
        }
    }
}

fn format_hid_payload(prefix: &str, uid: &str, suffix: &str) -> String {
    format!("{}{}{}", prefix, uid, suffix)
}

/// Menggambar logo resmi Intelizer Project (orbit kurva-S sirkuit pink magenta)
/// tepat di sebelah kiri judul aplikasi tanpa ketergantungan aset eksternal.
fn draw_app_logo(ui: &mut egui::Ui, size: f32) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();

    let pink = egui::Color32::from_rgb(255, 30, 138);
    let pink_glow = egui::Color32::from_rgba_unmultiplied(255, 30, 138, 42);
    let bg = egui::Color32::from_rgb(10, 15, 25);

    // Latar belakang persegi membulat gelap
    painter.rect_filled(rect, egui::Rounding::same(8.0), bg);
    painter.rect_stroke(
        rect,
        egui::Rounding::same(8.0),
        egui::Stroke::new(1.3_f32, egui::Color32::from_rgba_unmultiplied(255, 30, 138, 120)),
    );

    let c = rect.center();
    let r = size * 0.36;

    // Halo lembut di tengah
    painter.circle_filled(c, r * 0.85, pink_glow);

    // Lingkaran orbit luar
    painter.circle_stroke(c, r, egui::Stroke::new((size * 0.068).max(1.8), pink));

    // Kurva-S sirkuit di dalam orbit
    let pts = [
        egui::pos2(c.x + r * 0.62, c.y - r * 0.62),
        egui::pos2(c.x + r * 0.12, c.y - r * 0.72),
        egui::pos2(c.x - r * 0.38, c.y - r * 0.25),
        egui::pos2(c.x + r * 0.38, c.y + r * 0.25),
        egui::pos2(c.x - r * 0.12, c.y + r * 0.72),
        egui::pos2(c.x - r * 0.62, c.y + r * 0.62),
    ];
    painter.add(egui::Shape::line(
        pts.to_vec(),
        egui::Stroke::new((size * 0.072).max(2.0), pink),
    ));

    // Dua titik node sirkuit (kanan atas & kiri bawah)
    let dot_r = (size * 0.095).max(2.6);
    painter.circle_filled(pts[0], dot_r, pink);
    painter.circle_filled(pts[5], dot_r, pink);

    response.on_hover_text("Intelizer Project • Universal NFC Batch Studio");
}

fn draw_preset_logo(ui: &mut egui::Ui, preset: RecordPreset, size: f32) {
    let (tag, bg) = preset.badge_info();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size + 8.0, size), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, egui::Rounding::same(6.0), bg);
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        tag,
        egui::FontId::proportional((size * 0.44).max(11.5)),
        egui::Color32::WHITE,
    );
}

fn pill_status_badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.14))
        .stroke(egui::Stroke::new(1.3_f32, color))
        .rounding(egui::Rounding::same(999.0))
        .inner_margin(egui::Margin::symmetric(12.0, 3.0))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(text)
                    .size(12.5)
                    .strong()
                    .color(color),
            );
        });
}

fn card_frame(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::group(ui.style())
        .fill(BG_CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
}

// Palet Tombol Komersial 60-30-10 (Slate Netral yang Tenang + 1 Aksen Sky Blue)
const BTN_BG_IDLE: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);       // Slate 800 (#1E293B)
const BTN_BG_HOVER: egui::Color32 = egui::Color32::from_rgb(42, 56, 78);      // Slate 750 Hover (#2A384E)
const BTN_BG_ACTIVE: egui::Color32 = egui::Color32::from_rgb(22, 32, 48);     // Slate 850 Active
const BTN_BORDER_IDLE: egui::Color32 = egui::Color32::from_rgb(71, 85, 105);  // Slate 600 (#475569)
const BTN_TEXT_CRISP: egui::Color32 = egui::Color32::from_rgb(241, 245, 249); // Slate 100 (#F1F5F9)

// Utilitas & Aksi Sekunder diseragamkan ke Slate Netral agar bebas efek pelangi
const BTN_COBALT_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);
const BTN_COBALT_BDR: egui::Color32 = egui::Color32::from_rgb(71, 85, 105);

const BTN_ROYAL_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);
const BTN_ROYAL_BDR: egui::Color32 = egui::Color32::from_rgb(71, 85, 105);

const BTN_TEAL_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);
const BTN_TEAL_BDR: egui::Color32 = egui::Color32::from_rgb(71, 85, 105);

// Reset / Caution: Slate netral dengan aksen border hangat halus (bukan blok oranye penuh)
const BTN_AMBER_BG: egui::Color32 = egui::Color32::from_rgb(36, 39, 48);
const BTN_AMBER_BDR: egui::Color32 = egui::Color32::from_rgb(146, 114, 68);

// Destructive (Kosongkan / Bersihkan / Batal): Subtle Muted Rose Tint (tidak mencolok)
const BTN_CRIMSON_BG: egui::Color32 = egui::Color32::from_rgb(56, 26, 36);
const BTN_CRIMSON_BDR: egui::Color32 = egui::Color32::from_rgb(159, 64, 86);
const BTN_CRIMSON_TEXT: egui::Color32 = egui::Color32::from_rgb(254, 205, 211);

fn styled_action_btn<'a>(
    text: impl Into<String>,
    fill: egui::Color32,
    border: egui::Color32,
    size: f32,
) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(size)
            .strong()
            .color(BTN_TEXT_CRISP),
    )
    .fill(fill)
    .stroke(egui::Stroke::new(1.0_f32, border))
}

fn styled_destructive_btn<'a>(text: impl Into<String>, size: f32) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(size)
            .strong()
            .color(BTN_CRIMSON_TEXT),
    )
    .fill(BTN_CRIMSON_BG)
    .stroke(egui::Stroke::new(1.0_f32, BTN_CRIMSON_BDR))
}

fn ui_cobalt_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_COBALT_BG, BTN_COBALT_BDR, 14.5))
}

fn ui_cobalt_small_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_COBALT_BG, BTN_COBALT_BDR, 13.0))
}

fn ui_royal_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_ROYAL_BG, BTN_ROYAL_BDR, 14.5))
}

fn ui_teal_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_TEAL_BG, BTN_TEAL_BDR, 14.5))
}

fn ui_amber_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_AMBER_BG, BTN_AMBER_BDR, 14.5))
}

fn ui_amber_small_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_action_btn(text, BTN_AMBER_BG, BTN_AMBER_BDR, 13.0))
}

fn ui_crimson_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_destructive_btn(text, 14.5))
}

fn ui_crimson_small_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(styled_destructive_btn(text, 13.0))
}

const BTN_OUTLINED_BG: egui::Color32 = egui::Color32::from_rgb(30, 41, 59);     // Slate 800
const BTN_OUTLINED_BDR: egui::Color32 = egui::Color32::from_rgb(82, 102, 128);  // Slate 500-600
const BTN_OUTLINED_TEXT: egui::Color32 = egui::Color32::from_rgb(241, 245, 249);

const BTN_NEUTRAL_BG: egui::Color32 = egui::Color32::from_rgb(24, 34, 53);      // Slate 850
const BTN_NEUTRAL_BDR: egui::Color32 = egui::Color32::from_rgb(60, 75, 98);     // Subtle Slate Border
const BTN_NEUTRAL_TEXT: egui::Color32 = egui::Color32::from_rgb(203, 213, 225); // Slate 300

fn ui_outlined_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text.into())
                .size(14.5)
                .strong()
                .color(BTN_OUTLINED_TEXT),
        )
        .fill(BTN_OUTLINED_BG)
        .stroke(egui::Stroke::new(1.3_f32, BTN_OUTLINED_BDR)),
    )
}

fn ui_outlined_small_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text.into())
                .size(13.0)
                .strong()
                .color(BTN_OUTLINED_TEXT),
        )
        .fill(BTN_OUTLINED_BG)
        .stroke(egui::Stroke::new(1.2_f32, BTN_OUTLINED_BDR)),
    )
}

fn ui_neutral_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text.into())
                .size(14.5)
                .strong()
                .color(BTN_NEUTRAL_TEXT),
        )
        .fill(BTN_NEUTRAL_BG)
        .stroke(egui::Stroke::new(1.2_f32, BTN_NEUTRAL_BDR)),
    )
}

fn ui_neutral_small_btn(ui: &mut egui::Ui, text: impl Into<String>) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(text.into())
                .size(13.0)
                .strong()
                .color(BTN_NEUTRAL_TEXT),
        )
        .fill(BTN_NEUTRAL_BG)
        .stroke(egui::Stroke::new(1.1_f32, BTN_NEUTRAL_BDR)),
    )
}

/// Checkbox persegi kontras tinggi (pengganti checkbox bawaan) agar status aktif/nonaktif
/// terbaca jelas di seluruh panel dark mode.
fn ui_square_checkbox(
    ui: &mut egui::Ui,
    checked: &mut bool,
    label: impl Into<egui::WidgetText>,
) -> egui::Response {
    let mut response = ui
        .horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 7.0;
            let box_size = egui::vec2(17.0, 17.0);
            let (rect, box_resp) = ui.allocate_exact_size(box_size, egui::Sense::click());
            let lbl_resp = ui.add(egui::Label::new(label).selectable(false).sense(egui::Sense::click()));
            let combined = box_resp.union(lbl_resp);

            let hovered = combined.hovered();
            let rounding = egui::Rounding::same(3.5);
            let painter = ui.painter();

            if *checked {
                let fill = if hovered {
                    egui::Color32::from_rgb(96, 205, 255)
                } else {
                    ACCENT_PRIMARY
                };
                painter.rect_filled(rect, rounding, fill);
                painter.rect_stroke(
                    rect,
                    rounding,
                    egui::Stroke::new(1.4_f32, egui::Color32::from_rgb(186, 230, 253)),
                );
                let stroke = egui::Stroke::new(2.2_f32, egui::Color32::from_rgb(11, 18, 32));
                let p1 = egui::pos2(rect.left() + 3.8, rect.center().y + 0.3);
                let p2 = egui::pos2(rect.left() + 7.2, rect.bottom() - 4.0);
                let p3 = egui::pos2(rect.right() - 3.6, rect.top() + 4.2);
                painter.line_segment([p1, p2], stroke);
                painter.line_segment([p2, p3], stroke);
            } else {
                let fill = if hovered {
                    egui::Color32::from_rgb(24, 38, 64)
                } else {
                    egui::Color32::from_rgb(12, 20, 34)
                };
                let bdr = if hovered {
                    ACCENT_PRIMARY
                } else {
                    egui::Color32::from_rgb(92, 118, 162)
                };
                painter.rect_filled(rect, rounding, fill);
                painter.rect_stroke(rect, rounding, egui::Stroke::new(1.5_f32, bdr));
            }

            combined
        })
        .inner;

    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }
    response
}

fn configure_styles(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_DARK;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = egui::Color32::from_rgb(15, 23, 42); // Slate 900 untuk TextEdit

    let btn_rounding = egui::Rounding::same(6.0);

    // State normal: Slate 800 netral dengan hairline border yang tenang
    visuals.widgets.inactive.weak_bg_fill = BTN_BG_IDLE;
    visuals.widgets.inactive.bg_fill = BTN_BG_IDLE;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BTN_BORDER_IDLE);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, BTN_TEXT_CRISP);
    visuals.widgets.inactive.rounding = btn_rounding;

    // State hover: Slate 750 + aksen border Sky Blue halus
    visuals.widgets.hovered.weak_bg_fill = BTN_BG_HOVER;
    visuals.widgets.hovered.bg_fill = BTN_BG_HOVER;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.2_f32, ACCENT_PRIMARY);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, egui::Color32::WHITE);
    visuals.widgets.hovered.rounding = btn_rounding;

    // State ditekan
    visuals.widgets.active.weak_bg_fill = BTN_BG_ACTIVE;
    visuals.widgets.active.bg_fill = BTN_BG_ACTIVE;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.3_f32, ACCENT_PRIMARY);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, egui::Color32::WHITE);
    visuals.widgets.active.rounding = btn_rounding;

    // Dropdown terbuka
    visuals.widgets.open.weak_bg_fill = BTN_BG_HOVER;
    visuals.widgets.open.bg_fill = BTN_BG_HOVER;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.2_f32, ACCENT_PRIMARY);
    visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0_f32, egui::Color32::WHITE);
    visuals.widgets.open.rounding = btn_rounding;

    // State disabled / noninteractive netral Slate
    visuals.widgets.noninteractive.weak_bg_fill = egui::Color32::from_rgb(24, 34, 53);
    visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(24, 34, 53);
    visuals.widgets.noninteractive.bg_stroke =
        egui::Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke =
        egui::Stroke::new(1.0_f32, TEXT_MUTED);
    visuals.widgets.noninteractive.rounding = btn_rounding;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::proportional(14.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::proportional(16.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::proportional(15.5),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::monospace(15.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::proportional(22.0),
    );
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.interact_size.y = 29.0;
    ctx.set_style(style);
}

struct NfcBatchApp {
    state: Arc<Mutex<SharedState>>,
    initial_maximized_sent: bool,
    is_fullscreen: bool,
}

impl NfcBatchApp {
    fn new() -> Self {
        let state = Arc::new(Mutex::new(SharedState::new()));
        let worker_state = Arc::clone(&state);
        thread::spawn(move || {
            reader_worker_loop(worker_state);
        });
        Self {
            state,
            initial_maximized_sent: false,
            is_fullscreen: false,
        }
    }
}

impl eframe::App for NfcBatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(120));

        // Pastikan jendela langsung maximize penuh pada frame pertama di Windows
        if !self.initial_maximized_sent {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
            self.initial_maximized_sent = true;
        }

        // Pintasan keyboard F11 untuk toggle Fullscreen, dan Esc untuk keluar Fullscreen
        if ctx.input(|i| i.key_pressed(egui::Key::F11)) {
            self.is_fullscreen = !self.is_fullscreen;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.is_fullscreen));
        } else if self.is_fullscreen && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.is_fullscreen = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
        }

        let mut st = self.state.lock().unwrap();
        let is_pro = st.is_pro();
        let lang = st.lang;

        if let Some(clip) = st.pending_clipboard.take() {
            ctx.copy_text(clip);
        }

        // MODAL INFO LISENSI & AKTIVASI PRO (KOMERSIAL)
        if st.show_upgrade_modal {
            egui::Window::new(tr(
                lang,
                "Lisensi & Aktivasi Universal NFC Batch Studio PRO",
                "Universal NFC Batch Studio PRO License & Activation",
            ))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(640.0);

                ui.horizontal(|ui| {
                    pill_status_badge(
                        ui,
                        if is_pro {
                            tr(lang, "STATUS: PRO EDITION AKTIF", "STATUS: PRO EDITION ACTIVE")
                        } else {
                            tr(lang, "LISENSI PERMANEN • AKTIVASI OFFLINE RSA-1024", "LIFETIME LICENSE • OFFLINE RSA-1024")
                        },
                        if is_pro { ACCENT_SUCCESS } else { ACCENT_PRO },
                    );
                });

                if !st.upgrade_reason.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(match lang {
                            AppLang::Id => format!("Fitur Terkunci: {}", st.upgrade_reason),
                            AppLang::En => format!("Locked Feature: {}", st.upgrade_reason),
                        })
                        .size(15.0)
                        .strong()
                        .color(ACCENT_WARN),
                    );
                }

                ui.add_space(8.0);

                // Perbandingan Ringkas Free vs PRO Edition
                ui.columns(2, |cols| {
                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(15, 23, 38))
                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(10.0))
                        .show(&mut cols[0], |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new("FREE EDITION")
                                        .size(14.0)
                                        .strong()
                                        .color(ACCENT_PRIMARY),
                                );
                                ui.add_space(4.0);
                                for item in [
                                    tr(lang, "✓ Tulis & Hapus NDEF Satuan", "✓ Single-Tag NDEF Write & Erase"),
                                    tr(lang, "✓ Baca & Duplikat NDEF Kartu", "✓ Read & Duplicate Tag NDEF"),
                                    tr(lang, "✓ Cek Spesifikasi ISO & Sector 0", "✓ ISO Spec & Sector 0 Inspector"),
                                    tr(lang, "✓ Pencatat UID Live & Auto-Copy", "✓ Live UID Logger & Auto-Copy"),
                                ] {
                                    ui.label(egui::RichText::new(item).size(13.0).color(TEXT_MUTED));
                                }
                            });
                        });

                    egui::Frame::none()
                        .fill(egui::Color32::from_rgb(26, 20, 46))
                        .stroke(egui::Stroke::new(1.2_f32, ACCENT_PRO))
                        .rounding(egui::Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(10.0))
                        .show(&mut cols[1], |ui| {
                            ui.set_width(ui.available_width());
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new("PRO EDITION (FULL COMMERCIAL)")
                                        .size(14.0)
                                        .strong()
                                        .color(ACCENT_PRO),
                                );
                                ui.add_space(4.0);
                                for item in [
                                    tr(lang, "★ Antrean Batch & Impor/Ekspor CSV", "★ Batch Queue & Multi-Region CSV"),
                                    tr(lang, "★ Dynamic {UID} & {UID_REV} Mirroring", "★ Dynamic {UID} & {UID_REV} Mirroring"),
                                    tr(lang, "★ Password NTAG213/215/216 (PWD/PACK)", "★ NTAG213/215/216 Password (PWD/PACK)"),
                                    tr(lang, "★ Full Sector Dump, Write & CUID Clone", "★ Full Sector Dump, Write & CUID Clone"),
                                    tr(lang, "★ Verifikasi QC, Keyboard HID & Webhook", "★ QC Verify, HID Keyboard & Webhook"),
                                ] {
                                    ui.label(
                                        egui::RichText::new(item)
                                            .size(13.0)
                                            .color(egui::Color32::from_rgb(236, 242, 252)),
                                    );
                                }
                            });
                        });
                });

                ui.add_space(10.0);

                // Kotak Hardware ID Perangkat
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(13, 21, 35))
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            egui::RichText::new(tr(
                                lang,
                                "Hardware ID Perangkat (kirimkan ID ini untuk penerbitan kunci lisensi):",
                                "Device Hardware ID (provide this ID for license key issuance):",
                            ))
                            .size(13.5)
                            .color(TEXT_MUTED),
                        );
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(&st.hardware_id)
                                    .monospace()
                                    .size(18.5)
                                    .strong()
                                    .color(ACCENT_WARN),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui_outlined_small_btn(
                                    ui,
                                    tr(lang, "Salin Hardware ID", "Copy Hardware ID"),
                                )
                                .clicked()
                                {
                                    ctx.copy_text(st.hardware_id.clone());
                                    st.status_banner = (
                                        tr(
                                            lang,
                                            "Hardware ID disalin ke clipboard.",
                                            "Hardware ID copied to clipboard.",
                                        )
                                        .into(),
                                        LogKind::ReadOk,
                                    );
                                }
                            });
                        });
                    });

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "Masukkan License Key RSA-1024:",
                        "Enter RSA-1024 License Key:",
                    ))
                    .size(14.0)
                    .color(TEXT_MUTED),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut st.license_input)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text(tr(
                            lang,
                            "Tempel License Key RSA-1024 Anda di sini...",
                            "Paste your RSA-1024 License Key here...",
                        )),
                );
                if !st.license_error.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(&st.license_error)
                            .size(14.0)
                            .color(ACCENT_DANGER)
                            .strong(),
                    );
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let act_btn = egui::Button::new(
                        egui::RichText::new(tr(
                            lang,
                            "Aktifkan Lisensi PRO",
                            "Activate PRO License",
                        ))
                        .size(15.0)
                        .strong()
                        .color(egui::Color32::from_rgb(15, 23, 42)),
                    )
                    .fill(ACCENT_SUCCESS)
                    .stroke(egui::Stroke::new(
                        1.2_f32,
                        egui::Color32::from_rgb(134, 239, 172),
                    ));

                    if ui.add(act_btn).clicked() {
                        let hw = st.hardware_id.clone();
                        let key = st.license_input.trim().to_string();
                        if lic_verify(&hw, &key) {
                            match lic_save(&key) {
                                Ok(_) => {
                                    st.guard_token = lic_guard_token(&hw);
                                    st.license_error.clear();
                                    st.show_upgrade_modal = false;
                                    st.status_banner = (
                                        tr(
                                            lang,
                                            "LISENSI PRO AKTIF! Seluruh fitur industri & batch telah dibuka.",
                                            "PRO LICENSE ACTIVE! All industrial & batch features are now unlocked.",
                                        )
                                        .into(),
                                        LogKind::WriteOk,
                                    );
                                }
                                Err(e) => st.license_error = e,
                            }
                        } else {
                            st.license_error = tr(
                                lang,
                                "License Key tidak valid untuk Hardware ID ini.",
                                "Invalid License Key for this Hardware ID.",
                            )
                            .into();
                        }
                    }

                    if ui_neutral_btn(
                        ui,
                        if is_pro {
                            tr(lang, "Tutup", "Close")
                        } else {
                            tr(lang, "Lanjut Mode Gratis", "Continue in Free Mode")
                        },
                    )
                    .clicked()
                    {
                        st.show_upgrade_modal = false;
                        st.license_error.clear();
                    }
                });
            });
        }

        // MODAL KONFIRMASI KUNCI PERMANEN (READ-ONLY)
        if st.show_lock_confirm_modal {
            egui::Window::new(tr(
                lang,
                "Konfirmasi Kunci Permanen (Read-Only)",
                "Confirm Permanent Lock (Read-Only)",
            ))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "PERINGATAN KERAS: Penguncian permanen (OTP Lock Bits) TIDAK DAPAT DIBATALKAN!",
                        "CRITICAL WARNING: Permanent locking (OTP Lock Bits) CANNOT BE UNDONE!",
                    ))
                    .size(16.0)
                    .strong()
                    .color(ACCENT_DANGER),
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "Setelah kartu NTAG213/215/216 ditulis dengan opsi ini aktif, isi kartu tidak akan pernah bisa diubah atau dihapus selamanya.",
                        "Once an NTAG213/215/216 tag is written with this option enabled, its data can never be modified or erased again.",
                    ))
                    .size(15.0),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let yes_btn = egui::Button::new(
                        egui::RichText::new(tr(
                            lang,
                            "Ya, Aktifkan Kunci Permanen",
                            "Yes, Enable Permanent Lock",
                        ))
                        .size(15.5)
                        .strong()
                        .color(egui::Color32::WHITE),
                    )
                    .fill(egui::Color32::from_rgb(220, 38, 38)).stroke(egui::Stroke::new(1.2_f32, egui::Color32::from_rgb(252, 165, 165)));

                    if ui.add(yes_btn).clicked() {
                        st.lock_after_write = true;
                        st.show_lock_confirm_modal = false;
                    }
                    if ui_crimson_btn(ui, tr(lang, "Batal", "Cancel")).clicked() {
                        st.lock_after_write = false;
                        st.show_lock_confirm_modal = false;
                    }
                });
            });
        }

        let mut settings_dirty = false;

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_DARK)
                    .inner_margin(egui::Margin::same(10.0)),
            )
            .show(ctx, |ui| {
                // 1. HEADER & NAVIGASI UTAMA + LOGO INTELIZER + TOGGLE BAHASA [ ID | EN ]
                egui::Frame::group(ui.style())
                    .fill(BG_CARD)
                    .stroke(egui::Stroke::new(1.2_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(10.0))
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            // Logo aplikasi di sebelah kiri judul utama
                            draw_app_logo(ui, 30.0);
                            ui.add_space(2.0);

                            // Judul aplikasi dibiarkan tetap "UNIVERSAL NFC BATCH STUDIO"
                            ui.label(
                                egui::RichText::new("UNIVERSAL NFC BATCH STUDIO")
                                    .size(19.0)
                                    .strong()
                                    .color(egui::Color32::WHITE),
                            );

                            if is_pro {
                                pill_status_badge(ui, "PRO v1.3", ACCENT_PRO);
                            } else {
                                let upg_btn = egui::Button::new(
                                    egui::RichText::new(tr(
                                        lang,
                                        "FREE EDITION - Aktivasi PRO",
                                        "FREE EDITION - Activate PRO",
                                    ))
                                    .size(13.5)
                                    .strong()
                                    .color(egui::Color32::from_rgb(15, 23, 42)),
                                )
                                .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));

                                if ui.add(upg_btn).clicked() {
                                    st.upgrade_reason.clear();
                                    st.show_upgrade_modal = true;
                                }
                            }

                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    // Tombol Toggle Fullscreen (F11)
                                    let fs_btn_label = if self.is_fullscreen {
                                        tr(lang, "Keluar Full", "Exit Full")
                                    } else {
                                        tr(lang, "Fullscreen", "Fullscreen")
                                    };
                                    if ui_outlined_btn(ui, fs_btn_label)
                                        .on_hover_text(tr(
                                            lang,
                                            "Layar Penuh tanpa bingkai Windows (Pintasan: F11)",
                                            "Borderless Fullscreen (Shortcut: F11)",
                                        ))
                                        .clicked()
                                    {
                                        self.is_fullscreen = !self.is_fullscreen;
                                        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(
                                            self.is_fullscreen,
                                        ));
                                    }

                                    // Segmented Language Switcher [ ID | EN ]
                                    egui::Frame::none()
                                        .fill(BG_DARK)
                                        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                                        .rounding(egui::Rounding::same(7.0))
                                        .inner_margin(egui::Margin::same(2.0))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 2.0;
                                                for (target_lang, code_lbl) in [
                                                    (AppLang::Id, " ID "),
                                                    (AppLang::En, " EN "),
                                                ] {
                                                    let active = st.lang == target_lang;
                                                    let lbtn = egui::Button::new(
                                                        egui::RichText::new(code_lbl)
                                                            .size(13.0)
                                                            .strong()
                                                            .color(if active {
                                                                egui::Color32::from_rgb(15, 23, 42)
                                                            } else {
                                                                BTN_TEXT_CRISP
                                                            }),
                                                    )
                                                    .min_size(egui::vec2(34.0, 24.0))
                                                    .fill(if active {
                                                        ACCENT_PRIMARY
                                                    } else {
                                                        egui::Color32::TRANSPARENT
                                                    });

                                                    if ui.add(lbtn).clicked() && st.lang != target_lang {
                                                        let prev_default = default_ready_banner(st.lang);
                                                        st.lang = target_lang;
                                                        if st.status_banner.0 == prev_default {
                                                            st.status_banner.0 = default_ready_banner(st.lang);
                                                        }
                                                        settings_dirty = true;
                                                    }
                                                }
                                            });
                                        });

                                    if ui_square_checkbox(
                                        ui,
                                        &mut st.sound_enabled,
                                        tr(lang, "Suara Beep", "Beep Sound"),
                                    )
                                    .changed()
                                    {
                                        settings_dirty = true;
                                    }

                                    let upd_snapshot = {
                                        let mut u = st.update_status.lock().unwrap();
                                        let fb = u.manual_feedback.take();
                                        (u.checking, u.latest_version.clone(), u.release_url.clone(), fb)
                                    };
                                    if let Some((fb_msg, fb_ok)) = upd_snapshot.3 {
                                        st.status_banner = (
                                            fb_msg,
                                            if fb_ok { LogKind::ReadOk } else { LogKind::Error },
                                        );
                                    }

                                    if let Some(new_ver) = upd_snapshot.1 {
                                        let upd_btn = egui::Button::new(
                                            egui::RichText::new(format!("Update v{}", new_ver))
                                                .size(13.5)
                                                .strong()
                                                .color(egui::Color32::from_rgb(15, 23, 42)),
                                        )
                                        .fill(ACCENT_PRIMARY);
                                        if ui.add(upd_btn).clicked() {
                                            let target_url = upd_snapshot
                                                .2
                                                .as_deref()
                                                .unwrap_or(OFFICIAL_RELEASE_URL);
                                            open_external_url(target_url);
                                        }
                                    } else {
                                        let chk_label = if upd_snapshot.0 {
                                            tr(lang, "Mengecek...", "Checking...")
                                        } else {
                                            tr(lang, "Cek Update", "Check Update")
                                        };
                                        if ui_outlined_btn(ui, chk_label).clicked() {
                                            spawn_update_check(Arc::clone(&st.update_status), true);
                                        }
                                    }

                                    if ui_outlined_btn(ui, tr(lang, "Refresh", "Refresh")).clicked() {
                                        st.force_rescan = true;
                                        st.last_max_bytes = 0;
                                        st.last_chip_info = tr(
                                            lang,
                                            "Belum ada kartu terdeteksi",
                                            "No tag detected yet",
                                        )
                                        .into();
                                    }

                                    if st.available_readers.is_empty() {
                                        ui.label(
                                            egui::RichText::new(tr(
                                                lang,
                                                "● READER BELUM TERDETEKSI",
                                                "● NO READER DETECTED",
                                            ))
                                            .size(14.5)
                                            .strong()
                                            .color(ACCENT_DANGER),
                                        );
                                    } else {
                                        let current_sel = st
                                            .selected_reader
                                            .clone()
                                            .unwrap_or_else(|| st.available_readers[0].clone());
                                        let readers_list = st.available_readers.clone();
                                        egui::ComboBox::from_id_salt("reader_selector_combo")
                                            .width(240.0)
                                            .selected_text(
                                                egui::RichText::new(&current_sel).size(14.0),
                                            )
                                            .show_ui(ui, |ui| {
                                                for r in &readers_list {
                                                    if ui
                                                        .selectable_value(
                                                            &mut st.selected_reader,
                                                            Some(r.clone()),
                                                            r,
                                                        )
                                                        .clicked()
                                                    {
                                                        st.force_rescan = true;
                                                    }
                                                }
                                            });

                                        ui.label(
                                            egui::RichText::new("● READER:")
                                                .size(14.5)
                                                .strong()
                                                .color(ACCENT_SUCCESS),
                                        );
                                    }
                                },
                            );
                        });

                        ui.add_space(6.0);

                        // BAR NAVIGASI TAB MURNI (Tanpa tombol Hapus NDEF merah agar tidak salah klik)
                        ui.horizontal(|ui| {
                            let verify_title = if is_pro {
                                tr(lang, " Verifikasi Kartu ", " Card Verification ")
                            } else {
                                tr(lang, " Verifikasi [PRO] ", " Verify [PRO] ")
                            };

                            let nav_items = [
                                (WorkMode::BatchEncode, tr(lang, " Tulis Tag ", " Write Tag ")),
                                (
                                    WorkMode::InspectTag,
                                    tr(lang, " Baca & Duplikat ", " Read & Duplicate "),
                                ),
                                (
                                    WorkMode::SectorDump,
                                    tr(lang, " Sector & Spec ", " Sector & Spec "),
                                ),
                                (WorkMode::QualityControl, verify_title),
                                (WorkMode::EraseTag, tr(lang, " Hapus NDEF ", " Erase NDEF ")),
                                (WorkMode::UidLogger, tr(lang, " UID & HID ", " UID & HID ")),
                                (WorkMode::AboutGuide, tr(lang, " Panduan ", " Guide ")),
                            ];

                            for (mode_val, title) in nav_items {
                                let selected = st.mode == mode_val;
                                let btn = egui::Button::new(
                                    egui::RichText::new(title)
                                        .size(14.5)
                                        .strong()
                                        .color(if selected {
                                            egui::Color32::from_rgb(15, 23, 42)
                                        } else {
                                            BTN_TEXT_CRISP
                                        }),
                                )
                                .fill(if selected {
                                    ACCENT_PRIMARY
                                } else {
                                    BTN_BG_IDLE
                                })
                                .stroke(if selected {
                                    egui::Stroke::new(1.2_f32, egui::Color32::from_rgb(147, 224, 255))
                                } else {
                                    egui::Stroke::new(1.1_f32, BTN_BORDER_IDLE)
                                });

                                if ui.add(btn).clicked() {
                                    if mode_val == WorkMode::QualityControl
                                        && !st.require_pro(tr(
                                            lang,
                                            "Verifikasi Kartu (Post-Print QC)",
                                            "Card Verification (Post-Print QC)",
                                        ))
                                    {
                                        continue;
                                    }
                                    st.mode = mode_val;
                                    st.erase_once_armed = false;
                                    if mode_val != WorkMode::EraseTag {
                                        st.erase_tab_armed = false;
                                    }
                                    if mode_val == WorkMode::SectorDump {
                                        st.force_rescan = true;
                                    }
                                }
                            }
                        });
                    });

                ui.add_space(6.0);

                // 2. NOTIFIKASI STATUS TERAKHIR (Clean Surface + Indikator Semantik Kiri)
                let (banner_text, banner_kind) = st.status_banner.clone();
                let b_color = match banner_kind {
                    LogKind::WriteOk => ACCENT_SUCCESS,
                    LogKind::EraseOk => ACCENT_WARN,
                    LogKind::Error => ACCENT_DANGER,
                    LogKind::ReadOk => ACCENT_PRIMARY,
                };

                egui::Frame::group(ui.style())
                    .fill(BG_CARD)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(egui::Rounding::same(8.0))
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (bar_rect, _) =
                                ui.allocate_exact_size(egui::vec2(3.5, 18.0), egui::Sense::hover());
                            ui.painter().rect_filled(
                                bar_rect,
                                egui::Rounding::same(2.0),
                                b_color,
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(banner_text)
                                    .size(14.5)
                                    .color(egui::Color32::from_rgb(226, 232, 240)),
                            );
                        });
                    });

                ui.add_space(6.0);

                // 3. AREA KERJA 2 KOLOM
                let total_w = ui.available_width();
                let left_w = (total_w * 0.61).max(540.0).min((total_w - 310.0).max(540.0));
                let right_w = (total_w - left_w - 10.0).max(300.0);

                ui.horizontal_top(|ui| {
                    // ================= KOLOM KIRI (RESPONSIVE SCROLL) =================
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, ui.available_height()),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("left_main_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    render_hero_banner(ui, &mut st, is_pro);
                                    ui.add_space(6.0);

                                    match st.mode {
                                        WorkMode::BatchEncode => {
                                            render_batch_encode_tab(ui, &mut st, is_pro);
                                        }
                                        WorkMode::InspectTag => {
                                            render_inspect_tab(ui, &mut st);
                                        }
                                        WorkMode::SectorDump => {
                                            render_sector_dump_tab(ui, &mut st);
                                        }
                                        WorkMode::QualityControl => {
                                            render_qc_tab(ui, &mut st);
                                        }
                                        WorkMode::EraseTag => {
                                            render_erase_tab(ui, &mut st);
                                        }
                                        WorkMode::UidLogger => {
                                            render_uid_logger_tab(ui, &mut st, &mut settings_dirty);
                                        }
                                        WorkMode::AboutGuide => {
                                            render_about_tab(ui, &mut st, is_pro);
                                        }
                                    }
                                    ui.add_space(6.0);
                                });
                        },
                    );

                    ui.add_space(6.0);

                    // ================= KOLOM KANAN: RIWAYAT & STATISTIK =================
                    ui.allocate_ui_with_layout(
                        egui::vec2(right_w, ui.available_height()),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            render_right_history_panel(ui, &mut st, is_pro);
                        },
                    );
                });
            });

        if settings_dirty {
            save_persisted_settings(&st);
        }
    }
}

// ==================== RENDER KOMPONEN UI ====================

fn render_hero_banner(ui: &mut egui::Ui, st: &mut SharedState, is_pro: bool) {
    let lang = st.lang;
    let is_erase_armed =
        st.erase_once_armed || (st.mode == WorkMode::EraseTag && st.erase_tab_armed);

    let (hero_border, hero_fill, hero_badge, hero_title, hero_payload, hero_sub) =
        if st.mode == WorkMode::EraseTag && !is_erase_armed {
            (
                ACCENT_WARN,
                egui::Color32::from_rgb(48, 36, 18),
                tr(lang, "TERKUNCI AMAN", "SAFETY LOCKED"),
                tr(
                    lang,
                    "AKSI SAAT INI: MENUNGGU KONFIRMASI HAPUS NDEF",
                    "CURRENT ACTION: AWAITING NDEF ERASE CONFIRMATION",
                ),
                tr(
                    lang,
                    "Penghapusan dikunci sementara agar kartu tidak terhapus tak sengaja",
                    "Erasing is temporarily locked to prevent accidental card wipe",
                )
                .to_string(),
                tr(
                    lang,
                    "Pilih mode hapus lalu klik tombol 'Konfirmasi: Siap Hapus Data NDEF' di bawah sebelum menempelkan kartu",
                    "Select erase mode and click 'Confirm: Ready to Erase NDEF' below before tapping a tag",
                )
                .to_string(),
            )
        } else if is_erase_armed {
            (
                ACCENT_DANGER,
                egui::Color32::from_rgb(58, 20, 32),
                tr(lang, "SIAP HAPUS", "READY TO ERASE"),
                tr(
                    lang,
                    "AKSI SAAT INI: HAPUS DATA NDEF (SIAP EKSEKUSI)",
                    "CURRENT ACTION: ERASE NDEF DATA (ARMED)",
                ),
                tr(
                    lang,
                    "Menghapus URL/Teks & mereset memori kartu ke kosong",
                    "Erasing URL/Text & resetting tag memory to blank NDEF",
                )
                .to_string(),
                if st.erase_once_armed || !st.erase_continuous {
                    tr(
                        lang,
                        "Mode Hapus 1x Tap - otomatis terkunci kembali setelah kartu terhapus",
                        "Single Tap Erase Mode - automatically re-locks after one tag is wiped",
                    )
                    .to_string()
                } else {
                    tr(
                        lang,
                        "Mode Hapus Massal Berulang - setiap kartu yang ditempel akan dihapus",
                        "Continuous Batch Erase Mode - every tapped tag will be erased",
                    )
                    .to_string()
                },
            )
        } else if st.mode == WorkMode::QualityControl {
            (
                ACCENT_PRO,
                egui::Color32::from_rgb(36, 22, 56),
                tr(lang, "VERIFIKASI PRO", "VERIFY PRO"),
                tr(
                    lang,
                    "AKSI SAAT INI: VERIFIKASI KARTU (POST-PRINT QC)",
                    "CURRENT ACTION: CARD VERIFICATION (POST-PRINT QC)",
                ),
                st.qc_last_verdict.clone(),
                match lang {
                    AppLang::Id => format!(
                        "Lolos Verifikasi: {} kartu  |  Gagal Verifikasi: {} kartu",
                        st.qc_pass_count, st.qc_fail_count
                    ),
                    AppLang::En => format!(
                        "Verified Pass: {} tags  |  Verified Fail: {} tags",
                        st.qc_pass_count, st.qc_fail_count
                    ),
                },
            )
        } else if st.mode == WorkMode::InspectTag {
            (
                ACCENT_PRIMARY,
                egui::Color32::from_rgb(20, 40, 65),
                tr(lang, "MODE BACA", "READ MODE"),
                tr(
                    lang,
                    "AKSI SAAT INI: BACA & DUPLIKAT ISI KARTU",
                    "CURRENT ACTION: READ & DUPLICATE TAG CONTENT",
                ),
                st.inspected
                    .ndef_summary
                    .lines()
                    .next()
                    .unwrap_or(&st.inspected.ndef_summary)
                    .to_string(),
                tr(
                    lang,
                    "Tempelkan kartu NFC untuk membaca isi data & memori halaman",
                    "Tap an NFC tag to inspect NDEF records and memory pages",
                )
                .to_string(),
            )
        } else if st.mode == WorkMode::SectorDump {
            let main_line = if st.sector_analysis.uid_hex == "-" {
                tr(
                    lang,
                    "Tempelkan kartu MIFARE Classic / NFC-A...",
                    "Tap a MIFARE Classic / NFC-A card...",
                )
                .to_string()
            } else {
                format!(
                    "{}  |  UID: {}",
                    st.sector_analysis.data_format, st.sector_analysis.uid_hex
                )
            };
            let sub_line = if st.sector_analysis.sectors_total > 0 {
                let tier_note = if is_pro {
                    tr(lang, "Akses Semua Sector", "Full Sector Access")
                } else {
                    tr(
                        lang,
                        "Free Edition: Hanya Sector 0 (Upgrade PRO untuk semua sector & Write CUID)",
                        "Free Edition: Sector 0 only (Upgrade PRO for all sectors & CUID Write)",
                    )
                };
                match lang {
                    AppLang::Id => format!(
                        "ATQA: {} • SAK: {} • BCC: {} • Sector Terbuka: {}/{} • {}",
                        st.sector_analysis.atqa_str,
                        st.sector_analysis.sak_str,
                        st.sector_analysis.bcc_status,
                        st.sector_analysis.sectors_unlocked,
                        st.sector_analysis.sectors_total,
                        tier_note
                    ),
                    AppLang::En => format!(
                        "ATQA: {} • SAK: {} • BCC: {} • Unlocked Sectors: {}/{} • {}",
                        st.sector_analysis.atqa_str,
                        st.sector_analysis.sak_str,
                        st.sector_analysis.bcc_status,
                        st.sector_analysis.sectors_unlocked,
                        st.sector_analysis.sectors_total,
                        tier_note
                    ),
                }
            } else {
                tr(
                    lang,
                    "Membaca ATQA, SAK, Analisis Block 0 (BCC), dan Sector MIFARE Classic",
                    "Reads ATQA, SAK, Block 0 (BCC) Analysis, and MIFARE Classic Sectors",
                )
                .to_string()
            };
            (
                ACCENT_PRIMARY,
                egui::Color32::from_rgb(20, 40, 65),
                "SECTOR & SPEC",
                tr(
                    lang,
                    "AKSI SAAT INI: ANALISIS SPESIFIKASI & SECTOR",
                    "CURRENT ACTION: SPECIFICATION & SECTOR ANALYSIS",
                ),
                main_line,
                sub_line,
            )
        } else if st.mode == WorkMode::UidLogger {
            let sample_uid = preview_uid_sample(st);
            let full_preview =
                format_hid_payload(&st.hid_prefix, &sample_uid, &st.hid_custom_suffix);
            let hid_note = if st.hid_keyboard_mode && is_pro {
                match lang {
                    AppLang::Id => format!(
                        "Mode Keyboard HID AKTIF -> Ketik: \"{}\"{}",
                        full_preview,
                        st.hid_suffix.badge()
                    ),
                    AppLang::En => format!(
                        "HID Keyboard Mode ACTIVE -> Types: \"{}\"{}",
                        full_preview,
                        st.hid_suffix.badge()
                    ),
                }
            } else {
                tr(
                    lang,
                    "Tempelkan kartu untuk mencatat UID otomatis ke log",
                    "Tap a tag to automatically log its UID",
                )
                .to_string()
            };
            (
                if st.hid_keyboard_mode && is_pro {
                    ACCENT_WARN
                } else {
                    ACCENT_SUCCESS
                },
                if st.hid_keyboard_mode && is_pro {
                    egui::Color32::from_rgb(48, 36, 18)
                } else {
                    egui::Color32::from_rgb(18, 46, 42)
                },
                if st.hid_keyboard_mode && is_pro {
                    tr(lang, "HID AKTIF", "HID ACTIVE")
                } else {
                    "UID LOGGER"
                },
                if st.hid_keyboard_mode && is_pro {
                    tr(
                        lang,
                        "AKSI SAAT INI: KEYBOARD HID + UID LOGGER",
                        "CURRENT ACTION: HID KEYBOARD + UID LOGGER",
                    )
                } else {
                    tr(
                        lang,
                        "AKSI SAAT INI: BACA & CATAT UID KARTU",
                        "CURRENT ACTION: READ & LOG TAG UID",
                    )
                },
                match lang {
                    AppLang::Id => format!("Terakhir: {}  (Dec: {})", st.last_uid_hex, st.last_uid_dec),
                    AppLang::En => format!("Last UID: {}  (Dec: {})", st.last_uid_hex, st.last_uid_dec),
                },
                hid_note,
            )
        } else if st.mode == WorkMode::AboutGuide {
            (
                ACCENT_PRIMARY,
                egui::Color32::from_rgb(20, 40, 65),
                tr(lang, "INFO APLIKASI", "APP INFO"),
                "UNIVERSAL NFC BATCH STUDIO v1.3 (FREEMIUM)",
                tr(
                    lang,
                    "Aplikasi didevelop oleh Erikson - Intelizer Project",
                    "Developed by Erikson - Intelizer Project",
                )
                .to_string(),
                tr(
                    lang,
                    "Perangkat Lunak Produksi Kartu NFC, MIFARE Sector & Pencatatan UID All-in-One",
                    "All-in-One NFC Tag Production, MIFARE Sector & UID Logging Software",
                )
                .to_string(),
            )
        } else if !st.queue.is_empty() && st.current_idx < st.queue.len() {
            let cur = &st.queue[st.current_idx];
            let mut flags = Vec::new();
            if is_pro && st.repeat_single_url {
                flags.push(tr(lang, "Mode 1 Data Massal", "Repeat Single Data Mode"));
            } else {
                flags.push(tr(lang, "Siap Tulis Satuan", "Single-Tag Write Ready"));
            }
            if is_pro && st.ntag_pwd_enable && !st.ntag_pwd_text.trim().is_empty() {
                flags.push(tr(lang, "Password NTAG Aktif", "NTAG Password Active"));
            }
            if is_pro && st.lock_after_write {
                flags.push(tr(lang, "KUNCI PERMANEN AKTIF", "PERMANENT LOCK ACTIVE"));
            }
            if cur.payload.contains("{UID}") || cur.payload.contains("{UID_REV}") {
                flags.push("Dynamic {UID} Mirroring");
            }
            let summary = cur.display_summary();
            let display_main = if cur.label.is_empty() {
                summary
            } else {
                format!("[{}]  {}", cur.label, summary)
            };
            (
                if st.lock_after_write && is_pro {
                    ACCENT_WARN
                } else {
                    ACCENT_SUCCESS
                },
                if st.lock_after_write && is_pro {
                    egui::Color32::from_rgb(48, 36, 18)
                } else {
                    egui::Color32::from_rgb(16, 46, 42)
                },
                tr(lang, "SIAP TULIS", "READY TO WRITE"),
                tr(
                    lang,
                    "AKSI SAAT INI: SIAP MENULIS DATA KE KARTU",
                    "CURRENT ACTION: READY TO WRITE DATA TO TAG",
                ),
                display_main,
                flags.join("  •  "),
            )
        } else {
            (
                ACCENT_WARN,
                egui::Color32::from_rgb(46, 38, 22),
                tr(lang, "BELUM ADA DATA", "NO TARGET DATA"),
                tr(
                    lang,
                    "AKSI SAAT INI: MENUNGGU INPUT DATA",
                    "CURRENT ACTION: WAITING FOR DATA INPUT",
                ),
                tr(
                    lang,
                    "Belum ada target data yang dipilih",
                    "No target payload has been set yet",
                )
                .to_string(),
                tr(
                    lang,
                    "Isi formulir di bawah lalu klik 'Set Target Tulis'",
                    "Fill in the form below and click 'Set Write Target'",
                )
                .to_string(),
            )
        };

    let _ = hero_fill; // Gunakan BG_ELEVATED yang bersih dan konsisten
    egui::Frame::group(ui.style())
        .fill(BG_ELEVATED)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::symmetric(14.0, 10.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let start_y = ui.cursor().min.y;
            ui.horizontal(|ui| {
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(hero_title)
                                .size(12.5)
                                .strong()
                                .color(hero_border),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if is_erase_armed {
                                if ui_crimson_small_btn(
                                    ui,
                                    tr(lang, "Batal Hapus", "Cancel Erase"),
                                )
                                .clicked()
                                {
                                    st.erase_once_armed = false;
                                    st.erase_tab_armed = false;
                                    st.status_banner = (
                                        tr(
                                            lang,
                                            "Mode hapus dibatalkan.",
                                            "Erase mode cancelled.",
                                        )
                                        .into(),
                                        LogKind::ReadOk,
                                    );
                                }
                            } else {
                                pill_status_badge(ui, hero_badge, hero_border);
                            }
                        });
                    });
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(hero_payload)
                            .size(17.0)
                            .strong()
                            .color(egui::Color32::WHITE),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(hero_sub)
                            .size(13.0)
                            .color(TEXT_MUTED),
                    );
                });
            });
            let end_y = ui.cursor().min.y;
            let left_x = ui.max_rect().left() + 2.0;
            let accent_bar = egui::Rect::from_min_max(
                egui::pos2(left_x, start_y + 1.0),
                egui::pos2(left_x + 3.5, (end_y - 1.0).max(start_y + 20.0)),
            );
            ui.painter()
                .rect_filled(accent_bar, egui::Rounding::same(2.0), hero_border);
        });
}

fn render_batch_encode_tab(ui: &mut egui::Ui, st: &mut SharedState, is_pro: bool) {
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(lang, "Input Data Record", "Record Data Input"))
                    .size(17.5)
                    .strong()
                    .color(egui::Color32::WHITE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                egui::ComboBox::from_id_salt("chip_target_combo")
                    .width(185.0)
                    .selected_text(
                        egui::RichText::new(st.chip_target_preset.label(lang)).size(14.0),
                    )
                    .show_ui(ui, |ui| {
                        for cp in [
                            ChipTargetPreset::AutoDetect,
                            ChipTargetPreset::Ntag213,
                            ChipTargetPreset::Ntag215,
                            ChipTargetPreset::Ntag216,
                        ] {
                            ui.selectable_value(&mut st.chip_target_preset, cp, cp.label(lang));
                        }
                    });

                ui.label(
                    egui::RichText::new(format!("Driver: {}  |", st.reader_profile))
                        .size(14.5)
                        .color(TEXT_MUTED),
                );
            });
        });

        ui.add_space(6.0);

        // INDIKATOR BAR KAPASITAS MEMORI TERPAKAI & RUANG TERSISA
        // Label diletakkan di ATAS progress bar agar pada nilai 0% tidak muncul artefak bulatan biru di belakang huruf pertama
        let used_bytes = estimate_payload_bytes(st);
        let known_capacity: Option<(usize, String, bool)> = match st.chip_target_preset {
            ChipTargetPreset::Ntag213 => Some((144usize, "NTAG213 (144 B)".to_string(), false)),
            ChipTargetPreset::Ntag215 => Some((504usize, "NTAG215 (504 B)".to_string(), false)),
            ChipTargetPreset::Ntag216 => Some((888usize, "NTAG216 (888 B)".to_string(), false)),
            ChipTargetPreset::AutoDetect => {
                if st.last_max_bytes > 0 {
                    Some((st.last_max_bytes, st.last_chip_info.clone(), true))
                } else {
                    None
                }
            }
        };

        let (ratio, bar_color, bar_text) =
            if let Some((cap_total, cap_label, is_detected)) = known_capacity {
                let r = (used_bytes as f32 / cap_total.max(1) as f32).min(1.0);
                let overflow = used_bytes > cap_total;
                let remaining = cap_total.saturating_sub(used_bytes);
                let col = if overflow {
                    ACCENT_DANGER
                } else if r >= 0.80 {
                    ACCENT_WARN
                } else if used_bytes > 0 {
                    ACCENT_SUCCESS
                } else {
                    ACCENT_PRIMARY
                };
                let source_tag = if is_detected {
                    tr(lang, "Kartu Terdeteksi", "Detected Tag")
                } else {
                    tr(lang, "Target Chip", "Target Chip")
                };
                let txt = if overflow {
                    match lang {
                        AppLang::Id => format!(
                            "MELEBIHI KAPASITAS! Terpakai: {} B / {} B (Kurang {} B) • {}",
                            used_bytes,
                            cap_total,
                            used_bytes - cap_total,
                            cap_label
                        ),
                        AppLang::En => format!(
                            "EXCEEDS CAPACITY! Used: {} B / {} B (Over by {} B) • {}",
                            used_bytes,
                            cap_total,
                            used_bytes - cap_total,
                            cap_label
                        ),
                    }
                } else {
                    match lang {
                        AppLang::Id => format!(
                            "Terpakai: {} B  |  Sisa Ruang: {} B  |  Total: {} B ({}: {})",
                            used_bytes, remaining, cap_total, source_tag, cap_label
                        ),
                        AppLang::En => format!(
                            "Used: {} B  |  Remaining: {} B  |  Total: {} B ({}: {})",
                            used_bytes, remaining, cap_total, source_tag, cap_label
                        ),
                    }
                };
                (r, col, txt)
            } else {
                let hint = reader_capacity_hint(st);
                let txt = match lang {
                    AppLang::Id => {
                        if used_bytes > 0 {
                            format!(
                                "Ukuran Payload: {} B  |  {} (tempelkan kartu untuk cek kapasitas)",
                                used_bytes, hint
                            )
                        } else {
                            format!("Ukuran Payload: 0 B  |  {}", hint)
                        }
                    }
                    AppLang::En => {
                        if used_bytes > 0 {
                            format!(
                                "Payload Size: {} B  |  {} (tap a tag to check capacity)",
                                used_bytes, hint
                            )
                        } else {
                            format!("Payload Size: 0 B  |  {}", hint)
                        }
                    }
                };
                (0.0, ACCENT_PRIMARY, txt)
            };

        ui.label(
            egui::RichText::new(bar_text)
                .size(13.5)
                .strong()
                .color(if ratio >= 0.80 {
                    bar_color
                } else {
                    egui::Color32::from_rgb(215, 226, 240)
                }),
        );
        ui.add(
            egui::ProgressBar::new(ratio)
                .fill(bar_color)
                .desired_height(8.0),
        );

        ui.add_space(8.0);

        ui.horizontal(|ui| {
            draw_preset_logo(ui, st.selected_preset, 30.0);

            egui::ComboBox::from_id_salt("record_preset_combo")
                .width(190.0)
                .selected_text(st.selected_preset.label(lang))
                .show_ui(ui, |ui| {
                    for preset in [
                        RecordPreset::WebsiteUrl,
                        RecordPreset::WiFi,
                        RecordPreset::WhatsApp,
                        RecordPreset::Instagram,
                        RecordPreset::TikTok,
                        RecordPreset::VCardContact,
                        RecordPreset::GeoLocation,
                        RecordPreset::AndroidApp,
                        RecordPreset::Phone,
                        RecordPreset::Email,
                        RecordPreset::PlainText,
                    ] {
                        ui.horizontal(|ui| {
                            draw_preset_logo(ui, preset, 22.0);
                            ui.selectable_value(
                                &mut st.selected_preset,
                                preset,
                                preset.label(lang),
                            );
                        });
                    }
                });

            if st.selected_preset == RecordPreset::WebsiteUrl {
                egui::ComboBox::from_id_salt("url_scheme_combo")
                    .width(125.0)
                    .selected_text(st.selected_scheme.prefix_str())
                    .show_ui(ui, |ui| {
                        for scheme in [
                            UrlScheme::Https,
                            UrlScheme::HttpsWww,
                            UrlScheme::Http,
                            UrlScheme::HttpWww,
                        ] {
                            ui.selectable_value(&mut st.selected_scheme, scheme, scheme.prefix_str());
                        }
                    });
            }

            let hint = st.selected_preset.hint(lang);
            ui.add(
                egui::TextEdit::singleline(&mut st.manual_input)
                    .hint_text(hint)
                    .desired_width(ui.available_width()),
            );
        });

        // Tombol sisip variabel Dynamic UID Mirroring [PRO]
        if st.selected_preset == RecordPreset::WebsiteUrl
            || st.selected_preset == RecordPreset::PlainText
        {
            ui.horizontal(|ui| {
                let uid_btn_label = if is_pro {
                    tr(lang, "+ Sisipkan {UID}", "+ Insert {UID}")
                } else {
                    "+ {UID} Mirroring [PRO]"
                };
                if ui_outlined_small_btn(ui, uid_btn_label).clicked() {
                    if st.require_pro("Dynamic URL {UID} Mirroring") {
                        st.manual_input.push_str("{UID}");
                    }
                }
                let rev_btn_label = if is_pro {
                    tr(lang, "+ Sisipkan {UID_REV}", "+ Insert {UID_REV}")
                } else {
                    "+ {UID_REV} [PRO]"
                };
                if ui_outlined_small_btn(ui, rev_btn_label).clicked() {
                    if st.require_pro("Dynamic URL {UID_REV} Mirroring") {
                        st.manual_input.push_str("{UID_REV}");
                    }
                }
                if ui_outlined_small_btn(ui, "+ {SEQ:4}").clicked() {
                    st.manual_input.push_str("{SEQ:4}");
                }
                if ui_outlined_small_btn(ui, "+ {RAND:8}").clicked() {
                    st.manual_input.push_str("{RAND:8}");
                }
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "Token: {UID}, {SEQ:4} (urut), {RAND:8} (acak)",
                        "Tokens: {UID}, {SEQ:4} (serial), {RAND:8} (random)",
                    ))
                    .size(13.0)
                    .color(TEXT_MUTED),
                );
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(tr(lang, "Generator Cepat:", "Quick Generator:"))
                        .size(13.5)
                        .strong(),
                );
                ui.label(egui::RichText::new(tr(lang, "Mulai:", "Start:")).size(13.0).color(TEXT_MUTED));
                ui.add(egui::DragValue::new(&mut st.batch_gen_start).speed(1.0));
                ui.label(egui::RichText::new(tr(lang, "Jumlah:", "Count:")).size(13.0).color(TEXT_MUTED));
                ui.add(egui::DragValue::new(&mut st.batch_gen_count).speed(1.0));

                let gen_label = if is_pro {
                    tr(lang, "Generate Batch", "Generate Batch")
                } else {
                    tr(lang, "Generate Batch (Max 5 Free)", "Generate Batch (Max 5 Free)")
                };
                if ui_outlined_small_btn(ui, gen_label).clicked() {
                    let count = st.batch_gen_count.clamp(1, 5000);
                    st.batch_gen_count = count;
                    if !is_pro && count > 5 {
                        st.require_pro(tr(
                            lang,
                            "Quick Batch Generator (> 5 Kartu)",
                            "Quick Batch Generator (> 5 Tags)",
                        ));
                    } else if let Some(base_item) = build_queue_item_from_state(st) {
                        if (base_item.payload.contains("{UID}") || base_item.payload.contains("{UID_REV}"))
                            && !st.require_pro("Dynamic URL {UID} Mirroring")
                        {
                            // Modal PRO ditampilkan otomatis
                        } else {
                            let start = st.batch_gen_start;
                            let mut generated = Vec::with_capacity(count);
                            for offset in 0..count {
                                let seq_num = start.saturating_add(offset);
                                let expanded_payload = expand_dynamic_tokens(&base_item.payload, seq_num);
                                let item_label = if base_item.label.is_empty() {
                                    format!("Batch #{:04}", seq_num)
                                } else {
                                    expand_dynamic_tokens(&base_item.label, seq_num)
                                };
                                generated.push(QueueItem {
                                    label: item_label,
                                    payload: expanded_payload,
                                    secondary: base_item.secondary.clone(),
                                    is_open_wifi: base_item.is_open_wifi,
                                    kind: base_item.kind,
                                    raw_ndef_msg: base_item.raw_ndef_msg.clone(),
                                    done: false,
                                });
                            }
                            st.queue = generated;
                            st.current_idx = 0;
                            st.written_uids.clear();
                            st.erase_once_armed = false;
                            st.force_rescan = true;
                            st.status_banner = (
                                match lang {
                                    AppLang::Id => format!(
                                        "Berhasil generate {} antrean (mulai #{:04}). Tempelkan kartu untuk mulai menulis.",
                                        count, start
                                    ),
                                    AppLang::En => format!(
                                        "Generated {} queue items (start #{:04}). Tap a tag to start writing.",
                                        count, start
                                    ),
                                },
                                LogKind::ReadOk,
                            );
                        }
                    }
                }
            });
        }

        if st.selected_preset == RecordPreset::WiFi {
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("wifi_auth_combo")
                    .width(215.0)
                    .selected_text(st.wifi_auth.label(lang))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut st.wifi_auth,
                            WiFiAuthType::Wpa2Personal,
                            WiFiAuthType::Wpa2Personal.label(lang),
                        );
                        ui.selectable_value(
                            &mut st.wifi_auth,
                            WiFiAuthType::Open,
                            WiFiAuthType::Open.label(lang),
                        );
                    });

                if st.wifi_auth == WiFiAuthType::Wpa2Personal {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.wifi_password)
                            .hint_text(tr(lang, "Password Wi-Fi", "Wi-Fi Password"))
                            .desired_width(ui.available_width()),
                    );
                }
            });
        }

        if st.selected_preset == RecordPreset::VCardContact {
            let half_w = (ui.available_width() - 10.0) * 0.5;
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.vcard_org)
                        .hint_text(tr(lang, "Perusahaan / Organisasi", "Company / Organization"))
                        .desired_width(half_w),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut st.vcard_phone)
                        .hint_text(tr(lang, "Telepon (+628123456789)", "Phone (+628123456789)"))
                        .desired_width(ui.available_width()),
                );
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.vcard_email)
                        .hint_text(tr(lang, "Surel / Email", "Email Address"))
                        .desired_width(half_w),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut st.vcard_website)
                        .hint_text(tr(lang, "Situs Web (https://...)", "Website (https://...)"))
                        .desired_width(ui.available_width()),
                );
            });
            ui.add(
                egui::TextEdit::singleline(&mut st.vcard_address)
                    .hint_text(tr(lang, "Alamat Lengkap", "Full Address"))
                    .desired_width(ui.available_width()),
            );
        }

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Label:").size(15.0).color(TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut st.manual_label)
                    .hint_text(tr(
                        lang,
                        "Keterangan opsional (misal: Meja 01)",
                        "Optional note (e.g. Table 01)",
                    ))
                    .desired_width(ui.available_width()),
            );
        });

        // FITUR PRO 2: PROTEKSI PASSWORD NTAG (PWD & PACK - KOMPATIBEL NFC TOOLS MD5 & HEX)
        ui.horizontal(|ui| {
            let mut pwd_chk = is_pro && st.ntag_pwd_enable;
            let pwd_lbl = if is_pro {
                "Password NTAG (PWD):"
            } else {
                "Password NTAG (PWD) [PRO]"
            };
            if ui_square_checkbox(ui, &mut pwd_chk, pwd_lbl).changed() {
                if st.require_pro("Proteksi Password NTAG (PWD & PACK)") {
                    st.ntag_pwd_enable = pwd_chk;
                }
            }
            if is_pro {
                ui.add(
                    egui::TextEdit::singleline(&mut st.ntag_pwd_text)
                        .hint_text(tr(
                            lang,
                            "Contoh: 12345678 (NFC Tools) atau hex:25D55AD2",
                            "e.g. 12345678 (NFC Tools) or hex:25D55AD2",
                        ))
                        .desired_width(275.0),
                );
            }
            if ui_amber_small_btn(
                ui,
                if is_pro {
                    tr(lang, "Unlock / Hapus Password", "Unlock / Remove Password")
                } else {
                    tr(lang, "Hapus Password [PRO]", "Remove Password [PRO]")
                },
            )
            .clicked()
            {
                if st.require_pro("Hapus Password NTAG") {
                    if st.ntag_pwd_text.trim().is_empty() {
                        st.status_banner = (
                            tr(
                                lang,
                                "Isi terlebih dahulu password kartu pada kotak di samping (contoh: '12345678' kompatibel NFC Tools, atau 'hex:25D55AD2').",
                                "Enter the tag password in the box beside first (e.g. '12345678' for NFC Tools, or 'hex:25D55AD2').",
                            )
                            .into(),
                            LogKind::Error,
                        );
                    } else {
                        st.ntag_remove_pwd_armed = true;
                        st.force_rescan = true;
                        st.status_banner = (
                            tr(
                                lang,
                                "Tempelkan kartu NTAG ber-password untuk memverifikasi & menghapus proteksi PWD...",
                                "Tap the password-protected NTAG card to verify & remove PWD protection...",
                            )
                            .into(),
                            LogKind::ReadOk,
                        );
                    }
                }
            }
        });

        ui.add_space(6.0);

        ui.horizontal(|ui| {
            let primary_btn = egui::Button::new(
                egui::RichText::new(tr(lang, "Set Target Tulis", "Set Write Target"))
                    .size(15.5)
                    .color(egui::Color32::from_rgb(15, 23, 42))
                    .strong(),
            )
            .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));

            if ui.add(primary_btn).clicked() {
                if let Some(item) = build_queue_item_from_state(st) {
                    if (item.payload.contains("{UID}") || item.payload.contains("{UID_REV}"))
                        && !st.require_pro("Dynamic URL {UID} Mirroring")
                    {
                        return;
                    }
                    let preview = item.display_summary();
                    st.queue = vec![item];
                    st.current_idx = 0;
                    st.written_uids.clear();
                    st.erase_once_armed = false;
                    st.force_rescan = true;
                    clear_input_fields(st);
                    st.status_banner = (
                        match lang {
                            AppLang::Id => format!("Target siap ditulis: {}", preview),
                            AppLang::En => format!("Write target ready: {}", preview),
                        },
                        LogKind::ReadOk,
                    );
                }
            }

            if ui_outlined_btn(
                ui,
                if is_pro {
                    tr(lang, "+ Tambah ke Antrean", "+ Add to Queue")
                } else {
                    tr(lang, "+ Tambah ke Antrean [PRO]", "+ Add to Queue [PRO]")
                },
            )
            .clicked()
            {
                if st.require_pro(tr(lang, "Antrean Multi-Tag", "Multi-Tag Batch Queue")) {
                    if let Some(item) = build_queue_item_from_state(st) {
                        let preview = item.display_summary();
                        st.queue.push(item);
                        st.erase_once_armed = false;
                        st.force_rescan = true;
                        clear_input_fields(st);
                        st.status_banner = (
                            match lang {
                                AppLang::Id => format!("Ditambahkan ke antrean: {}", preview),
                                AppLang::En => format!("Added to queue: {}", preview),
                            },
                            LogKind::ReadOk,
                        );
                    }
                }
            }

            if ui_outlined_btn(
                ui,
                if is_pro {
                    tr(lang, "Impor CSV...", "Import CSV...")
                } else {
                    tr(lang, "Impor CSV [PRO]", "Import CSV [PRO]")
                },
            )
            .clicked()
            {
                if st.require_pro(tr(lang, "Impor Antrean Massal CSV", "Bulk CSV Queue Import")) {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("CSV Files", &["csv"])
                        .pick_file()
                    {
                        match load_items_from_path(&path) {
                            Ok(items) if !items.is_empty() => {
                                st.queue = items;
                                st.current_idx = 0;
                                st.written_uids.clear();
                                st.erase_once_armed = false;
                                st.force_rescan = true;
                                st.status_banner = (
                                    match lang {
                                        AppLang::Id => format!(
                                            "Memuat {} baris antrean dari CSV.",
                                            st.queue.len()
                                        ),
                                        AppLang::En => format!(
                                            "Loaded {} queue rows from CSV.",
                                            st.queue.len()
                                        ),
                                    },
                                    LogKind::ReadOk,
                                );
                            }
                            Ok(_) => {
                                st.status_banner = (
                                    tr(lang, "File CSV kosong.", "CSV file is empty.").into(),
                                    LogKind::Error,
                                );
                            }
                            Err(e) => {
                                st.status_banner = (
                                    match lang {
                                        AppLang::Id => format!("Gagal baca CSV: {}", e),
                                        AppLang::En => format!("Failed to read CSV: {}", e),
                                    },
                                    LogKind::Error,
                                );
                            }
                        }
                    }
                }
            }

            if ui_neutral_btn(
                ui,
                if is_pro {
                    tr(lang, "Template CSV", "CSV Template")
                } else {
                    tr(lang, "Template CSV [PRO]", "CSV Template [PRO]")
                },
            )
            .clicked()
            {
                if st.require_pro("Template CSV Batch") {
                    if let Some(save_path) = rfd::FileDialog::new()
                        .add_filter("CSV Files", &["csv"])
                        .set_file_name("template_antrean_nfc.csv")
                        .save_file()
                    {
                        if save_sample_csv(&save_path, lang).is_ok() {
                            st.status_banner = (
                                match lang {
                                    AppLang::Id => {
                                        format!("Template CSV disimpan ke {:?}", save_path)
                                    }
                                    AppLang::En => {
                                        format!("CSV template saved to {:?}", save_path)
                                    }
                                },
                                LogKind::WriteOk,
                            );
                        }
                    }
                }
            }
        });
    });

    ui.add_space(8.0);

    // KARTU ANTREAN & OPSI MASSAL
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Daftar Antrean & Produksi",
                    "Queue & Production List",
                ))
                .size(17.0)
                .strong()
                .color(egui::Color32::WHITE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui_crimson_btn(ui, tr(lang, "Kosongkan", "Clear")).clicked() {
                    st.queue.clear();
                    st.current_idx = 0;
                    st.written_uids.clear();
                }
                if ui_amber_btn(ui, tr(lang, "Reset Status", "Reset Status")).clicked() {
                    for item in &mut st.queue {
                        item.done = false;
                    }
                    st.current_idx = 0;
                    st.written_uids.clear();
                    st.force_rescan = true;
                }
                if !st.queue.is_empty()
                    && ui_teal_btn(
                        ui,
                        if is_pro {
                            tr(lang, "Simpan CSV", "Save CSV")
                        } else {
                            tr(lang, "Simpan CSV [PRO]", "Save CSV [PRO]")
                        },
                    )
                    .clicked()
                {
                    if st.require_pro(tr(lang, "Simpan Antrean ke CSV", "Save Queue to CSV")) {
                        if let Some(save_path) = rfd::FileDialog::new()
                            .add_filter("CSV Files", &["csv"])
                            .set_file_name("antrean_nfc_tersimpan.csv")
                            .save_file()
                        {
                            if save_queue_to_csv(&save_path, &st.queue, lang).is_ok() {
                                st.status_banner = (
                                    match lang {
                                        AppLang::Id => format!("Antrean disimpan ke {:?}", save_path),
                                        AppLang::En => format!("Queue saved to {:?}", save_path),
                                    },
                                    LogKind::WriteOk,
                                );
                            }
                        }
                    }
                }
            });
        });

        ui.horizontal(|ui| {
            let mut dup_chk = is_pro && st.prevent_duplicate_uid;
            if ui_square_checkbox(
                ui,
                &mut dup_chk,
                if is_pro {
                    tr(lang, "Cegah UID ganda", "Prevent duplicate UID")
                } else {
                    tr(lang, "Cegah UID ganda [PRO]", "Prevent duplicate UID [PRO]")
                },
            )
            .changed()
            {
                if st.require_pro(tr(
                    lang,
                    "Proteksi Cegah UID Ganda",
                    "Duplicate UID Prevention",
                )) {
                    st.prevent_duplicate_uid = dup_chk;
                }
            }

            let mut rep_chk = is_pro && st.repeat_single_url;
            if ui_square_checkbox(
                ui,
                &mut rep_chk,
                if is_pro {
                    tr(lang, "Ulangi 1 data massal", "Repeat single data batch")
                } else {
                    tr(
                        lang,
                        "Ulangi 1 data massal [PRO]",
                        "Repeat single data batch [PRO]",
                    )
                },
            )
            .changed()
            {
                if st.require_pro(tr(
                    lang,
                    "Mode Penulisan Massal Berulang",
                    "Continuous Batch Write Mode",
                )) {
                    st.repeat_single_url = rep_chk;
                }
            }

            let mut lock_toggle = is_pro && st.lock_after_write;
            let lock_was_on = lock_toggle;
            if ui_square_checkbox(
                ui,
                &mut lock_toggle,
                egui::RichText::new(if is_pro {
                    tr(
                        lang,
                        "⚠ Kunci Permanen (OTP)",
                        "⚠ Permanent Lock (OTP)",
                    )
                } else {
                    tr(
                        lang,
                        "⚠ Kunci Permanen [PRO]",
                        "⚠ Permanent Lock [PRO]",
                    )
                })
                .strong()
                .color(if lock_was_on {
                    ACCENT_DANGER
                } else {
                    ACCENT_WARN
                }),
            )
                .on_hover_text(tr(
                    lang,
                    "Peringatan: Mengunci kartu secara permanen (Read-Only) setelah ditulis. Tidak dapat dibatalkan!",
                    "Warning: Permanently locks the tag (Read-Only) after writing. Irreversible!",
                ))
                .changed()
            {
                if st.require_pro(tr(
                    lang,
                    "Kunci Permanen Read-Only (OTP)",
                    "Permanent Read-Only Lock (OTP)",
                )) {
                    if lock_toggle {
                        st.show_lock_confirm_modal = true;
                    } else {
                        st.lock_after_write = false;
                    }
                }
            }
        });

        let total = st.queue.len();
        let completed = st.current_idx.min(total);
        let progress = if total > 0 {
            completed as f32 / total as f32
        } else {
            0.0
        };
        let p_text = if is_pro && st.repeat_single_url {
            match lang {
                AppLang::Id => format!("Mode Massal: {} kartu tertulis", st.written_uids.len()),
                AppLang::En => format!("Batch Mode: {} tags written", st.written_uids.len()),
            }
        } else {
            match lang {
                AppLang::Id => format!("Progres Antrean: {} / {} Selesai", completed, total),
                AppLang::En => format!("Queue Progress: {} / {} Completed", completed, total),
            }
        };

        // Teks progres di ATAS progress bar agar 0% tidak memunculkan artefak bulatan di belakang teks
        ui.label(
            egui::RichText::new(p_text)
                .size(13.5)
                .strong()
                .color(egui::Color32::from_rgb(215, 226, 240)),
        );
        ui.add(
            egui::ProgressBar::new(progress)
                .fill(ACCENT_PRIMARY)
                .desired_height(8.0),
        );

        ui.add_space(6.0);

        if let Some((saved_items, saved_idx)) = st.recoverable_session.clone() {
            egui::Frame::group(ui.style())
                .fill(BG_ELEVATED)
                .stroke(egui::Stroke::new(1.0_f32, ACCENT_PRIMARY))
                .rounding(egui::Rounding::same(6.0))
                .inner_margin(egui::Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(match lang {
                                AppLang::Id => format!(
                                    "Sesi antrean sebelumnya ditemukan ({} / {} selesai)",
                                    saved_idx,
                                    saved_items.len()
                                ),
                                AppLang::En => format!(
                                    "Previous queue session found ({} / {} completed)",
                                    saved_idx,
                                    saved_items.len()
                                ),
                            })
                            .size(13.5)
                            .strong()
                            .color(ACCENT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui_outlined_small_btn(ui, tr(lang, "Abaikan", "Dismiss")).clicked() {
                                st.recoverable_session = None;
                                clear_queue_session();
                            }
                            if ui_outlined_small_btn(
                                ui,
                                tr(lang, "Lanjutkan Sesi", "Resume Session"),
                            )
                            .clicked()
                            {
                                st.queue = saved_items;
                                st.current_idx = saved_idx;
                                st.recoverable_session = None;
                                st.written_uids.clear();
                                st.force_rescan = true;
                                st.status_banner = (
                                    match lang {
                                        AppLang::Id => format!(
                                            "Sesi antrean dipulihkan dari kartu #{}.",
                                            saved_idx + 1
                                        ),
                                        AppLang::En => format!(
                                            "Queue session resumed at item #{}.",
                                            saved_idx + 1
                                        ),
                                    },
                                    LogKind::ReadOk,
                                );
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }

        let mut remove_idx: Option<usize> = None;
        let active_idx = st.current_idx;

        egui::ScrollArea::vertical()
            .id_salt("queue_scroll")
            .min_scrolled_height(145.0)
            .max_height(260.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if st.queue.is_empty() {
                    ui.label(
                        egui::RichText::new(tr(
                            lang,
                            "Antrean kosong. Ketik data di atas atau impor CSV.",
                            "Queue is empty. Enter data above or import a CSV file.",
                        ))
                        .size(15.0)
                        .color(TEXT_MUTED)
                        .italics(),
                    );
                } else {
                    egui::Grid::new("queue_grid")
                        .num_columns(5)
                        .striped(true)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new("#").strong());
                            ui.label(egui::RichText::new("Label").strong());
                            ui.label(
                                egui::RichText::new(tr(lang, "Isi Data NDEF", "NDEF Data Content"))
                                    .strong(),
                            );
                            ui.label(egui::RichText::new("Status").strong());
                            ui.label("");
                            ui.end_row();

                            for (idx, item) in st.queue.iter_mut().enumerate() {
                                ui.label(format!("{}", idx + 1));
                                ui.add(
                                    egui::TextEdit::singleline(&mut item.label)
                                        .hint_text("-")
                                        .desired_width(105.0),
                                );
                                if item.kind == RecordKind::VCard {
                                    ui.label(
                                        egui::RichText::new(item.display_summary())
                                            .color(ACCENT_PRIMARY),
                                    );
                                } else {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut item.payload)
                                            .desired_width(250.0),
                                    );
                                }
                                if item.done {
                                    ui.label(
                                        egui::RichText::new(tr(lang, "Selesai", "Done"))
                                            .color(ACCENT_SUCCESS)
                                            .strong(),
                                    );
                                } else if idx == active_idx {
                                    ui.label(
                                        egui::RichText::new(tr(lang, "Aktif", "Active"))
                                            .color(ACCENT_PRIMARY)
                                            .strong(),
                                    );
                                } else {
                                    ui.label(
                                        egui::RichText::new(tr(lang, "Menunggu", "Pending"))
                                            .color(TEXT_MUTED),
                                    );
                                }
                                if ui_crimson_small_btn(ui, "X").clicked() {
                                    remove_idx = Some(idx);
                                }
                                ui.end_row();
                            }
                        });
                }
            });

        if let Some(idx) = remove_idx {
            st.queue.remove(idx);
            if st.current_idx >= st.queue.len() && st.current_idx > 0 {
                st.current_idx -= 1;
            }
        }
    });
}

fn render_inspect_tab(ui: &mut egui::Ui, st: &mut SharedState) {
    let is_pro = st.is_pro();
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Inspeksi & Duplikat Kartu Master",
                    "Master Card Inspection & Duplicate",
                ))
                .strong()
                .size(17.5),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui_outlined_btn(ui, tr(lang, "Baca Ulang", "Re-Read")).clicked() {
                    st.force_rescan = true;
                }
            });
        });

        ui.add_space(6.0);

        egui::Grid::new("inspect_grid")
            .num_columns(2)
            .spacing([16.0, 8.0])
            .show(ui, |ui| {
                ui.label("UID Chip:");
                ui.label(
                    egui::RichText::new(&st.inspected.uid_hex)
                        .monospace()
                        .strong()
                        .size(17.0)
                        .color(ACCENT_PRIMARY),
                );
                ui.end_row();

                ui.label(tr(lang, "Tipe & Kapasitas:", "Type & Capacity:"));
                ui.label(egui::RichText::new(&st.inspected.chip_type).strong().size(16.0));
                ui.end_row();

                ui.label(tr(lang, "Status Kunci:", "Lock Status:"));
                let l_col = if st.inspected.lock_status.contains("TERKUNCI PERMANEN") {
                    ACCENT_DANGER
                } else if st.inspected.is_locked {
                    ACCENT_WARN
                } else {
                    ACCENT_SUCCESS
                };
                ui.label(
                    egui::RichText::new(&st.inspected.lock_status)
                        .color(l_col)
                        .strong()
                        .size(16.0),
                );
                ui.end_row();
            });

        ui.add_space(8.0);
        ui.label(egui::RichText::new(tr(lang, "Isi Data NDEF:", "NDEF Content:")).strong());

        egui::Frame::group(ui.style())
            .fill(BG_ELEVATED)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(&st.inspected.ndef_summary)
                        .monospace()
                        .size(15.5)
                        .color(egui::Color32::WHITE),
                );
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if let Some(raw_msg) = st.inspected.raw_ndef_msg.clone() {
                let clone_label = if is_pro {
                    tr(lang, "Duplikat ke Antrean Tulis", "Duplicate to Write Queue")
                } else {
                    tr(
                        lang,
                        "Duplikat Kartu Master [PRO]",
                        "Duplicate Master Card [PRO]",
                    )
                };
                let clone_btn = egui::Button::new(
                    egui::RichText::new(clone_label)
                        .size(15.0)
                        .color(egui::Color32::from_rgb(15, 23, 42))
                        .strong(),
                )
                .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));

                if ui.add(clone_btn).clicked() {
                    if st.require_pro(tr(
                        lang,
                        "Duplikat Kartu Master NDEF",
                        "Duplicate Master NDEF Card",
                    )) {
                        let first_line = st
                            .inspected
                            .ndef_summary
                            .lines()
                            .next()
                            .unwrap_or("Duplikat Kartu")
                            .to_string();
                        let cloned_item = QueueItem {
                            label: format!("Duplikat {}", st.inspected.uid_hex),
                            payload: first_line,
                            secondary: String::new(),
                            is_open_wifi: false,
                            kind: RecordKind::RawCloned,
                            raw_ndef_msg: Some(raw_msg),
                            done: false,
                        };
                        st.queue = vec![cloned_item];
                        st.current_idx = 0;
                        st.written_uids.clear();
                        st.repeat_single_url = true;
                        st.mode = WorkMode::BatchEncode;
                        st.status_banner = (
                            tr(
                                lang,
                                "Data kartu master diduplikat! Tempelkan kartu kosong untuk menyalin.",
                                "Master card data duplicated! Tap blank tags to replicate.",
                            )
                            .into(),
                            LogKind::WriteOk,
                        );
                    }
                }
            }

            if ui_outlined_btn(ui, tr(lang, "Salin Teks", "Copy Text")).clicked() {
                ui.ctx().copy_text(st.inspected.ndef_summary.clone());
            }
        });

        if !st.inspected.memory_pages.is_empty() {
            ui.add_space(8.0);
            ui.label(egui::RichText::new("Memory Dump (Hex & ASCII):").strong());
            egui::ScrollArea::vertical()
                .id_salt("memory_dump_scroll")
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for line in &st.inspected.memory_pages {
                        ui.label(
                            egui::RichText::new(line)
                                .monospace()
                                .size(14.5)
                                .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(12.0);
                });
        }
    });
}

fn render_sector_dump_tab(ui: &mut egui::Ui, st: &mut SharedState) {
    let is_pro = st.is_pro();
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Spesifikasi Kartu & MIFARE Sector",
                    "Card Specifications & MIFARE Sectors",
                ))
                .strong()
                .size(17.5)
                .color(egui::Color32::WHITE),
            );

            if st.sector_analysis.uid_hex != "-" {
                let bcc_lower = st.sector_analysis.bcc_status.to_ascii_lowercase();
                let bcc_color = if bcc_lower.contains("invalid") || bcc_lower.contains("mismatch") {
                    ACCENT_DANGER
                } else if bcc_lower.contains("valid") {
                    ACCENT_SUCCESS
                } else {
                    ACCENT_PRIMARY
                };
                pill_status_badge(
                    ui,
                    &format!("BCC: {}", st.sector_analysis.bcc_status),
                    bcc_color,
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui_outlined_btn(ui, tr(lang, "Baca Ulang", "Re-Read")).clicked() {
                    st.force_rescan = true;
                }

                if ui_outlined_btn(ui, tr(lang, "Salin Laporan", "Copy Report")).clicked() {
                    ui.ctx()
                        .copy_text(st.sector_analysis.full_spec_report.clone());
                    st.status_banner = (
                        tr(
                            lang,
                            "Laporan spesifikasi & Block 0 disalin ke clipboard.",
                            "Specification & Block 0 report copied to clipboard.",
                        )
                        .into(),
                        LogKind::ReadOk,
                    );
                }

                if !st.sector_analysis.sectors.is_empty()
                    && ui_teal_btn(
                        ui,
                        if is_pro {
                            tr(lang, "Simpan Dump (.txt)", "Save Dump (.txt)")
                        } else {
                            tr(lang, "Simpan Dump [PRO]", "Save Dump [PRO]")
                        },
                    )
                    .clicked()
                {
                    if st.require_pro(tr(
                        lang,
                        "Ekspor Dump Sector (.txt)",
                        "Export Sector Dump (.txt)",
                    )) {
                        let default_name =
                            format!("dump_{}.txt", st.sector_analysis.uid_hex.replace(':', ""));
                        if let Some(save_path) = rfd::FileDialog::new()
                            .add_filter("Text Dump", &["txt"])
                            .set_file_name(&default_name)
                            .save_file()
                        {
                            if save_sector_dump_txt(&save_path, &st.sector_analysis).is_ok() {
                                st.status_banner = (
                                    match lang {
                                        AppLang::Id => {
                                            format!("Dump sector disimpan ke {:?}", save_path)
                                        }
                                        AppLang::En => {
                                            format!("Sector dump saved to {:?}", save_path)
                                        }
                                    },
                                    LogKind::WriteOk,
                                );
                            }
                        }
                    }
                }
            });
        });

        ui.add_space(6.0);

        ui.horizontal(|ui| {
            let sub_tabs = [
                (
                    SectorSubView::SpecReport,
                    tr(lang, " Spesifikasi & Block 0 ", " Specs & Block 0 "),
                ),
                (
                    SectorSubView::SectorBlocks,
                    if is_pro {
                        tr(lang, " Semua Sector ", " All Sectors ")
                    } else {
                        " Sector 0 (Free) "
                    },
                ),
                (
                    SectorSubView::WriteRestoreCuid,
                    if is_pro {
                        tr(lang, " Write & Duplikat CUID ", " Write & Duplicate CUID ")
                    } else {
                        " Write & CUID [PRO] "
                    },
                ),
                (
                    SectorSubView::KeyDictionary,
                    if is_pro {
                        tr(lang, " Kamus Kunci ", " Key Dictionary ")
                    } else {
                        " Keys [PRO] "
                    },
                ),
            ];

            for (sub_val, sub_label) in sub_tabs {
                let active = st.sector_sub_view == sub_val;
                let sbtn = egui::Button::new(
                    egui::RichText::new(sub_label)
                        .size(14.0)
                        .strong()
                        .color(if active {
                            egui::Color32::from_rgb(15, 23, 42)
                        } else {
                            BTN_TEXT_CRISP
                        }),
                )
                .fill(if active {
                    ACCENT_SUCCESS
                } else {
                    BTN_BG_IDLE
                })
                .stroke(if active {
                    egui::Stroke::new(1.2_f32, egui::Color32::from_rgb(134, 239, 172))
                } else {
                    egui::Stroke::new(1.1_f32, BTN_BORDER_IDLE)
                });

                if ui.add(sbtn).clicked() {
                    if (sub_val == SectorSubView::WriteRestoreCuid
                        || sub_val == SectorSubView::KeyDictionary)
                        && !st.require_pro("Write Sector / Clone CUID & Custom Keys")
                    {
                        continue;
                    }
                    st.sector_sub_view = sub_val;
                }
            }
        });

        ui.add_space(8.0);

        match st.sector_sub_view {
            SectorSubView::SpecReport => {
                egui::ScrollArea::vertical()
                    .id_salt("spec_report_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        egui::Frame::group(ui.style())
                            .fill(BG_ELEVATED)
                            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .rounding(egui::Rounding::same(8.0))
                            .inner_margin(egui::Margin::same(12.0))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(&st.sector_analysis.full_spec_report)
                                            .monospace()
                                            .size(14.5)
                                            .color(egui::Color32::WHITE),
                                    )
                                    .selectable(true),
                                );
                            });
                    });
            }

            SectorSubView::SectorBlocks => {
                if !is_pro {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(tr(
                                lang,
                                "Mode Gratis menampilkan Sector 0. Aktifkan PRO untuk membuka seluruh 16 / 40 Sector.",
                                "Free Mode displays Sector 0. Activate PRO to unlock all 16 / 40 Sectors.",
                            ))
                            .size(14.0)
                            .color(ACCENT_WARN),
                        );
                        if ui_amber_small_btn(
                            ui,
                            tr(lang, "Buka Semua Sector", "Unlock All Sectors"),
                        )
                        .clicked()
                        {
                            let _ = st.require_pro("Full Dump Seluruh Sector MIFARE Classic");
                        }
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("Filter:").size(14.0).color(TEXT_MUTED));
                        ui.selectable_value(
                            &mut st.sector_filter,
                            SectorFilter::AllSectors,
                            tr(lang, "Semua Sector", "All Sectors"),
                        );
                        ui.selectable_value(
                            &mut st.sector_filter,
                            SectorFilter::SectorZeroOnly,
                            tr(lang, "Hanya Sector 0", "Sector 0 Only"),
                        );
                        ui.selectable_value(
                            &mut st.sector_filter,
                            SectorFilter::UnlockedOnly,
                            tr(lang, "Sector Terbuka", "Unlocked Sectors"),
                        );
                    });
                }

                ui.add_space(6.0);

                egui::ScrollArea::vertical()
                    .id_salt("sector_blocks_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if st.sector_analysis.sectors.is_empty() {
                            ui.label(
                                egui::RichText::new(tr(
                                    lang,
                                    "Belum ada data sector. Tempelkan kartu MIFARE Classic atau NTAG ke reader.",
                                    "No sector data yet. Tap a MIFARE Classic or NTAG card to the reader.",
                                ))
                                .size(15.0)
                                .color(TEXT_MUTED)
                                .italics(),
                            );
                        } else {
                            for sec in &st.sector_analysis.sectors {
                                if !is_pro && sec.sector_index > 0 {
                                    continue;
                                }
                                if is_pro {
                                    match st.sector_filter {
                                        SectorFilter::SectorZeroOnly if sec.sector_index != 0 => {
                                            continue;
                                        }
                                        SectorFilter::UnlockedOnly if !sec.unlocked => continue,
                                        _ => {}
                                    }
                                }

                                let header_col = if sec.unlocked {
                                    ACCENT_SUCCESS
                                } else {
                                    ACCENT_DANGER
                                };

                                egui::Frame::group(ui.style())
                                    .fill(BG_ELEVATED)
                                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                                    .rounding(egui::Rounding::same(6.0))
                                    .inner_margin(egui::Margin::same(10.0))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "Sector {:02}",
                                                    sec.sector_index
                                                ))
                                                .monospace()
                                                .strong()
                                                .size(15.5)
                                                .color(ACCENT_PRIMARY),
                                            );
                                            ui.label(
                                                egui::RichText::new(&sec.auth_note)
                                                    .monospace()
                                                    .size(14.0)
                                                    .color(header_col),
                                            );
                                        });

                                        if sec.unlocked {
                                            ui.add_space(4.0);
                                            for blk in &sec.blocks {
                                                let row_col = if blk.role == "TRLR" {
                                                    ACCENT_WARN
                                                } else if blk.role == "BLK0" {
                                                    ACCENT_PRIMARY
                                                } else {
                                                    egui::Color32::WHITE
                                                };

                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "B{:03} [{}]: {}  | {}",
                                                        blk.block_index,
                                                        blk.role,
                                                        blk.hex_bytes,
                                                        blk.ascii_text
                                                    ))
                                                    .monospace()
                                                    .size(13.5)
                                                    .color(row_col),
                                                );
                                            }
                                        }
                                    });
                                ui.add_space(6.0);
                            }
                        }
                    });
            }

            SectorSubView::WriteRestoreCuid => {
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "1. Duplikat UID pada Kartu Magic Gen2 / CUID (Block 0)",
                        "1. Duplicate UID on Magic Gen2 / CUID Card (Block 0)",
                    ))
                    .strong()
                    .size(15.5)
                    .color(ACCENT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "Masukkan 4-Byte UID tujuan (8 karakter Hex). Check Byte (BCC) otomatis dihitung ulang.",
                        "Enter target 4-Byte UID (8 Hex characters). Check Byte (BCC) is recalculated automatically.",
                    ))
                    .size(14.0)
                    .color(TEXT_MUTED),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.cuid_target_uid_hex)
                            .hint_text(tr(lang, "Contoh: FE5E0F5D", "e.g. FE5E0F5D"))
                            .desired_width(210.0),
                    );
                    if !st.cuid_write_armed {
                        let btn = egui::Button::new(
                            egui::RichText::new(tr(
                                lang,
                                "Tulis Block 0 (CUID)",
                                "Write Block 0 (CUID)",
                            ))
                            .strong()
                            .color(egui::Color32::from_rgb(15, 23, 42)),
                        )
                        .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));
                        if ui.add(btn).clicked() {
                            st.cuid_write_armed = true;
                            st.force_rescan = true;
                            st.status_banner = (
                                tr(
                                    lang,
                                    "SIAP TULIS UID CUID: Tempelkan kartu Magic Gen2 / CUID ke reader...",
                                    "READY TO WRITE CUID: Tap a Magic Gen2 / CUID card to the reader...",
                                )
                                .into(),
                                LogKind::EraseOk,
                            );
                        }
                    } else if ui_crimson_btn(
                        ui,
                        tr(lang, "Batal Tulis CUID", "Cancel CUID Write"),
                    )
                    .clicked()
                    {
                        st.cuid_write_armed = false;
                    }
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "2. Restore / Tulis Ulang Dump Sector ke Kartu Target",
                        "2. Restore / Write Sector Dump to Target Card",
                    ))
                    .strong()
                    .size(15.5)
                    .color(ACCENT_SUCCESS),
                );
                ui_square_checkbox(
                    ui,
                    &mut st.skip_sector_trailer_restore,
                    tr(
                        lang,
                        "Lindungi Sector Trailer (lewati Block 3 agar Access Bits & Key aman)",
                        "Protect Sector Trailer (skip Block 3 to keep Access Bits & Keys safe)",
                    ),
                );
                ui.add_space(6.0);
                if st.sector_analysis.sectors.is_empty() {
                    ui.label(
                        egui::RichText::new(tr(
                            lang,
                            "Baca kartu sumber terlebih dahulu pada tab 'Sector & Spec' sebelum melakukan Restore.",
                            "Read a source card first in 'Sector & Spec' before performing a Restore.",
                        ))
                        .size(14.0)
                        .color(TEXT_MUTED),
                    );
                } else if !st.restore_dump_armed {
                    let rbtn = egui::Button::new(
                        egui::RichText::new(tr(
                            lang,
                            "Siapkan Restore Dump ke Kartu Berikutnya",
                            "Arm Dump Restore for Next Card",
                        ))
                        .strong()
                        .color(egui::Color32::from_rgb(15, 23, 42)),
                    )
                    .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));
                    if ui.add(rbtn).clicked() {
                        st.restore_dump_armed = true;
                        st.force_rescan = true;
                        st.status_banner = (
                            tr(
                                lang,
                                "MODE RESTORE DUMP AKTIF: Tempelkan kartu MIFARE Classic kosong untuk menulis ulang sector...",
                                "DUMP RESTORE ARMED: Tap a blank MIFARE Classic card to rewrite sectors...",
                            )
                            .into(),
                            LogKind::WriteOk,
                        );
                    }
                } else if ui_crimson_btn(
                    ui,
                    tr(lang, "Batalkan Restore Dump", "Cancel Dump Restore"),
                )
                .clicked()
                {
                    st.restore_dump_armed = false;
                }
            }

            SectorSubView::KeyDictionary => {
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "Daftar Kunci MIFARE Classic (6-Byte Hex / 12 karakter per baris):",
                        "MIFARE Classic Key Dictionary (6-Byte Hex / 12 chars per line):",
                    ))
                    .size(14.5)
                    .color(TEXT_MUTED),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut st.custom_keys_text)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(9)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui_amber_btn(
                        ui,
                        tr(lang, "Reset Key Default", "Reset Default Keys"),
                    )
                    .clicked()
                    {
                        st.custom_keys_text = DEFAULT_MIFARE_KEYS_TEXT.to_string();
                    }
                    let apply_btn = egui::Button::new(
                        egui::RichText::new(tr(
                            lang,
                            "Terapkan & Baca Ulang Kartu",
                            "Apply & Re-Read Card",
                        ))
                        .strong()
                        .color(egui::Color32::from_rgb(15, 23, 42)),
                    )
                    .fill(ACCENT_PRIMARY).stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255)));
                    if ui.add(apply_btn).clicked() {
                        st.force_rescan = true;
                        st.sector_sub_view = SectorSubView::SectorBlocks;
                    }
                });
            }
        }
    });
}

fn render_qc_tab(ui: &mut egui::Ui, st: &mut SharedState) {
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Verifikasi Kartu (Pengecekan Pasca-Cetak)",
                    "Card Verification (Post-Print Check)",
                ))
                .strong()
                .size(17.5),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui_amber_btn(ui, tr(lang, "Reset Counter", "Reset Counter"))
                    .clicked()
                {
                    st.qc_pass_count = 0;
                    st.qc_fail_count = 0;
                    st.qc_last_verdict = tr(
                        lang,
                        "Counter verifikasi direset.",
                        "Verification counter reset.",
                    )
                    .into();
                }
            });
        });

        ui.add_space(6.0);
        ui_square_checkbox(
            ui,
            &mut st.qc_match_queue,
            tr(
                lang,
                "Mode Re-Audit Antrean / CSV (cocokkan berurutan dengan daftar antrean)",
                "Queue / CSV Re-Audit Mode (match sequentially against active queue)",
            ),
        );

        if st.qc_match_queue {
            ui.add_space(4.0);
            egui::Frame::group(ui.style())
                .fill(BG_ELEVATED)
                .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                .rounding(egui::Rounding::same(6.0))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if st.queue.is_empty() {
                        ui.label(
                            egui::RichText::new(tr(
                                lang,
                                "Antrean kosong. Impor CSV atau Generate Batch di tab 'Tulis Tag' terlebih dahulu.",
                                "Queue is empty. Import CSV or Generate Batch in the 'Write Tag' tab first.",
                            ))
                            .size(13.5)
                            .color(ACCENT_WARN),
                        );
                    } else if st.qc_audit_idx >= st.queue.len() {
                        ui.label(
                            egui::RichText::new(match lang {
                                AppLang::Id => format!(
                                    "Audit Selesai: Seluruh {} kartu dalam antrean telah diverifikasi.",
                                    st.queue.len()
                                ),
                                AppLang::En => format!(
                                    "Audit Complete: All {} items in queue have been verified.",
                                    st.queue.len()
                                ),
                            })
                            .size(14.0)
                            .strong()
                            .color(ACCENT_SUCCESS),
                        );
                    } else {
                        let cur_target = &st.queue[st.qc_audit_idx];
                        ui.label(
                            egui::RichText::new(match lang {
                                AppLang::Id => format!(
                                    "Target Audit #{}/{} ({}): {}",
                                    st.qc_audit_idx + 1,
                                    st.queue.len(),
                                    cur_target.label,
                                    cur_target.display_summary()
                                ),
                                AppLang::En => format!(
                                    "Audit Target #{}/{} ({}): {}",
                                    st.qc_audit_idx + 1,
                                    st.queue.len(),
                                    cur_target.label,
                                    cur_target.display_summary()
                                ),
                            })
                            .size(14.0)
                            .strong()
                            .color(ACCENT_PRIMARY),
                        );
                    }

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui_outlined_small_btn(
                            ui,
                            tr(lang, "Lewati Item", "Skip Item"),
                        )
                        .clicked()
                        {
                            if st.qc_audit_idx < st.queue.len() {
                                st.qc_audit_idx += 1;
                            }
                        }
                        if ui_outlined_small_btn(
                            ui,
                            tr(lang, "Reset Sesi Audit", "Reset Audit Session"),
                        )
                        .clicked()
                        {
                            st.qc_audit_idx = 0;
                            st.qc_pass_count = 0;
                            st.qc_fail_count = 0;
                            st.qc_audit_records.clear();
                            st.qc_last_verdict = "Sesi audit QC direset. Tempelkan kartu pertama.".into();
                        }
                    });
                });
        } else {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Target Teks / URL yang Wajib Ada di Kartu (kosongkan jika hanya cek NDEF tidak kosong):",
                    "Required Text / URL on Card (leave empty to only verify non-empty NDEF):",
                ))
                .size(14.5)
                .color(TEXT_MUTED),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.qc_expected_text)
                    .hint_text(tr(
                        lang,
                        "Contoh: https://tokoanda.com/promo",
                        "e.g. https://yourstore.com/promo",
                    ))
                    .desired_width(ui.available_width()),
            );
        }
        ui_square_checkbox(
            ui,
            &mut st.qc_require_locked,
            tr(
                lang,
                "Wajib berstatus TERKUNCI (OTP / Password) agar lolos verifikasi",
                "Require LOCKED status (OTP / Password) to pass verification",
            ),
        );
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(tr(
                lang,
                "Tempelkan tumpukan kartu hasil cetak satu per satu. Aplikasi akan memberi bunyi Beep tinggi jika LOLOS, dan Beep ganda jika GAGAL.",
                "Tap printed cards one by one. A single high beep plays on PASS, and a double beep plays on FAIL.",
            ))
            .size(14.5)
            .color(ACCENT_PRIMARY),
        );
    });

    ui.add_space(8.0);

    // KARTU HASIL VERIFIKASI KARTU TERAKHIR (Memanfaatkan ruang bawah kolom kiri agar seimbang & informatif)
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let verdict = st.qc_last_verdict.clone();
        let is_pass = verdict.starts_with("LOLOS QC");
        let is_fail = verdict.starts_with("GAGAL QC");

        let (badge_txt, badge_col) = if is_pass {
            (tr(lang, "LOLOS / PASS", "PASS"), ACCENT_SUCCESS)
        } else if is_fail {
            (tr(lang, "GAGAL / FAIL", "FAIL"), ACCENT_DANGER)
        } else {
            (tr(lang, "MENUNGGU TAP", "WAITING TAP"), ACCENT_WARN)
        };

        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(tr(
                    lang,
                    "Hasil Verifikasi Kartu Terakhir",
                    "Last Card Verification Result",
                ))
                .strong()
                .size(17.0)
                .color(egui::Color32::WHITE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                pill_status_badge(ui, badge_txt, badge_col);
            });
        });

        ui.add_space(8.0);

        // Ekstrak UID & Ringkasan dari qc_last_verdict jika tersedia
        let tested_uid = if let (Some(s), Some(e)) = (verdict.find('['), verdict.find(']')) {
            if e > s + 1 {
                verdict[s + 1..e].to_string()
            } else {
                st.last_uid_hex.clone()
            }
        } else {
            "-".to_string()
        };

        let expected_display = if st.qc_match_queue {
            if st.queue.is_empty() {
                tr(lang, "(Antrean kosong)", "(Empty queue)").to_string()
            } else if st.qc_audit_idx >= st.queue.len() {
                tr(lang, "(Semua item antrean selesai)", "(All queue items completed)").to_string()
            } else {
                format!(
                    "[#{}/{}] {}",
                    st.qc_audit_idx + 1,
                    st.queue.len(),
                    st.queue[st.qc_audit_idx].display_summary()
                )
            }
        } else if st.qc_expected_text.trim().is_empty() {
            tr(
                lang,
                "(Semua NDEF tidak kosong)",
                "(Any non-empty NDEF record)",
            )
            .to_string()
        } else {
            st.qc_expected_text.trim().to_string()
        };

        egui::Frame::group(ui.style())
            .fill(BG_ELEVATED)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("qc_result_detail_grid")
                    .num_columns(2)
                    .spacing([14.0, 8.0])
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(tr(lang, "UID Kartu Diuji:", "Tested Card UID:"))
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(&tested_uid)
                                .monospace()
                                .strong()
                                .size(16.0)
                                .color(ACCENT_PRIMARY),
                        );
                        ui.end_row();

                        ui.label(
                            egui::RichText::new(tr(lang, "Target Wajib:", "Expected Target:"))
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(&expected_display)
                                .monospace()
                                .size(14.5)
                                .color(egui::Color32::WHITE),
                        );
                        ui.end_row();

                        ui.label(
                            egui::RichText::new(tr(lang, "Syarat Kunci:", "Lock Requirement:"))
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(if st.qc_require_locked {
                                tr(
                                    lang,
                                    "Wajib Terkunci (OTP / PWD)",
                                    "Lock Required (OTP / PWD)",
                                )
                            } else {
                                tr(lang, "Opsional (Bebas)", "Optional (Any)")
                            })
                            .size(14.5)
                            .color(if st.qc_require_locked {
                                ACCENT_WARN
                            } else {
                                TEXT_MUTED
                            }),
                        );
                        ui.end_row();

                        ui.label(
                            egui::RichText::new(tr(lang, "Detail Pembacaan:", "Read Details:"))
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(&verdict)
                                .size(14.5)
                                .strong()
                                .color(badge_col),
                        );
                        ui.end_row();
                    });
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(match lang {
                    AppLang::Id => format!("Total Lolos: {}", st.qc_pass_count),
                    AppLang::En => format!("Total Passed: {}", st.qc_pass_count),
                })
                .size(15.0)
                .strong()
                .color(ACCENT_SUCCESS),
            );
            ui.separator();
            ui.label(
                egui::RichText::new(match lang {
                    AppLang::Id => format!("Total Gagal: {}", st.qc_fail_count),
                    AppLang::En => format!("Total Failed: {}", st.qc_fail_count),
                })
                .size(15.0)
                .strong()
                .color(ACCENT_DANGER),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let export_label = match lang {
                    AppLang::Id => format!("Ekspor Laporan Audit CSV ({})", st.qc_audit_records.len()),
                    AppLang::En => format!("Export Audit CSV Report ({})", st.qc_audit_records.len()),
                };
                if ui_outlined_small_btn(ui, export_label).clicked() {
                    if st.qc_audit_records.is_empty() {
                        st.status_banner = (
                            tr(
                                lang,
                                "Belum ada data audit QC untuk diekspor.",
                                "No QC audit records available to export.",
                            )
                            .to_string(),
                            LogKind::Error,
                        );
                    } else {
                        let default_name = format!(
                            "qc_audit_report_{}.csv",
                            Local::now().format("%Y%m%d_%H%M%S")
                        );
                        if let Some(save_path) = rfd::FileDialog::new()
                            .set_file_name(&default_name)
                            .add_filter("CSV File", &["csv"])
                            .save_file()
                        {
                            match export_qc_audit_csv(&save_path, &st.qc_audit_records) {
                                Ok(_) => {
                                    st.status_banner = (
                                        match lang {
                                            AppLang::Id => format!(
                                                "Laporan audit QC ({} baris) tersimpan ke {}",
                                                st.qc_audit_records.len(),
                                                save_path.display()
                                            ),
                                            AppLang::En => format!(
                                                "QC audit report ({} rows) saved to {}",
                                                st.qc_audit_records.len(),
                                                save_path.display()
                                            ),
                                        },
                                        LogKind::WriteOk,
                                    );
                                }
                                Err(err) => {
                                    st.status_banner = (
                                        format!("Gagal mengekspor laporan audit CSV: {}", err),
                                        LogKind::Error,
                                    );
                                }
                            }
                        }
                    }
                }
            });
        });
    });
}

fn export_qc_audit_csv(path: &Path, records: &[QcAuditRecord]) -> Result<(), String> {
    let mut wtr = WriterBuilder::new()
        .from_path(path)
        .map_err(|e| e.to_string())?;
    wtr.write_record([
        "No",
        "Timestamp",
        "Card_UID",
        "Expected_Payload",
        "Actual_NDEF",
        "Lock_Status",
        "Audit_Status",
        "Notes",
    ])
    .map_err(|e| e.to_string())?;

    for rec in records {
        wtr.write_record([
            rec.seq_no.to_string(),
            rec.timestamp.clone(),
            rec.uid_hex.clone(),
            rec.expected_payload.clone(),
            rec.actual_ndef.clone(),
            rec.lock_status.clone(),
            rec.status.clone(),
            rec.note.clone(),
        ])
        .map_err(|e| e.to_string())?;
    }
    wtr.flush().map_err(|e| e.to_string())
}

fn render_erase_tab(ui: &mut egui::Ui, st: &mut SharedState) {
    let is_pro = st.is_pro();
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            egui::RichText::new(tr(
                lang,
                "Konfirmasi Penghapusan Data NDEF",
                "NDEF Data Erase Confirmation",
            ))
            .strong()
            .size(17.5),
        );
        ui.add_space(6.0);
        ui.label(tr(
            lang,
            "• Menulis header NDEF kosong (03 00 FE 00) pada Page 4.",
            "• Writes empty NDEF header (03 00 FE 00) on Page 4.",
        ));
        ui.label(tr(
            lang,
            "• Membersihkan sisa data URL/teks pada seluruh blok memori chip.",
            "• Clears leftover URL/text bytes across remaining chip memory blocks.",
        ));
        ui.add_space(10.0);

        // Pilihan Mode Hapus (dipindahkan dari header atas ke dalam tab Hapus NDEF)
        egui::Frame::group(ui.style())
            .fill(BG_ELEVATED)
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(tr(lang, "Pilih Mode Penghapusan:", "Select Erase Mode:"))
                        .size(14.5)
                        .strong()
                        .color(egui::Color32::WHITE),
                );
                ui.add_space(4.0);

                if ui
                    .radio(
                        !st.erase_continuous,
                        tr(
                            lang,
                            "Hapus 1x Tap (otomatis terkunci kembali setelah 1 kartu terhapus)",
                            "Single Tap Erase (automatically re-locks after erasing 1 tag)",
                        ),
                    )
                    .clicked()
                {
                    st.erase_continuous = false;
                }

                let cont_label = if is_pro {
                    tr(
                        lang,
                        "Hapus Massal Berulang (tetap aktif untuk banyak kartu)",
                        "Continuous Batch Erase (stays armed for multiple tags)",
                    )
                } else {
                    tr(
                        lang,
                        "Hapus Massal Berulang [PRO]",
                        "Continuous Batch Erase [PRO]",
                    )
                };
                if ui.radio(is_pro && st.erase_continuous, cont_label).clicked() {
                    if st.require_pro(tr(
                        lang,
                        "Mode Hapus Massal Berulang",
                        "Continuous Batch Erase Mode",
                    )) {
                        st.erase_continuous = true;
                    }
                }
            });

        ui.add_space(12.0);

        if !st.erase_tab_armed {
            let arm_btn = egui::Button::new(
                egui::RichText::new(tr(
                    lang,
                    "Konfirmasi: Siap Hapus Data NDEF",
                    "Confirm: Ready to Erase NDEF",
                ))
                .size(16.0)
                .color(egui::Color32::WHITE)
                .strong(),
            )
            .fill(egui::Color32::from_rgb(220, 38, 38)).stroke(egui::Stroke::new(1.2_f32, egui::Color32::from_rgb(252, 165, 165)));

            if ui.add(arm_btn).clicked() {
                st.erase_tab_armed = true;
                st.force_rescan = true;
                st.status_banner = (
                    tr(
                        lang,
                        "KONFIRMASI DITERIMA: Tempelkan kartu NFC ke reader sekarang untuk menghapus NDEF...",
                        "CONFIRMED: Tap an NFC tag to the reader now to erase NDEF...",
                    )
                    .into(),
                    LogKind::Error,
                );
            }
        } else {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(tr(
                        lang,
                        "● STATUS AKTIF - Tempelkan kartu ke reader sekarang...",
                        "● ARMED - Tap a tag to the reader now...",
                    ))
                    .size(15.5)
                    .color(ACCENT_DANGER)
                    .strong(),
                );
                if ui_crimson_btn(ui, tr(lang, "Batalkan", "Cancel")).clicked() {
                    st.erase_tab_armed = false;
                }
            });
        }
    });
}

fn render_uid_logger_tab(
    ui: &mut egui::Ui,
    st: &mut SharedState,
    settings_dirty: &mut bool,
) {
    let is_pro = st.is_pro();
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            egui::RichText::new(tr(
                lang,
                "Detail UID, Keyboard HID & Local HTTP Webhook",
                "UID Details, HID Keyboard & Local HTTP Webhook",
            ))
            .strong()
            .size(17.5),
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label(tr(lang, "Format UID:", "UID Format:"));
            let prev_fmt = st.auto_copy_format;
            egui::ComboBox::from_id_salt("autocopy_fmt_combo")
                .width(220.0)
                .selected_text(st.auto_copy_format.label(lang))
                .show_ui(ui, |ui| {
                    for fmt in [
                        UidCopyFormat::Decimal10,
                        UidCopyFormat::HexColon,
                        UidCopyFormat::HexPlain,
                        UidCopyFormat::ReverseHex,
                    ] {
                        ui.selectable_value(&mut st.auto_copy_format, fmt, fmt.label(lang));
                    }
                });
            if st.auto_copy_format != prev_fmt {
                *settings_dirty = true;
            }

            if ui_square_checkbox(ui, &mut st.auto_copy_uid, "Auto-Copy Clipboard")
                .changed()
            {
                *settings_dirty = true;
            }
        });

        ui.horizontal(|ui| {
            let mut hid_chk = is_pro && st.hid_keyboard_mode;
            let hid_lbl = if is_pro {
                tr(
                    lang,
                    "Mode Keyboard HID (Auto-Ketik)",
                    "HID Keyboard Mode (Auto-Type)",
                )
            } else {
                tr(
                    lang,
                    "Mode Keyboard HID (Auto-Ketik) [PRO]",
                    "HID Keyboard Mode (Auto-Type) [PRO]",
                )
            };
            if ui_square_checkbox(ui, &mut hid_chk, hid_lbl).changed() {
                if st.require_pro("Mode Keyboard HID Auto-Ketik") {
                    st.hid_keyboard_mode = hid_chk;
                }
            }

            if is_pro && st.hid_keyboard_mode {
                let prev_suf = st.hid_suffix;
                egui::ComboBox::from_id_salt("hid_suffix_combo")
                    .width(170.0)
                    .selected_text(st.hid_suffix.label(lang))
                    .show_ui(ui, |ui| {
                        for suf in [HidSuffix::Enter, HidSuffix::Tab, HidSuffix::None] {
                            ui.selectable_value(&mut st.hid_suffix, suf, suf.label(lang));
                        }
                    });
                if st.hid_suffix != prev_suf {
                    *settings_dirty = true;
                }
            }
        });

        if is_pro && st.hid_keyboard_mode {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Prefix:").size(14.5).color(TEXT_MUTED));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut st.hid_prefix)
                            .hint_text(tr(lang, "Sebelum UID", "Before UID"))
                            .desired_width(160.0),
                    )
                    .changed()
                {
                    *settings_dirty = true;
                }

                ui.label(egui::RichText::new("Suffix:").size(14.5).color(TEXT_MUTED));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut st.hid_custom_suffix)
                            .hint_text(tr(lang, "Sesudah UID", "After UID"))
                            .desired_width(160.0),
                    )
                    .changed()
                {
                    *settings_dirty = true;
                }
            });
        }

        // FITUR PRO 5: LOCAL HTTP WEBHOOK API
        ui.horizontal(|ui| {
            let mut wh_chk = is_pro && st.webhook_enabled;
            let wh_lbl = if is_pro {
                tr(
                    lang,
                    "Kirim Webhook HTTP POST (JSON)",
                    "Send HTTP POST Webhook (JSON)",
                )
            } else {
                tr(
                    lang,
                    "Kirim Webhook HTTP POST (JSON) [PRO]",
                    "Send HTTP POST Webhook (JSON) [PRO]",
                )
            };
            if ui_square_checkbox(ui, &mut wh_chk, wh_lbl).changed() {
                if st.require_pro("Local HTTP Webhook API") {
                    st.webhook_enabled = wh_chk;
                }
            }
            if is_pro && st.webhook_enabled {
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut st.webhook_url)
                            .hint_text("http://127.0.0.1:8080/nfc-tap")
                            .desired_width(ui.available_width()),
                    )
                    .changed()
                {
                    *settings_dirty = true;
                }
            }
        });

        ui.add_space(8.0);

        egui::Grid::new("uid_info_grid")
            .num_columns(3)
            .spacing([14.0, 10.0])
            .show(ui, |ui| {
                ui.label("UID Hex (Colon):");
                ui.label(
                    egui::RichText::new(&st.last_uid_hex)
                        .monospace()
                        .strong()
                        .size(17.0)
                        .color(ACCENT_PRIMARY),
                );
                if ui_outlined_small_btn(ui, tr(lang, "Salin", "Copy")).clicked() {
                    ui.ctx().copy_text(st.last_uid_hex.clone());
                }
                ui.end_row();

                ui.label(tr(lang, "UID Hex Polos:", "Plain Hex UID:"));
                ui.label(
                    egui::RichText::new(&st.last_uid_plain)
                        .monospace()
                        .strong()
                        .size(17.0),
                );
                if ui_outlined_small_btn(ui, tr(lang, "Salin", "Copy")).clicked() {
                    ui.ctx().copy_text(st.last_uid_plain.clone());
                }
                ui.end_row();

                ui.label("UID Reverse Hex:");
                ui.label(
                    egui::RichText::new(&st.last_uid_rev_hex)
                        .monospace()
                        .strong()
                        .size(17.0),
                );
                if ui_outlined_small_btn(ui, tr(lang, "Salin", "Copy")).clicked() {
                    ui.ctx().copy_text(st.last_uid_rev_hex.clone());
                }
                ui.end_row();

                ui.label("UID Decimal 10-Digit:");
                ui.label(
                    egui::RichText::new(&st.last_uid_dec)
                        .monospace()
                        .strong()
                        .size(17.0)
                        .color(ACCENT_SUCCESS),
                );
                if ui_outlined_small_btn(ui, tr(lang, "Salin", "Copy")).clicked() {
                    ui.ctx().copy_text(st.last_uid_dec.clone());
                }
                ui.end_row();
            });
    });
}

fn render_about_tab(ui: &mut egui::Ui, st: &mut SharedState, is_pro: bool) {
    let lang = st.lang;
    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("Universal NFC Batch Studio v1.3.0 — Intelizer Project")
                    .size(18.0)
                    .strong()
                    .color(egui::Color32::WHITE),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                pill_status_badge(
                    ui,
                    if is_pro { "PRO EDITION" } else { "FREE EDITION" },
                    if is_pro { ACCENT_SUCCESS } else { ACCENT_WARN },
                );
            });
        });

        ui.label(
            egui::RichText::new(if is_pro {
                tr(
                    lang,
                    "Status Lisensi: PRO EDITION (Aktif Permanen pada Perangkat Ini • Offline RSA-1024)",
                    "License Status: PRO EDITION (Permanently Active on This Device • Offline RSA-1024)",
                )
            } else {
                tr(
                    lang,
                    "Status Lisensi: FREE EDITION — Buka detail perbandingan fitur atau masukkan kunci lisensi PRO",
                    "License Status: FREE EDITION — View feature comparison or enter a PRO license key",
                )
            })
            .size(14.5)
            .color(if is_pro { ACCENT_SUCCESS } else { ACCENT_WARN }),
        );

        ui.add_space(8.0);

        // Info Hardware ID & Tombol Modal Lisensi PRO
        egui::Frame::none()
            .fill(egui::Color32::from_rgb(13, 21, 35))
            .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::symmetric(12.0, 8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Hardware ID:")
                            .size(14.0)
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        egui::RichText::new(&st.hardware_id)
                            .monospace()
                            .size(15.5)
                            .strong()
                            .color(ACCENT_WARN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui_outlined_small_btn(
                            ui,
                            if is_pro {
                                tr(lang, "Info Lisensi PRO", "PRO License Info")
                            } else {
                                tr(lang, "Detail & Aktivasi PRO", "PRO Details & Activate")
                            },
                        )
                        .clicked()
                        {
                            st.upgrade_reason.clear();
                            st.show_upgrade_modal = true;
                        }
                        if ui_neutral_small_btn(
                            ui,
                            tr(lang, "Salin ID", "Copy ID"),
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(st.hardware_id.clone());
                            st.status_banner = (
                                tr(
                                    lang,
                                    "Hardware ID disalin ke clipboard.",
                                    "Hardware ID copied to clipboard.",
                                )
                                .into(),
                                LogKind::ReadOk,
                            );
                        }
                    });
                });
            });

        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(tr(
                lang,
                "• Mode Gratis (Free Edition): Tulis & hapus NDEF satuan, baca & duplikat isi kartu, inspeksi spesifikasi ISO 14443-3A & Sector 0, serta pencatat UID live.",
                "• Free Edition: Single-tag NDEF write & erase, read & duplicate tag content, ISO 14443-3A & Sector 0 spec inspection, and live UID logging.",
            ))
            .size(14.5),
        );
        ui.add_space(3.0);
        ui.label(
            egui::RichText::new(tr(
                lang,
                "• Mode Komersial (PRO Edition): Antrean batch massal, Impor/Ekspor CSV lintas regional (BOM UTF-8, pemisah ';' & ','), Dynamic {UID} Mirroring, Password NTAG (PWD/PACK), Full Dump & Write Sector MIFARE, Clone CUID Block 0, Verifikasi QC Post-Print, Keyboard HID & Webhook HTTP.",
                "• Commercial PRO Edition: Mass batch queue, multi-regional CSV Import/Export (UTF-8 BOM, ';' & ',' delimiters), Dynamic {UID} Mirroring, NTAG Password (PWD/PACK), Full MIFARE Sector Dump & Write, CUID Block 0 Clone, Post-Print QC Verification, HID Keyboard & HTTP Webhook.",
            ))
            .size(14.5),
        );
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(tr(
                lang,
                "Kompatibilitas Reader PC/SC: ACS ACR122U, ACR1252U, ACR1552U, Identiv uTrust, Duali & reader CCID standar.",
                "PC/SC Reader Compatibility: ACS ACR122U, ACR1252U, ACR1552U, Identiv uTrust, Duali & standard CCID readers.",
            ))
            .size(13.5)
            .color(TEXT_MUTED),
        );
    });
}

fn render_right_history_panel(ui: &mut egui::Ui, st: &mut SharedState, is_pro: bool) {
    let lang = st.lang;
    let count_write = st
        .logs
        .iter()
        .filter(|l| l.kind == LogKind::WriteOk)
        .count();
    let count_erase = st
        .logs
        .iter()
        .filter(|l| l.kind == LogKind::EraseOk)
        .count();
    let count_err = st
        .logs
        .iter()
        .filter(|l| l.kind == LogKind::Error)
        .count();

    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(match lang {
                    AppLang::Id => format!("Tertulis: {}", count_write),
                    AppLang::En => format!("Written: {}", count_write),
                })
                .size(16.0)
                .color(ACCENT_SUCCESS)
                .strong(),
            );
            ui.separator();
            ui.label(
                egui::RichText::new(match lang {
                    AppLang::Id => format!("Dihapus: {}", count_erase),
                    AppLang::En => format!("Erased: {}", count_erase),
                })
                .size(16.0)
                .color(ACCENT_WARN)
                .strong(),
            );
            ui.separator();
            ui.label(
                egui::RichText::new(match lang {
                    AppLang::Id => format!("Gagal: {}", count_err),
                    AppLang::En => format!("Failed: {}", count_err),
                })
                .size(16.0)
                .color(ACCENT_DANGER)
                .strong(),
            );
        });

        ui.add_space(6.0);

        ui.horizontal(|ui| {
            // Tombol Ekspor CSV mengikuti palet 60-30-10: Slate netral saat kosong, Sky Blue saat ada data
            let has_logs = !st.logs.is_empty();
            let export_btn = egui::Button::new(
                egui::RichText::new(if is_pro {
                    tr(lang, "Ekspor CSV", "Export CSV")
                } else {
                    tr(lang, "Ekspor CSV [PRO]", "Export CSV [PRO]")
                })
                .size(14.5)
                .color(if has_logs {
                    egui::Color32::from_rgb(15, 23, 42)
                } else {
                    BTN_TEXT_CRISP
                })
                .strong(),
            )
            .fill(if has_logs {
                ACCENT_PRIMARY
            } else {
                BTN_BG_IDLE
            })
            .stroke(if has_logs {
                egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(147, 224, 255))
            } else {
                egui::Stroke::new(1.0_f32, BTN_BORDER_IDLE)
            });

            if ui.add(export_btn).clicked() {
                if st.require_pro(tr(
                    lang,
                    "Ekspor Laporan Riwayat CSV",
                    "Export History Report CSV",
                )) {
                    if let Some(save_path) = rfd::FileDialog::new()
                        .add_filter("CSV Files", &["csv"])
                        .set_file_name("laporan_nfc.csv")
                        .save_file()
                    {
                        if export_logs_to_path(&save_path, &st.logs, lang).is_ok() {
                            st.status_banner = (
                                match lang {
                                    AppLang::Id => {
                                        format!("Laporan berhasil disimpan ke {:?}", save_path)
                                    }
                                    AppLang::En => {
                                        format!("Report saved successfully to {:?}", save_path)
                                    }
                                },
                                LogKind::WriteOk,
                            );
                        }
                    }
                }
            }

            if ui_neutral_btn(ui, tr(lang, "Folder Log", "Log Folder"))
                .clicked()
            {
                open_current_folder();
            }

            if ui_crimson_btn(ui, tr(lang, "Bersihkan", "Clear")).clicked() {
                st.logs.clear();
            }
        });
    });

    ui.add_space(8.0);

    card_frame(ui).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            egui::RichText::new(match lang {
                AppLang::Id => format!("Riwayat Transaksi Live ({})", st.logs.len()),
                AppLang::En => format!("Live Transaction History ({})", st.logs.len()),
            })
            .size(17.0)
            .strong()
            .color(egui::Color32::WHITE),
        );
        ui.add_space(6.0);

        egui::ScrollArea::vertical()
            .id_salt("logs_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if st.logs.is_empty() {
                    ui.label(
                        egui::RichText::new(tr(
                            lang,
                            "Belum ada transaksi kartu.",
                            "No card transactions yet.",
                        ))
                        .size(15.0)
                        .color(TEXT_MUTED)
                        .italics(),
                    );
                } else {
                    egui::Grid::new("logs_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(tr(lang, "Waktu", "Time")).strong());
                            ui.label(egui::RichText::new("UID").strong());
                            ui.label(
                                egui::RichText::new(tr(lang, "Isi / Aksi", "Data / Action"))
                                    .strong(),
                            );
                            ui.label(egui::RichText::new("Status").strong());
                            ui.end_row();

                            for entry in st.logs.iter().rev() {
                                let time_short = entry
                                    .waktu
                                    .split_whitespace()
                                    .last()
                                    .unwrap_or(&entry.waktu);
                                ui.label(egui::RichText::new(time_short).color(TEXT_MUTED));
                                ui.label(
                                    egui::RichText::new(&entry.uid_hex)
                                        .monospace()
                                        .size(14.0),
                                );
                                let summary = if entry.label.is_empty() {
                                    entry.data.clone()
                                } else {
                                    format!("[{}] {}", entry.label, entry.data)
                                };
                                ui.label(summary);
                                let col = match entry.kind {
                                    LogKind::WriteOk => ACCENT_SUCCESS,
                                    LogKind::EraseOk => ACCENT_WARN,
                                    LogKind::ReadOk => ACCENT_PRIMARY,
                                    LogKind::Error => ACCENT_DANGER,
                                };
                                ui.label(egui::RichText::new(&entry.status).color(col).strong());
                                ui.end_row();
                            }
                        });
                }
            });
    });
}

// ==================== WORKER & PROTOKOL PC/SC ====================

fn build_window_icon() -> egui::IconData {
    let size: u32 = 64;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let cx = s * 0.5;
    let cy = s * 0.5;
    let r = s * 0.35;

    let pts = [
        (cx + r * 0.62, cy - r * 0.62),
        (cx + r * 0.12, cy - r * 0.72),
        (cx - r * 0.38, cy - r * 0.25),
        (cx + r * 0.38, cy + r * 0.25),
        (cx - r * 0.12, cy + r * 0.72),
        (cx - r * 0.62, cy + r * 0.62),
    ];

    let dist_to_seg = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let wx = px - ax;
        let wy = py - ay;
        let len_sq = vx * vx + vy * vy;
        let t = if len_sq > 0.0 {
            ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let proj_x = ax + t * vx;
        let proj_y = ay + t * vy;
        ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
    };

    for y in 0..size {
        for x in 0..size {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;

            // Signed distance to rounded square [2..62], radius 14
            let half = s * 0.5 - 2.0;
            let rad = 14.0;
            let qx = (px - cx).abs() - (half - rad);
            let qy = (py - cy).abs() - (half - rad);
            let sd_box = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - rad;

            let idx = ((y * size + x) * 4) as usize;
            if sd_box > 0.5 {
                continue;
            }

            let cov = (0.5 - sd_box).clamp(0.0, 1.0);
            let mut cr = 10.0_f32;
            let mut cg = 15.0_f32;
            let mut cb = 25.0_f32;

            let blend_pink = |r_cur: &mut f32, g_cur: &mut f32, b_cur: &mut f32, alpha: f32| {
                let a = alpha.clamp(0.0, 1.0);
                *r_cur = *r_cur * (1.0 - a) + 255.0 * a;
                *g_cur = *g_cur * (1.0 - a) + 30.0 * a;
                *b_cur = *b_cur * (1.0 - a) + 138.0 * a;
            };

            // Border stroke
            if sd_box > -2.2 {
                blend_pink(&mut cr, &mut cg, &mut cb, 0.72);
            }

            let d_center = (px - cx).hypot(py - cy);

            // Soft center glow
            if d_center < r * 0.85 {
                blend_pink(&mut cr, &mut cg, &mut cb, 0.18);
            }

            // Outer orbit ring
            let ring_dist = (d_center - r).abs();
            if ring_dist < 2.2 {
                blend_pink(&mut cr, &mut cg, &mut cb, 1.0 - (ring_dist / 2.2).powi(2));
            }

            // Inner S-curve polyline
            let mut min_seg = f32::MAX;
            for w in pts.windows(2) {
                let d = dist_to_seg(px, py, w[0].0, w[0].1, w[1].0, w[1].1);
                if d < min_seg {
                    min_seg = d;
                }
            }
            if min_seg < 2.3 {
                blend_pink(&mut cr, &mut cg, &mut cb, 1.0 - (min_seg / 2.3).powi(2));
            }

            // Terminal circuit nodes
            for &(nx, ny) in &[pts[0], pts[5]] {
                let nd = (px - nx).hypot(py - ny);
                if nd < 3.4 {
                    blend_pink(&mut cr, &mut cg, &mut cb, (3.4 - nd).clamp(0.0, 1.0));
                }
            }

            rgba[idx] = cr.round() as u8;
            rgba[idx + 1] = cg.round() as u8;
            rgba[idx + 2] = cb.round() as u8;
            rgba[idx + 3] = (cov * 255.0).round() as u8;
        }
    }

    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_min_inner_size([980.0, 620.0])
            .with_maximized(true)
            .with_icon(build_window_icon())
            .with_title("Universal NFC Batch Studio v1.3 - Intelizer Project"),
        ..Default::default()
    };

    eframe::run_native(
        "Universal NFC Batch Studio v1.3",
        options,
        Box::new(|cc| {
            configure_styles(&cc.egui_ctx);
            Ok(Box::new(NfcBatchApp::new()))
        }),
    )
}

fn detect_reader_profile(reader_name: &str) -> &'static str {
    let up = reader_name.to_ascii_uppercase();
    if up.contains("ACR1552") {
        "ACS ACR1552U"
    } else if up.contains("ACR1252") {
        "ACS ACR1252U"
    } else if up.contains("ACR122") {
        "ACS ACR122U"
    } else if up.contains("ACR128") {
        "ACS ACR1281U"
    } else if up.contains("ACS") {
        "ACS PC/SC"
    } else if up.contains("OMNIKEY") {
        "HID OMNIKEY"
    } else if up.contains("IDENTIV") || up.contains("UTRUST") || up.contains("SCL") {
        "Identiv / SCM"
    } else if up.contains("SONY") || up.contains("PASORI") || up.contains("RC-S") {
        "Sony PaSoRi"
    } else if up.contains("FEITIAN") || up.contains("R502") {
        "Feitian NFC"
    } else if up.contains("ELATEC") || up.contains("TWN4") {
        "Elatec TWN4"
    } else if up.contains("NXP") || up.contains("BROADCOM") || up.contains("CONTACTLESS") {
        "Built-in NFC PC/SC"
    } else {
        "Universal PC/SC"
    }
}

fn reader_capacity_hint(st: &SharedState) -> String {
    let lang = st.lang;
    if st.available_readers.is_empty() || st.selected_reader.is_none() {
        return tr(
            lang,
            "Hubungkan USB NFC Reader untuk auto-deteksi kartu",
            "Connect a USB NFC Reader to auto-detect tags",
        )
        .to_string();
    }
    match st.reader_profile.as_str() {
        "ACS ACR122U" | "ACS ACR1252U" | "ACS ACR1552U" | "ACS ACR1281U" | "ACS PC/SC" => {
            format!(
                "Auto-Deteksi {} (NTAG, MIFARE, ISO 14443A/B)",
                st.reader_profile
            )
        }
        "Sony PaSoRi" => {
            format!(
                "Auto-Deteksi {} (FeliCa, NTAG, ISO 14443A/B)",
                st.reader_profile
            )
        }
        "HID OMNIKEY" | "Identiv / SCM" | "Elatec TWN4" | "Feitian NFC" => {
            format!(
                "Auto-Deteksi {} (Contactless Smartcard / NDEF)",
                st.reader_profile
            )
        }
        _ => match lang {
            AppLang::Id => format!("Auto-Deteksi {} (Tempelkan kartu NFC)", st.reader_profile),
            AppLang::En => format!("Auto-Detect {} (Tap an NFC tag)", st.reader_profile),
        },
    }
}

fn pick_preferred_contactless_reader(names: &[String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    for keyword in [
        "PICC",
        "CL",
        "CONTACTLESS",
        "ACR1552",
        "ACR1252",
        "ACR122",
        "PASORI",
        "NFC",
        "RFID",
        "UTRUST",
        "TWN4",
    ] {
        if let Some(found) = names
            .iter()
            .find(|n| n.to_ascii_uppercase().contains(keyword))
        {
            return Some(found.clone());
        }
    }
    names.first().cloned()
}

fn has_active_protocol(card: &Card) -> bool {
    let mut names_buf = [0u8; 1024];
    let mut atr_buf = [0u8; 64];
    if let Ok(status) = card.status2(&mut names_buf, &mut atr_buf) {
        matches!(
            status.protocol(),
            pcsc::Protocol::T0 | pcsc::Protocol::T1 | pcsc::Protocol::RAW
        )
    } else {
        false
    }
}

fn read_card_atr(card: &Card) -> Vec<u8> {
    let mut names_buf = [0u8; 1024];
    let mut atr_buf = [0u8; 64];
    if let Ok(status) = card.status2(&mut names_buf, &mut atr_buf) {
        status.atr().to_vec()
    } else {
        Vec::new()
    }
}

fn connect_card_all_in_one(ctx: &Context, reader_cstr: &CStr) -> Result<Card, Error> {
    let mut card = match ctx.connect(reader_cstr, ShareMode::Shared, Protocols::ANY) {
        Ok(c) => c,
        Err(Error::ProtoMismatch) => {
            if let Ok(c) = ctx.connect(reader_cstr, ShareMode::Shared, Protocols::T1) {
                c
            } else {
                ctx.connect(reader_cstr, ShareMode::Shared, Protocols::T0)?
            }
        }
        Err(e) => return Err(e),
    };

    if !has_active_protocol(&card) {
        let _ = card.reconnect(ShareMode::Shared, Protocols::ANY, Disposition::LeaveCard);
        if !has_active_protocol(&card) {
            let _ = card.reconnect(ShareMode::Shared, Protocols::T1, Disposition::LeaveCard);
        }
        if !has_active_protocol(&card) {
            let _ = card.reconnect(ShareMode::Shared, Protocols::T0, Disposition::LeaveCard);
        }
        if !has_active_protocol(&card) {
            return Err(Error::ProtoMismatch);
        }
    }
    Ok(card)
}

fn open_current_folder() {
    let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut cmd = Command::new("explorer");
    cmd.arg(dir);
    let _ = cmd.spawn();
}

fn clear_input_fields(st: &mut SharedState) {
    st.manual_input.clear();
    st.manual_label.clear();
    st.wifi_password.clear();
    st.vcard_org.clear();
    st.vcard_address.clear();
    st.vcard_phone.clear();
    st.vcard_email.clear();
    st.vcard_website.clear();
}

fn build_tlv_for_item(item: &QueueItem) -> Result<Vec<u8>, String> {
    if let Some(raw_msg) = &item.raw_ndef_msg {
        return wrap_ndef_tlv(raw_msg);
    }
    match item.kind {
        RecordKind::Uri => build_ndef_uri_tlv(&item.payload),
        RecordKind::PlainText => build_ndef_text_tlv(&item.payload),
        RecordKind::VCard => build_ndef_vcard_tlv(&item.payload),
        RecordKind::WiFi => {
            let ssid = item.payload.strip_prefix("Wi-Fi: ").unwrap_or(&item.payload);
            build_ndef_wifi_tlv(ssid, &item.secondary, item.is_open_wifi)
        }
        RecordKind::AndroidApp => {
            let pkg = item.payload.strip_prefix("App: ").unwrap_or(&item.payload);
            build_ndef_aar_tlv(pkg)
        }
        RecordKind::RawCloned => Err("Data NDEF hasil clone kosong.".into()),
    }
}

fn estimate_payload_bytes(st: &SharedState) -> usize {
    if let Some(item) = build_queue_item_from_state(st) {
        build_tlv_for_item(&item).map(|v| v.len()).unwrap_or(0)
    } else if !st.queue.is_empty() && st.current_idx < st.queue.len() {
        build_tlv_for_item(&st.queue[st.current_idx])
            .map(|v| v.len())
            .unwrap_or(0)
    } else {
        0
    }
}

fn format_vcard_payload(
    name: &str,
    org: &str,
    address: &str,
    phone: &str,
    email: &str,
    website: &str,
) -> String {
    let mut vcard = format!("BEGIN:VCARD\nVERSION:3.0\nFN:{}\n", name.trim());
    if !org.trim().is_empty() {
        vcard.push_str(&format!("ORG:{}\n", org.trim()));
    }
    if !address.trim().is_empty() {
        vcard.push_str(&format!("ADR:;;{};;;;\n", address.trim()));
    }
    if !phone.trim().is_empty() {
        vcard.push_str(&format!("TEL:{}\n", phone.trim()));
    }
    if !email.trim().is_empty() {
        vcard.push_str(&format!("EMAIL:{}\n", email.trim()));
    }
    if !website.trim().is_empty() {
        let raw_web = website.trim();
        let web = if raw_web.starts_with("http://") || raw_web.starts_with("https://") {
            raw_web.to_string()
        } else {
            format!("https://{}", raw_web)
        };
        vcard.push_str(&format!("URL:{}\n", web));
    }
    vcard.push_str("END:VCARD");
    vcard
}

fn summarize_vcard_one_line(vcard: &str) -> String {
    let mut parts = Vec::new();
    for line in vcard.lines() {
        if let Some(v) = line.strip_prefix("FN:") {
            parts.push(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("ORG:") {
            parts.push(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("TEL:") {
            parts.push(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("EMAIL:") {
            parts.push(v.trim().to_string());
        }
    }
    if parts.is_empty() {
        "Kontak vCard".into()
    } else {
        format!("vCard: {}", parts.join(" | "))
    }
}

fn format_vcard_multiline(vcard: &str) -> String {
    let mut lines = vec!["[Kontak vCard]".to_string()];
    for line in vcard.lines() {
        if let Some(v) = line.strip_prefix("FN:") {
            lines.push(format!("Nama       : {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("ORG:") {
            lines.push(format!("Perusahaan : {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("ADR:") {
            let cleaned = v.trim_matches(';').replace(';', ", ");
            if !cleaned.is_empty() {
                lines.push(format!("Alamat     : {}", cleaned));
            }
        } else if let Some(v) = line.strip_prefix("TEL:") {
            lines.push(format!("Telepon    : {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("EMAIL:") {
            lines.push(format!("Surel      : {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("URL:") {
            lines.push(format!("Situs Web  : {}", v.trim()));
        }
    }
    if lines.len() == 1 {
        vcard.to_string()
    } else {
        lines.join("\n")
    }
}

static RUNTIME_SEQ_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
static RAND_ENTROPY_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn generate_random_token(len: usize, hex_only: bool) -> String {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    const ALNUM_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const HEX_CHARSET: &[u8] = b"0123456789ABCDEF";
    let charset = if hex_only { HEX_CHARSET } else { ALNUM_CHARSET };

    let target_len = len.clamp(1, 64);
    let mut out = String::with_capacity(target_len);
    let mut round: u64 = 0;

    while out.len() < target_len {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let ctr = RAND_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);

        let mut hasher = Sha256::new();
        hasher.update(nanos.to_le_bytes());
        hasher.update(ctr.to_le_bytes());
        hasher.update(round.to_le_bytes());
        let digest = hasher.finalize();

        for &b in digest.iter() {
            if out.len() >= target_len {
                break;
            }
            let idx = (b as usize) % charset.len();
            out.push(charset[idx] as char);
        }
        round = round.wrapping_add(1);
    }
    out
}

fn expand_dynamic_tokens(input: &str, seq_num: usize) -> String {
    if !input.contains("{SEQ") && !input.contains("{RAND") {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len() + 16);
    let mut rest = input;

    while let Some(open_idx) = rest.find('{') {
        result.push_str(&rest[..open_idx]);
        let after_open = &rest[open_idx + 1..];

        if let Some(close_idx) = after_open.find('}') {
            let tag = &after_open[..close_idx];
            if tag == "SEQ" {
                result.push_str(&format!("{:04}", seq_num));
                rest = &after_open[close_idx + 1..];
                continue;
            } else if let Some(width_str) = tag.strip_prefix("SEQ:") {
                if let Ok(w) = width_str.trim().parse::<usize>() {
                    let width = w.clamp(1, 16);
                    result.push_str(&format!("{:0width$}", seq_num, width = width));
                    rest = &after_open[close_idx + 1..];
                    continue;
                }
            } else if tag == "RAND" {
                result.push_str(&generate_random_token(8, false));
                rest = &after_open[close_idx + 1..];
                continue;
            } else if let Some(len_str) = tag.strip_prefix("RAND:") {
                if let Ok(l) = len_str.trim().parse::<usize>() {
                    result.push_str(&generate_random_token(l, false));
                    rest = &after_open[close_idx + 1..];
                    continue;
                }
            } else if tag == "RANDHEX" {
                result.push_str(&generate_random_token(8, true));
                rest = &after_open[close_idx + 1..];
                continue;
            } else if let Some(len_str) = tag.strip_prefix("RANDHEX:") {
                if let Ok(l) = len_str.trim().parse::<usize>() {
                    result.push_str(&generate_random_token(l, true));
                    rest = &after_open[close_idx + 1..];
                    continue;
                }
            }
        }

        result.push('{');
        rest = after_open;
    }

    result.push_str(rest);
    result
}

fn build_queue_item_from_state(st: &SharedState) -> Option<QueueItem> {
    let trimmed = st.manual_input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let label = st.manual_label.trim().to_string();

    match st.selected_preset {
        RecordPreset::WebsiteUrl => {
            let stripped = trimmed
                .strip_prefix("https://www.")
                .or_else(|| trimmed.strip_prefix("http://www."))
                .or_else(|| trimmed.strip_prefix("https://"))
                .or_else(|| trimmed.strip_prefix("http://"))
                .unwrap_or(trimmed);

            Some(QueueItem {
                label,
                payload: format!("{}{}", st.selected_scheme.prefix_str(), stripped),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::WiFi => {
            let is_open = st.wifi_auth == WiFiAuthType::Open;
            let pass = if is_open {
                String::new()
            } else {
                st.wifi_password.trim().to_string()
            };
            Some(QueueItem {
                label: if label.is_empty() {
                    format!("Wi-Fi {}", trimmed)
                } else {
                    label
                },
                payload: format!("Wi-Fi: {}", trimmed),
                secondary: pass,
                is_open_wifi: is_open,
                kind: RecordKind::WiFi,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::WhatsApp => {
            let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let intl = if let Some(rest) = digits.strip_prefix('0') {
                format!("62{}", rest)
            } else {
                digits
            };
            Some(QueueItem {
                label,
                payload: format!("https://wa.me/{}", intl),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::Instagram => {
            let user = trimmed
                .trim_start_matches("https://instagram.com/")
                .trim_start_matches("https://www.instagram.com/")
                .trim_start_matches('@')
                .trim_matches('/');
            Some(QueueItem {
                label,
                payload: format!("https://instagram.com/{}", user),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::TikTok => {
            let user = trimmed
                .trim_start_matches("https://tiktok.com/")
                .trim_start_matches("https://www.tiktok.com/")
                .trim_start_matches('@')
                .trim_matches('/');
            Some(QueueItem {
                label,
                payload: format!("https://tiktok.com/@{}", user),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::VCardContact => {
            let vcard = format_vcard_payload(
                trimmed,
                &st.vcard_org,
                &st.vcard_address,
                &st.vcard_phone,
                &st.vcard_email,
                &st.vcard_website,
            );

            Some(QueueItem {
                label: if label.is_empty() {
                    trimmed.to_string()
                } else {
                    label
                },
                payload: vcard,
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::VCard,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::GeoLocation => {
            let coords: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            let geo_uri = if coords.starts_with("geo:") {
                coords
            } else {
                format!("geo:{}", coords)
            };
            Some(QueueItem {
                label,
                payload: geo_uri,
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::AndroidApp => Some(QueueItem {
            label,
            payload: format!("App: {}", trimmed),
            secondary: String::new(),
            is_open_wifi: false,
            kind: RecordKind::AndroidApp,
            raw_ndef_msg: None,
            done: false,
        }),
        RecordPreset::Phone => {
            let num = trimmed.strip_prefix("tel:").unwrap_or(trimmed);
            Some(QueueItem {
                label,
                payload: format!("tel:{}", num),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::Email => {
            let mail = trimmed.strip_prefix("mailto:").unwrap_or(trimmed);
            Some(QueueItem {
                label,
                payload: format!("mailto:{}", mail),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            })
        }
        RecordPreset::PlainText => Some(QueueItem {
            label,
            payload: trimmed.to_string(),
            secondary: String::new(),
            is_open_wifi: false,
            kind: RecordKind::PlainText,
            raw_ndef_msg: None,
            done: false,
        }),
    }
}

fn reader_worker_loop(state: Arc<Mutex<SharedState>>) {
    let mut last_present_uid = String::new();

    loop {
        if is_debugger_attached() {
            thread::sleep(Duration::from_millis(500));
            continue;
        }

        let preferred_reader = {
            let mut st = state.lock().unwrap();
            if st.force_rescan {
                last_present_uid.clear();
                st.force_rescan = false;
            }
            st.selected_reader.clone()
        };

        let loop_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(ctx) = Context::establish(Scope::User) {
                if let Ok(len) = ctx.list_readers_len() {
                    let mut buf = vec![0; len];
                    if let Ok(iter) = ctx.list_readers(&mut buf) {
                        let readers: Vec<&CStr> = iter.collect();
                        let names: Vec<String> = readers
                            .iter()
                            .map(|r| r.to_string_lossy().to_string())
                            .collect();

                        {
                            let mut st = state.lock().unwrap();
                            if st.available_readers != names {
                                st.available_readers = names.clone();
                            }
                            if let Some(sel) = &st.selected_reader {
                                if !names.contains(sel) {
                                    st.selected_reader = pick_preferred_contactless_reader(&names);
                                }
                            } else if !names.is_empty() {
                                st.selected_reader = pick_preferred_contactless_reader(&names);
                            }
                            if let Some(active) = &st.selected_reader {
                                st.reader_profile = detect_reader_profile(active).to_string();
                            }
                        }

                        let target_idx = preferred_reader
                            .as_ref()
                            .and_then(|pref| names.iter().position(|n| n == pref))
                            .unwrap_or(0);

                        if let Some(&reader_cstr) = readers.get(target_idx) {
                            match connect_card_all_in_one(&ctx, reader_cstr) {
                                Ok(card) => {
                                    thread::sleep(Duration::from_millis(45));
                                    let atr_bytes = read_card_atr(&card);
                                    if let Some(uid_bytes) = read_uid_bytes(&card) {
                                        let uid_hex = format_uid_colon(&uid_bytes);
                                        if uid_hex != last_present_uid {
                                            handle_card_tap(&state, &card, &uid_bytes, &atr_bytes);
                                            last_present_uid = uid_hex;
                                        }
                                    }
                                }
                                Err(_) => {
                                    last_present_uid.clear();
                                }
                            }
                        } else {
                            last_present_uid.clear();
                        }
                    }
                } else {
                    let mut st = state.lock().unwrap();
                    st.available_readers.clear();
                    st.selected_reader = None;
                    last_present_uid.clear();
                }
            }
        }));

        if loop_res.is_err() {
            last_present_uid.clear();
            thread::sleep(Duration::from_millis(120));
            continue;
        }

        thread::sleep(Duration::from_millis(180));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagProtocol {
    Type2Pages,
    Type4IsoDep,
    MifareClassicNdef(usize), // jumlah sector (16 = 1K / 716 B, 40 = 4K / 3356 B)
}

fn probe_ntag_storage_code(card: &Card) -> Option<u8> {
    // 1. PC/SC 2.01 Transparent Exchange GET_VERSION (0x60)
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00], &mut [0u8; 32]);
    let get_ver = [0xFF, 0xC2, 0x00, 0x01, 0x03, 0x95, 0x01, 0x60];
    let mut rbuf = [0u8; 64];
    let res = card.transmit(&get_ver, &mut rbuf);
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00], &mut [0u8; 32]);

    if let Ok(resp) = res {
        if resp.len() >= 2 && resp[resp.len() - 2] == 0x90 && resp[resp.len() - 1] == 0x00 {
            for i in 0..resp.len().saturating_sub(8) {
                if resp[i] == 0x97 && resp[i + 1] == 0x08 {
                    return Some(resp[i + 8]);
                }
            }
        }
    }

    // 2. Fallback PN532 InCommunicateThru GET_VERSION (0x60)
    let pn_ver = [0xFF, 0x00, 0x00, 0x00, 0x03, 0xD4, 0x42, 0x60];
    let mut pbuf = [0u8; 64];
    if let Ok(resp) = card.transmit(&pn_ver, &mut pbuf) {
        if resp.len() >= 11 && resp[0] == 0xD5 && resp[1] == 0x43 && resp[2] == 0x00 {
            return Some(resp[9]);
        }
    }

    None
}

fn detect_tag_capacity(card: &Card) -> (String, usize, Option<u8>, TagProtocol) {
    let read_cc = [0xFF, 0xB0, 0x00, 0x03, 0x04];
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    // 1. Cek Type 2 Capability Container (Page 3) jika sudah terformat NDEF (0xE1)
    if let Ok(resp) = card.transmit(&read_cc, &mut rapdu_buf) {
        if resp.len() >= 6 && resp[4] == 0x90 && resp[5] == 0x00 {
            if resp[0] == 0xE1 {
                return match resp[2] {
                    0x12 => ("NTAG213 • 144 B".into(), 36, Some(0x28), TagProtocol::Type2Pages),
                    0x3E => ("NTAG215 • 504 B".into(), 126, Some(0x82), TagProtocol::Type2Pages),
                    0x6D => ("NTAG216 • 888 B".into(), 222, Some(0xE2), TagProtocol::Type2Pages),
                    0x06 => ("Ultralight • 48 B".into(), 12, None, TagProtocol::Type2Pages),
                    sz => (
                        format!("Type 2 • {} B", (sz as usize) * 8),
                        (sz as usize) * 2,
                        None,
                        TagProtocol::Type2Pages,
                    ),
                };
            }

            // 2. Kartu Type 2 belum terformat CC (mis. Page 3 = 00 00 00 00):
            //    Deteksi kapasitas fisik via GET_VERSION atau probe baca page tertinggi!
            match probe_ntag_storage_code(card) {
                Some(0x0F) => {
                    return ("NTAG213 (Blank) • 144 B".into(), 36, Some(0x28), TagProtocol::Type2Pages);
                }
                Some(0x11) => {
                    return ("NTAG215 (Blank) • 504 B".into(), 126, Some(0x82), TagProtocol::Type2Pages);
                }
                Some(0x13) => {
                    return ("NTAG216 (Blank) • 888 B".into(), 222, Some(0xE2), TagProtocol::Type2Pages);
                }
                _ => {}
            }

            // Probe langsung batas halaman user (Page 225 = NTAG216, Page 129 = NTAG215)
            if let Ok(r225) = card.transmit(&[0xFF, 0xB0, 0x00, 225, 0x04], &mut rapdu_buf) {
                if r225.len() >= 6 && r225[4] == 0x90 && r225[5] == 0x00 {
                    return ("NTAG216 • 888 B".into(), 222, Some(0xE2), TagProtocol::Type2Pages);
                }
            }
            if let Ok(r129) = card.transmit(&[0xFF, 0xB0, 0x00, 129, 0x04], &mut rapdu_buf) {
                if r129.len() >= 6 && r129[4] == 0x90 && r129[5] == 0x00 {
                    return ("NTAG215 • 504 B".into(), 126, Some(0x82), TagProtocol::Type2Pages);
                }
            }
            if let Ok(r39) = card.transmit(&[0xFF, 0xB0, 0x00, 39, 0x04], &mut rapdu_buf) {
                if r39.len() >= 6 && r39[4] == 0x90 && r39[5] == 0x00 {
                    return ("NTAG213 • 144 B".into(), 36, Some(0x28), TagProtocol::Type2Pages);
                }
            }
        }
    }

    // 3. Cek NFC Forum Type 4 (ISO 14443-4 / DESFire / Smartcard)
    let select_ndef_app = [
        0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
    ];
    if let Ok(resp) = card.transmit(&select_ndef_app, &mut rapdu_buf) {
        if resp.len() >= 2 && resp[resp.len() - 2] == 0x90 && resp[resp.len() - 1] == 0x00 {
            let select_cc = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03];
            let _ = card.transmit(&select_cc, &mut rapdu_buf);
            let read_t4_cc = [0x00, 0xB0, 0x00, 0x00, 0x0F];
            if let Ok(cc) = card.transmit(&read_t4_cc, &mut rapdu_buf) {
                if cc.len() >= 15 && cc[cc.len() - 2] == 0x90 {
                    let max_ndef = u16::from_be_bytes([cc[11], cc[12]]) as usize;
                    let pages_eq = (max_ndef / 4).max(16);
                    return (
                        format!("NFC Type 4 (DESFire) • {} B", max_ndef),
                        pages_eq,
                        None,
                        TagProtocol::Type4IsoDep,
                    );
                }
            }
            return (
                "NFC Type 4 (ISO 14443-4) • 4096 B".into(),
                1024,
                None,
                TagProtocol::Type4IsoDep,
            );
        }
    }

    // 4. Cek MIFARE Classic 1K / 4K (via autentikasi Sector 0 / Sector 1)
    let probe_keys: [[u8; 6]; 4] = [
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5],
        [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7],
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    let is_mfc = probe_keys.iter().any(|k| {
        pcsc_authenticate_block(card, 0, k, false)
            || pcsc_authenticate_block(card, 0, k, true)
            || pcsc_authenticate_block(card, 4, k, false)
            || pcsc_authenticate_block(card, 4, k, true)
    });
    if is_mfc {
        let is_4k = probe_keys.iter().any(|k| {
            pcsc_authenticate_block(card, 128, k, false)
                || pcsc_authenticate_block(card, 128, k, true)
        });
        if is_4k {
            return (
                "MIFARE Classic 4K • 3356 B".into(),
                839,
                None,
                TagProtocol::MifareClassicNdef(40),
            );
        } else {
            return (
                "MIFARE Classic 1K • 716 B".into(),
                179,
                None,
                TagProtocol::MifareClassicNdef(16),
            );
        }
    }

    ("NTAG213 / Standar • 144 B".into(), 36, None, TagProtocol::Type2Pages)
}

fn check_tag_lock_state(card: &Card, max_pages: usize, proto: TagProtocol) -> TagLockState {
    if proto != TagProtocol::Type2Pages {
        return TagLockState::Writable;
    }
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    // 1. Cek Static Lock Bytes di Page 2
    let read_p2 = [0xFF, 0xB0, 0x00, 0x02, 0x04];
    if let Ok(resp) = card.transmit(&read_p2, &mut rapdu_buf) {
        if resp.len() >= 6 && resp[4] == 0x90 && resp[5] == 0x00 {
            if resp[2] != 0x00 || resp[3] != 0x00 {
                return TagLockState::OtpLocked;
            }
        }
    }

    // 2. Cek Proteksi Password di CFG0 byte ke-3 (AUTH0)
    if let Some(cfg0_page) = detect_exact_ntag_cfg0(card, max_pages) {
        let read_cfg0 = [0xFF, 0xB0, 0x00, cfg0_page, 0x04];
        if let Ok(resp) = card.transmit(&read_cfg0, &mut rapdu_buf) {
            if resp.len() >= 6 && resp[4] == 0x90 && resp[5] == 0x00 {
                let auth0 = resp[3];
                if auth0 != 0xFF {
                    return TagLockState::PasswordProtected(auth0);
                }
            }
        }
    }

    TagLockState::Writable
}

// ==================== PROTOKOL NTAG PASSWORD (PWD & PACK - SMART NFC TOOLS) ====================

/// Implementasi pure Rust RFC 1321 MD5 tanpa crate eksternal.
/// Mengambil 4 byte pertama digest (`a0.to_le_bytes()`) sesuai cara NFC Tools (HP & Desktop)
/// mengonversi teks password menjadi 4-byte NTAG PWD (mis. "12345678" -> [0x25, 0xD5, 0x5A, 0xD2]).
fn md5_first_4_bytes(input: &str) -> [u8; 4] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let bytes = input.as_bytes();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);

    let mut msg = Vec::with_capacity(bytes.len() + 72);
    msg.extend_from_slice(bytes);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (j, w) in m.iter_mut().enumerate() {
            let o = j * 4;
            *w = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    a0.to_le_bytes()
}

fn parse_ntag_pwd_4bytes(pwd_input: &str) -> Result<[u8; 4], String> {
    let trimmed = pwd_input.trim();
    if trimmed.is_empty() {
        return Err("Password NTAG tidak boleh kosong.".into());
    }

    // Dukungan opsional prefix `hex:` untuk penulisan 4-byte raw hex manual (misal: hex:25D55AD2)
    if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("hex:") {
        let hex_part = trimmed[4..].trim();
        if hex_part.len() != 8 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "Format prefix 'hex:' harus diikuti tepat 8 digit Hex (contoh: hex:25D55AD2)."
                    .into(),
            );
        }
        let mut out = [0u8; 4];
        for i in 0..4 {
            out[i] = u8::from_str_radix(&hex_part[i * 2..i * 2 + 2], 16)
                .map_err(|_| "Format Hex password tidak valid.".to_string())?;
        }
        return Ok(out);
    }

    // Standar NFC Tools (HP & Desktop): 4 byte pertama MD5 UTF-8 input
    Ok(md5_first_4_bytes(trimmed))
}

fn build_pwd_candidates(pwd_input: &str) -> Vec<([u8; 4], &'static str)> {
    let trimmed = pwd_input.trim();
    let mut list: Vec<([u8; 4], &'static str)> = Vec::new();
    if trimmed.is_empty() {
        return list;
    }

    // Mode manual eksplisit `hex:XXXXXXXX`
    if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("hex:") {
        let hex_part = trimmed[4..].trim();
        if hex_part.len() == 8 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            let mut hex_b = [0u8; 4];
            for i in 0..4 {
                hex_b[i] = u8::from_str_radix(&hex_part[i * 2..i * 2 + 2], 16).unwrap_or(0);
            }
            list.push((hex_b, "Manual Hex (hex:)"));
        }
        return list;
    }

    // Prioritas 1: MD5 4 byte pertama (standar NFC Tools HP & Desktop, mis. "12345678" -> 25 D5 5A D2)
    let md5_pwd = md5_first_4_bytes(trimmed);
    list.push((md5_pwd, "MD5 NFC Tools"));

    // Prioritas 2 (Fallback kompatibilitas): 8 digit Hex raw (misal kartu yang dikunci versi lama / raw hex)
    if trimmed.len() == 8 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut hex_b = [0u8; 4];
        for i in 0..4 {
            hex_b[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
        if !list.iter().any(|(p, _)| *p == hex_b) {
            list.push((hex_b, "8-digit Hex (kompatibilitas)"));
        }
    }

    // Prioritas 3 (Fallback kompatibilitas): tepat 4 byte ASCII mentah
    let raw = trimmed.as_bytes();
    if raw.len() == 4 {
        let ascii_4 = [raw[0], raw[1], raw[2], raw[3]];
        if !list.iter().any(|(p, _)| *p == ascii_4) {
            list.push((ascii_4, "4-karakter ASCII (kompatibilitas)"));
        }
    }

    list
}

fn ntag_config_pages(max_pages: usize) -> Option<(u8, u8, u8)> {
    match max_pages {
        36 => Some((41, 43, 44)),           // NTAG213 (0x29, 0x2B, 0x2C)
        124 | 126 => Some((131, 133, 134)), // NTAG215 (0x83, 0x85, 0x86)
        218 | 222 => Some((227, 229, 230)), // NTAG216 (0xE3, 0xE5, 0xE6)
        _ => None,
    }
}

fn detect_exact_ntag_cfg0(card: &Card, max_pages: usize) -> Option<u8> {
    // MIFARE Ultralight (48 B / 12 user pages) tidak memiliki halaman konfigurasi PWD NTAG21x
    if max_pages == 12 {
        return None;
    }

    // 1. Native NTAG GET_VERSION (0x60) via PC/SC 2.01 Transparent Exchange (seperti NFC Tools Desktop)
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00], &mut [0u8; 32]);
    let get_ver = [0xFF, 0xC2, 0x00, 0x01, 0x03, 0x95, 0x01, 0x60];
    let mut rbuf = [0u8; 64];
    let res = card.transmit(&get_ver, &mut rbuf);
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00], &mut [0u8; 32]);

    if let Ok(resp) = res {
        if resp.len() >= 2 && resp[resp.len() - 2] == 0x90 && resp[resp.len() - 1] == 0x00 {
            for i in 0..resp.len().saturating_sub(8) {
                if resp[i] == 0x97 && resp[i + 1] == 0x08 {
                    let storage_size = resp[i + 8];
                    match storage_size {
                        0x0F => return Some(41),  // NTAG213 (CFG0 = 0x29)
                        0x11 => return Some(131), // NTAG215 (CFG0 = 0x83)
                        0x13 => return Some(227), // NTAG216 (CFG0 = 0xE3)
                        _ => break,
                    }
                }
            }
        }
    }

    // 2. Fallback via PN532 InCommunicateThru GET_VERSION (0x60)
    let pn_ver = [0xFF, 0x00, 0x00, 0x00, 0x03, 0xD4, 0x42, 0x60];
    let mut pbuf = [0u8; 64];
    if let Ok(resp) = card.transmit(&pn_ver, &mut pbuf) {
        if resp.len() >= 11 && resp[0] == 0xD5 && resp[1] == 0x43 && resp[2] == 0x00 {
            let storage_size = resp[9];
            match storage_size {
                0x0F => return Some(41),  // NTAG213
                0x11 => return Some(131), // NTAG215
                0x13 => return Some(227), // NTAG216
                _ => {}
            }
        }
    }

    // 3. Fallback akhir: uji baca Page 227 (NTAG216) & Page 131 (NTAG215)
    let mut rapdu_buf = [0u8; MAX_BUFFER_SIZE];
    if let Ok(r) = card.transmit(&[0xFF, 0xB0, 0x00, 227, 0x04], &mut rapdu_buf) {
        if r.len() >= 6 && r[4] == 0x90 && r[5] == 0x00 {
            return Some(227);
        }
    }
    if let Ok(r) = card.transmit(&[0xFF, 0xB0, 0x00, 131, 0x04], &mut rapdu_buf) {
        if r.len() >= 6 && r[4] == 0x90 && r[5] == 0x00 {
            return Some(131);
        }
    }

    ntag_config_pages(max_pages).map(|(cfg0, _, _)| cfg0)
}

fn ntag_authenticate_pwd(card: &Card, pwd: [u8; 4]) -> Result<(), String> {
    // 1. Jalur Utama (identik NFC Tools Desktop): PC/SC 2.01 Transparent Exchange (FF C2)
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x81, 0x00], &mut [0u8; 32]);
    let trans_pwd = [
        0xFF, 0xC2, 0x00, 0x01, 0x07, 0x95, 0x05, 0x1B, pwd[0], pwd[1], pwd[2], pwd[3],
    ];
    let mut buf_tr = [0u8; 64];
    let tres = card.transmit(&trans_pwd, &mut buf_tr);
    let _ = card.transmit(&[0xFF, 0xC2, 0x00, 0x00, 0x02, 0x82, 0x00], &mut [0u8; 32]);

    if let Ok(resp) = tres {
        if resp.len() >= 2 && resp[resp.len() - 2] == 0x90 && resp[resp.len() - 1] == 0x00 {
            for i in 0..resp.len().saturating_sub(4) {
                if resp[i] == 0x97 && resp[i + 1] == 0x02 {
                    return Ok(());
                }
            }
            if resp.len() == 4 {
                return Ok(());
            }
        }
    }

    // 2. Jalur Fallback 1: PN532 InCommunicateThru (FF 00 00 00 07 D4 42 1B)
    let pn_comm = [
        0xFF, 0x00, 0x00, 0x00, 0x07, 0xD4, 0x42, 0x1B, pwd[0], pwd[1], pwd[2], pwd[3],
    ];
    let mut buf_pn = [0u8; 64];
    if let Ok(resp) = card.transmit(&pn_comm, &mut buf_pn) {
        if resp.len() >= 5 && resp[0] == 0xD5 && resp[1] == 0x43 && resp[2] == 0x00 {
            return Ok(());
        }
    }

    // 3. Jalur Fallback 2: PN532 InDataExchange (FF 00 00 00 08 D4 40 01 1B)
    let pn_data = [
        0xFF, 0x00, 0x00, 0x00, 0x08, 0xD4, 0x40, 0x01, 0x1B, pwd[0], pwd[1], pwd[2], pwd[3],
    ];
    let mut buf_pnd = [0u8; 64];
    if let Ok(resp) = card.transmit(&pn_data, &mut buf_pnd) {
        if resp.len() >= 5 && resp[0] == 0xD5 && resp[1] == 0x41 && resp[2] == 0x00 {
            return Ok(());
        }
    }

    Err("Password ditolak kartu (gagal pada PC/SC Transparent & PN532)".to_string())
}

fn set_ntag_password_protection(card: &Card, max_pages: usize, pwd_str: &str) -> Result<(), String> {
    let Some(cfg0_page) = detect_exact_ntag_cfg0(card, max_pages) else {
        return Err("Password PWD hanya didukung pada NTAG213, NTAG215, dan NTAG216.".into());
    };
    let cfg1_page = cfg0_page + 1;
    let pwd_page = cfg0_page + 2;
    let pack_page = cfg0_page + 3;

    let pwd = parse_ntag_pwd_4bytes(pwd_str)?;
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    let apdu_pwd = [0xFF, 0xD6, 0x00, pwd_page, 0x04, pwd[0], pwd[1], pwd[2], pwd[3]];
    let r1 = card
        .transmit(&apdu_pwd, &mut rapdu_buf)
        .map_err(|e| format!("Gagal tulis PWD: {:?}", e))?;
    if r1.len() < 2 || r1[r1.len() - 2] != 0x90 || r1[r1.len() - 1] != 0x00 {
        return Err("Kartu menolak penulisan PWD.".into());
    }

    let apdu_pack = [0xFF, 0xD6, 0x00, pack_page, 0x04, 0x00, 0x00, 0x00, 0x00];
    let _ = card.transmit(&apdu_pack, &mut rapdu_buf);

    // Pastikan CFG1 (ACCESS/PROT) bersih (0x00 = proteksi tulis saja, baca NDEF tetap terbuka)
    let apdu_cfg1 = [0xFF, 0xD6, 0x00, cfg1_page, 0x04, 0x00, 0x00, 0x00, 0x00];
    let _ = card.transmit(&apdu_cfg1, &mut rapdu_buf);

    // Baca CFG0 lama terlebih dahulu agar byte 0..3 (seperti MIRROR Dynamic URL UID) tetap terjaga,
    // lalu ubah hanya byte [3] (AUTH0) menjadi 0x04.
    let mut cfg0_bytes = [0x00u8, 0x00, 0x00, 0x04];
    let read_cfg0 = [0xFF, 0xB0, 0x00, cfg0_page, 0x04];
    if let Ok(r_old) = card.transmit(&read_cfg0, &mut rapdu_buf) {
        if r_old.len() >= 6 && r_old[r_old.len() - 2] == 0x90 && r_old[r_old.len() - 1] == 0x00 {
            cfg0_bytes[0] = r_old[0];
            cfg0_bytes[1] = r_old[1];
            cfg0_bytes[2] = r_old[2];
        }
    }

    // AUTH0 = 0x04 (mulai memproteksi penulisan dari Page 4 ke atas)
    let apdu_cfg0 = [
        0xFF,
        0xD6,
        0x00,
        cfg0_page,
        0x04,
        cfg0_bytes[0],
        cfg0_bytes[1],
        cfg0_bytes[2],
        cfg0_bytes[3],
    ];
    let r3 = card
        .transmit(&apdu_cfg0, &mut rapdu_buf)
        .map_err(|e| format!("Gagal set AUTH0: {:?}", e))?;
    if r3.len() < 2 || r3[r3.len() - 2] != 0x90 || r3[r3.len() - 1] != 0x00 {
        return Err("Gagal mengaktifkan proteksi AUTH0.".into());
    }

    Ok(())
}

fn clear_ntag_password_protection(
    card: &Card,
    max_pages: usize,
    pwd_str: &str,
) -> Result<&'static str, String> {
    let candidates = build_pwd_candidates(pwd_str);
    if candidates.is_empty() {
        return Err(
            "Masukkan password teks (misal: 12345678 — kompatibel NFC Tools) atau 'hex:25D55AD2'."
                .into(),
        );
    }

    let mut matched_mode = None;
    let mut last_err = String::new();
    for (pwd_bytes, mode_label) in candidates {
        match ntag_authenticate_pwd(card, pwd_bytes) {
            Ok(()) => {
                matched_mode = Some(mode_label);
                break;
            }
            Err(e) => last_err = e,
        }
    }

    let Some(mode_used) = matched_mode else {
        return Err(format!("Password salah atau ditolak kartu ({}).", last_err));
    };

    // Deteksi Page CFG0 presisi lewat GET_VERSION (41=NTAG213, 131=NTAG215, 227=NTAG216)
    let Some(cfg0_page) = detect_exact_ntag_cfg0(card, max_pages) else {
        return Err("Chip bukan NTAG213/215/216.".into());
    };
    let cfg1_page = cfg0_page + 1;
    let pwd_page = cfg0_page + 2;
    let pack_page = cfg0_page + 3;

    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    // Urutan reset identik NFC Tools Desktop: CFG0 (AUTH0=0xFF), CFG1 (0x00), PWD (FF..FF), PACK (00..00)
    let disable_cfg0 = [0xFF, 0xD6, 0x00, cfg0_page, 0x04, 0x00, 0x00, 0x00, 0xFF];
    let r = card
        .transmit(&disable_cfg0, &mut rapdu_buf)
        .map_err(|e| format!("Gagal reset AUTH0: {:?}", e))?;
    if r.len() < 2 || r[r.len() - 2] != 0x90 || r[r.len() - 1] != 0x00 {
        return Err("Gagal menonaktifkan AUTH0 setelah autentikasi.".into());
    }

    let reset_cfg1 = [0xFF, 0xD6, 0x00, cfg1_page, 0x04, 0x00, 0x00, 0x00, 0x00];
    let _ = card.transmit(&reset_cfg1, &mut rapdu_buf);

    let reset_pwd = [0xFF, 0xD6, 0x00, pwd_page, 0x04, 0xFF, 0xFF, 0xFF, 0xFF];
    let _ = card.transmit(&reset_pwd, &mut rapdu_buf);

    let reset_pack = [0xFF, 0xD6, 0x00, pack_page, 0x04, 0x00, 0x00, 0x00, 0x00];
    let _ = card.transmit(&reset_pack, &mut rapdu_buf);

    // Verifikasi ulang bahwa AUTH0 benar-benar sudah kembali ke 0xFF
    let verify_cfg0 = [0xFF, 0xB0, 0x00, cfg0_page, 0x04];
    if let Ok(v) = card.transmit(&verify_cfg0, &mut rapdu_buf) {
        if v.len() >= 6 && v[4] == 0x90 && v[5] == 0x00 && v[3] != 0xFF {
            return Err(format!(
                "Autentikasi berhasil, tetapi Page {} (AUTH0) gagal di-reset ke 0xFF.",
                cfg0_page
            ));
        }
    }

    Ok(mode_used)
}

// ==================== PROTOKOL WRITE CUID BLOCK 0 & RESTORE SECTOR ====================

fn write_cuid_block0(card: &Card, uid_hex_input: &str, keys: &[[u8; 6]]) -> Result<String, String> {
    let clean: String = uid_hex_input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if clean.len() != 8 {
        return Err("UID CUID harus tepat 4 byte (8 karakter Hex).".into());
    }
    let mut uid = [0u8; 4];
    for i in 0..4 {
        uid[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Format Hex UID tidak valid.".to_string())?;
    }
    let bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];

    let mut authed = false;
    for k in keys {
        if pcsc_authenticate_block(card, 0, k, false) || pcsc_authenticate_block(card, 0, k, true) {
            authed = true;
            break;
        }
    }
    if !authed {
        return Err("Gagal autentikasi Sector 0 pada kartu CUID.".into());
    }

    let block0: [u8; 16] = [
        uid[0], uid[1], uid[2], uid[3], bcc, 0x08, 0x04, 0x00, 0x01, 0x77, 0x88, 0x99, 0x00, 0x00,
        0x00, 0x00,
    ];

    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let mut write_apdu = vec![0xFF, 0xD6, 0x00, 0x00, 0x10];
    write_apdu.extend_from_slice(&block0);

    let resp = card
        .transmit(&write_apdu, &mut rapdu_buf)
        .map_err(|e| format!("Gagal tulis Block 0: {:?}", e))?;
    if resp.len() < 2 || resp[resp.len() - 2] != 0x90 {
        return Err("Kartu menolak penulisan Block 0 (pastikan tipe Magic Gen2 / CUID).".into());
    }

    Ok(format!(
        "{:02X}:{:02X}:{:02X}:{:02X} (BCC 0x{:02X})",
        uid[0], uid[1], uid[2], uid[3], bcc
    ))
}

fn restore_sectors_to_card(
    card: &Card,
    sectors: &[SectorDumpEntry],
    keys: &[[u8; 6]],
    skip_trailer: bool,
) -> Result<usize, String> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let mut blocks_written = 0usize;

    for sec in sectors {
        if !sec.unlocked || sec.blocks.is_empty() {
            continue;
        }
        let first_block = sec.blocks[0].block_index as u8;
        let mut authed = false;
        for k in keys {
            if pcsc_authenticate_block(card, first_block, k, false)
                || pcsc_authenticate_block(card, first_block, k, true)
            {
                authed = true;
                break;
            }
        }
        if !authed {
            continue;
        }

        for blk in &sec.blocks {
            if blk.block_index == 0 {
                continue;
            }
            if skip_trailer && blk.role == "TRLR" {
                continue;
            }

            let hex_clean: String = blk
                .hex_bytes
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            if hex_clean.len() != 32 {
                continue;
            }
            let mut data16 = [0u8; 16];
            for i in 0..16 {
                data16[i] = u8::from_str_radix(&hex_clean[i * 2..i * 2 + 2], 16).unwrap_or(0);
            }

            let mut apdu = vec![0xFF, 0xD6, 0x00, blk.block_index as u8, 0x10];
            apdu.extend_from_slice(&data16);
            if let Ok(r) = card.transmit(&apdu, &mut rapdu_buf) {
                if r.len() >= 2 && r[r.len() - 2] == 0x90 {
                    blocks_written += 1;
                }
            }
        }
    }

    if blocks_written == 0 {
        Err("Tidak ada block yang berhasil ditulis ke kartu target.".into())
    } else {
        Ok(blocks_written)
    }
}

// ==================== HANDLER UTAMA SAAT KARTU DITEMPEL ====================

fn handle_card_tap(
    state: &Arc<Mutex<SharedState>>,
    card: &Card,
    uid_bytes: &[u8],
    atr_bytes: &[u8],
) {
    let uid_hex = format_uid_colon(uid_bytes);
    let uid_plain = format_uid_plain(uid_bytes);
    let uid_rev_hex = format_uid_reverse_hex(uid_bytes);
    let uid_dec = format_uid_decimal(uid_bytes);
    let waktu = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let chip_preset = {
        let st = state.lock().unwrap();
        st.chip_target_preset
    };

    let (detected_label, detected_pages, detected_lock_page, proto) = detect_tag_capacity(card);
    let (chip_label, max_pages, dyn_lock_page) = match (proto, chip_preset) {
        (TagProtocol::Type2Pages, ChipTargetPreset::Ntag213) => {
            ("NTAG213 (Target) • 144 B".into(), 36, Some(0x28))
        }
        (TagProtocol::Type2Pages, ChipTargetPreset::Ntag215) => {
            ("NTAG215 (Target) • 504 B".into(), 126, Some(0x82))
        }
        (TagProtocol::Type2Pages, ChipTargetPreset::Ntag216) => {
            ("NTAG216 (Target) • 888 B".into(), 222, Some(0xE2))
        }
        _ => (detected_label, detected_pages, detected_lock_page),
    };
    let max_bytes = max_pages * 4;
    let lock_state = check_tag_lock_state(card, max_pages, proto);
    let is_locked = lock_state != TagLockState::Writable;

    let (
        is_pro,
        mode,
        erase_once,
        erase_tab_armed,
        erase_continuous,
        target_item,
        is_duplicate,
        repeat_mode,
        lock_write,
        pwd_enable,
        pwd_text,
        remove_pwd_armed,
        qc_expected,
        qc_req_lock,
        sound_on,
        auto_copy,
        hid_mode,
        hid_prefix,
        hid_custom_suffix,
        hid_suffix,
        webhook_on,
        webhook_url,
        copy_fmt,
        custom_keys_raw,
        cuid_armed,
        cuid_target_hex,
        restore_armed,
        skip_trailer,
        saved_sectors,
    ) = {
        let mut st = state.lock().unwrap();
        let pro = st.is_pro();

        st.last_uid_hex = uid_hex.clone();
        st.last_uid_plain = uid_plain.clone();
        st.last_uid_rev_hex = uid_rev_hex.clone();
        st.last_uid_dec = uid_dec.clone();
        st.last_chip_info = chip_label.clone();
        st.last_max_bytes = max_bytes;

        let dup = pro && st.prevent_duplicate_uid && st.written_uids.contains(&uid_hex);
        let item = if !st.queue.is_empty() && st.current_idx < st.queue.len() {
            Some(st.queue[st.current_idx].clone())
        } else {
            None
        };
        (
            pro,
            st.mode,
            st.erase_once_armed,
            st.erase_tab_armed,
            pro && st.erase_continuous,
            item,
            dup,
            pro && st.repeat_single_url,
            pro && st.lock_after_write,
            pro && st.ntag_pwd_enable,
            st.ntag_pwd_text.clone(),
            pro && st.ntag_remove_pwd_armed,
            st.qc_expected_text.clone(),
            st.qc_require_locked,
            st.sound_enabled,
            st.auto_copy_uid,
            pro && st.hid_keyboard_mode,
            st.hid_prefix.clone(),
            st.hid_custom_suffix.clone(),
            st.hid_suffix,
            pro && st.webhook_enabled,
            st.webhook_url.clone(),
            st.auto_copy_format,
            st.custom_keys_text.clone(),
            pro && st.cuid_write_armed,
            st.cuid_target_uid_hex.clone(),
            pro && st.restore_dump_armed,
            st.skip_sector_trailer_restore,
            st.sector_analysis.sectors.clone(),
        )
    };

    // 1. HAPUS PASSWORD NTAG (PRO)
    if remove_pwd_armed {
        let res = clear_ntag_password_protection(card, max_pages, &pwd_text);
        let mut st = state.lock().unwrap();
        st.ntag_remove_pwd_armed = false;
        match res {
            Ok(mode_used) => {
                play_beep(sound_on, false);
                st.status_banner = (
                    format!(
                        "SUKSES: Proteksi password NTAG ({}) pada kartu {} telah dihapus.",
                        mode_used, uid_hex
                    ),
                    LogKind::WriteOk,
                );
            }
            Err(e) => {
                play_beep(sound_on, true);
                st.status_banner = (e, LogKind::Error);
            }
        }
        return;
    }

    // 2. MODE SECTOR & SPEC (TERMASUK WRITE CUID & RESTORE DUMP)
    if mode == WorkMode::SectorDump {
        let keys = if is_pro {
            parse_custom_keys(&custom_keys_raw)
        } else {
            vec![[0xFF; 6], [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7], [0x00; 6]]
        };

        if cuid_armed {
            let res = write_cuid_block0(card, &cuid_target_hex, &keys);
            let mut st = state.lock().unwrap();
            st.cuid_write_armed = false;
            match res {
                Ok(new_uid) => {
                    play_beep(sound_on, false);
                    st.status_banner = (
                        format!("SUKSES TULIS BLOCK 0 CUID: UID baru = {}", new_uid),
                        LogKind::WriteOk,
                    );
                }
                Err(e) => {
                    play_beep(sound_on, true);
                    st.status_banner = (e, LogKind::Error);
                }
            }
            return;
        }

        if restore_armed {
            let res = restore_sectors_to_card(card, &saved_sectors, &keys, skip_trailer);
            let mut st = state.lock().unwrap();
            st.restore_dump_armed = false;
            match res {
                Ok(cnt) => {
                    play_beep(sound_on, false);
                    st.status_banner = (
                        format!(
                            "RESTORE DUMP SELESAI: {} block berhasil ditulis ke kartu {}",
                            cnt, uid_hex
                        ),
                        LogKind::WriteOk,
                    );
                }
                Err(e) => {
                    play_beep(sound_on, true);
                    st.status_banner = (e, LogKind::Error);
                }
            }
            return;
        }

        let max_sec_limit = if is_pro { 40 } else { 1 };
        let analysis =
            analyze_and_dump_card(card, uid_bytes, atr_bytes, &keys, &waktu, max_sec_limit);
        play_beep(sound_on, false);

        let status_msg = format!(
            "Spesifikasi terbaca: {} (UID: {}, Sector terbuka: {}/{})",
            analysis.data_format,
            analysis.uid_hex,
            analysis.sectors_unlocked,
            analysis.sectors_total
        );

        let mut st = state.lock().unwrap();
        st.sector_analysis = analysis;
        st.status_banner = (status_msg, LogKind::ReadOk);
        return;
    }

    // 3. MODE QUALITY CONTROL & BATCH RE-AUDIT (PRO)
    if mode == WorkMode::QualityControl && is_pro {
        let (match_queue_mode, audit_idx, queue_len, queue_target_opt) = {
            let st = state.lock().unwrap();
            let target_opt = if st.qc_match_queue {
                st.queue.get(st.qc_audit_idx).cloned()
            } else {
                None
            };
            (st.qc_match_queue, st.qc_audit_idx, st.queue.len(), target_opt)
        };

        if match_queue_mode {
            if queue_len == 0 {
                play_beep(sound_on, true);
                let msg = "GAGAL QC - Antrean kosong! Muat CSV atau Generate Batch di tab Tulis Tag dahulu.".to_string();
                let mut st = state.lock().unwrap();
                st.qc_last_verdict = msg.clone();
                st.status_banner = (msg, LogKind::Error);
                return;
            }
            if audit_idx >= queue_len {
                play_beep(sound_on, false);
                let msg = format!(
                    "SELESAI AUDIT - Seluruh {} item antrean sudah diperiksa. Klik Reset Sesi Audit untuk mengulang.",
                    queue_len
                );
                let mut st = state.lock().unwrap();
                st.qc_last_verdict = msg.clone();
                st.status_banner = (msg, LogKind::ReadOk);
                return;
            }
        }

        let mfc_keys = parse_custom_keys(&custom_keys_raw);
        let (ndef_text, _, _) = match proto {
            TagProtocol::Type2Pages => inspect_card_full(card, max_pages),
            TagProtocol::Type4IsoDep => inspect_type4_full(card),
            TagProtocol::MifareClassicNdef(sec_cnt) => {
                inspect_mifare_classic_ndef(card, sec_cnt, &mfc_keys)
            }
        };
        let is_empty = ndef_text.contains("Kartu Kosong");
        let lock_ok = !qc_req_lock || is_locked;

        let (passed, expected_str, audit_status, audit_note, verdict) =
            if let Some(target_item) = queue_target_opt {
                let resolved_expected = target_item
                    .payload
                    .replace("{UID}", &uid_plain)
                    .replace("{UID_REV}", &uid_rev_hex)
                    .trim()
                    .to_string();
                let text_ok = !is_empty && ndef_text.contains(&resolved_expected);
                let ok = text_ok && lock_ok;

                if ok {
                    let note = format!(
                        "Item #{}/{} sesuai ({})",
                        audit_idx + 1,
                        queue_len,
                        target_item.label
                    );
                    let v = format!(
                        "LOLOS QC [{}] - Item #{}/{} sesuai ({})",
                        uid_hex,
                        audit_idx + 1,
                        queue_len,
                        ndef_text
                    );
                    (true, resolved_expected, "PASS".to_string(), note, v)
                } else if is_empty {
                    let note = format!(
                        "Item #{}/{}: Kartu kosong / belum tertulis",
                        audit_idx + 1,
                        queue_len
                    );
                    let v = format!(
                        "GAGAL QC [{}] - Item #{}/{} kosong (Target: '{}')",
                        uid_hex,
                        audit_idx + 1,
                        queue_len,
                        resolved_expected
                    );
                    (false, resolved_expected, "FAIL (EMPTY)".to_string(), note, v)
                } else if !text_ok {
                    let note = format!(
                        "Item #{}/{}: Data tidak cocok dengan target",
                        audit_idx + 1,
                        queue_len
                    );
                    let v = format!(
                        "GAGAL QC [{}] - Item #{}/{} mismatch | Target: '{}' | Aktual: '{}'",
                        uid_hex,
                        audit_idx + 1,
                        queue_len,
                        resolved_expected,
                        ndef_text
                    );
                    (false, resolved_expected, "FAIL (MISMATCH)".to_string(), note, v)
                } else {
                    let note = format!(
                        "Item #{}/{}: Data cocok tetapi status belum terkunci",
                        audit_idx + 1,
                        queue_len
                    );
                    let v = format!(
                        "GAGAL QC [{}] - Item #{}/{} belum terkunci (Unlocked)",
                        uid_hex,
                        audit_idx + 1,
                        queue_len
                    );
                    (false, resolved_expected, "FAIL (UNLOCKED)".to_string(), note, v)
                }
            } else {
                let exp = qc_expected.trim().to_string();
                let text_ok = if exp.is_empty() {
                    !is_empty
                } else {
                    ndef_text.contains(&exp)
                };
                let ok = text_ok && lock_ok;
                let st_str = if ok {
                    "PASS".to_string()
                } else if is_empty {
                    "FAIL (EMPTY)".to_string()
                } else if !text_ok {
                    "FAIL (MISMATCH)".to_string()
                } else {
                    "FAIL (UNLOCKED)".to_string()
                };
                let v = if ok {
                    format!("LOLOS QC [{}] - Data sesuai ({})", uid_hex, ndef_text)
                } else {
                    format!(
                        "GAGAL QC [{}] - Data: '{}' | Locked: {}",
                        uid_hex, ndef_text, is_locked
                    )
                };
                let exp_disp = if exp.is_empty() {
                    "(Any non-empty NDEF)".to_string()
                } else {
                    exp
                };
                (ok, exp_disp, st_str, v.clone(), v)
            };

        play_beep(sound_on, !passed);

        let entry = LogEntry {
            waktu: waktu.clone(),
            uid_hex: uid_hex.clone(),
            uid_dec,
            label: "QC".into(),
            data: ndef_text.clone(),
            status: if passed { "LOLOS QC".into() } else { "GAGAL QC".into() },
            kind: if passed { LogKind::WriteOk } else { LogKind::Error },
        };
        let _ = append_auto_log(DEFAULT_LOG_PATH, &entry);

        let mut st = state.lock().unwrap();
        let next_seq = st.qc_audit_records.len() + 1;
        st.qc_audit_records.push(QcAuditRecord {
            seq_no: next_seq,
            timestamp: waktu,
            uid_hex,
            expected_payload: expected_str,
            actual_ndef: ndef_text,
            lock_status: if is_locked { "LOCKED".into() } else { "WRITABLE".into() },
            status: audit_status,
            note: audit_note,
        });

        if passed {
            st.qc_pass_count += 1;
            if st.qc_match_queue && st.qc_audit_idx < st.queue.len() {
                st.qc_audit_idx += 1;
            }
        } else {
            st.qc_fail_count += 1;
        }
        st.qc_last_verdict = verdict.clone();
        st.logs.push(entry);
        st.status_banner = (
            verdict,
            if passed { LogKind::WriteOk } else { LogKind::Error },
        );
        return;
    }

    // 4. MODE HAPUS NDEF
    if mode == WorkMode::EraseTag && !erase_tab_armed && !erase_once {
        let mut st = state.lock().unwrap();
        st.status_banner = (
            format!(
                "Kartu {} terdeteksi ({}). Klik tombol 'Konfirmasi: Siap Hapus Data NDEF' terlebih dahulu.",
                uid_hex, chip_label
            ),
            LogKind::ReadOk,
        );
        return;
    }

    if (mode == WorkMode::EraseTag && erase_tab_armed) || erase_once {
        // Validasi status kunci sebelum penghapusan agar pesan error jelas
        match lock_state {
            TagLockState::OtpLocked => {
                play_beep(sound_on, true);
                let mut st = state.lock().unwrap();
                st.erase_once_armed = false;
                if !erase_continuous {
                    st.erase_tab_armed = false;
                }
                st.status_banner = (
                    format!(
                        "GAGAL menghapus {}: Kartu TERKUNCI PERMANEN (OTP Read-Only).",
                        uid_hex
                    ),
                    LogKind::Error,
                );
                return;
            }
            TagLockState::PasswordProtected(start_page) => {
                play_beep(sound_on, true);
                let mut st = state.lock().unwrap();
                st.erase_once_armed = false;
                if !erase_continuous {
                    st.erase_tab_armed = false;
                }
                st.status_banner = (
                    format!(
                        "GAGAL menghapus {}: Kartu TERPROTEKSI PASSWORD (mulai Page {}). Jalankan 'Unlock / Hapus Password' dahulu.",
                        uid_hex, start_page
                    ),
                    LogKind::Error,
                );
                return;
            }
            TagLockState::Writable => {}
        }

        let mfc_keys = parse_custom_keys(&custom_keys_raw);
        let erase_res = match proto {
            TagProtocol::Type2Pages => erase_and_verify_ndef(card, max_pages),
            TagProtocol::Type4IsoDep => erase_type4_ndef(card),
            TagProtocol::MifareClassicNdef(sec_cnt) => {
                erase_mifare_classic_ndef(card, sec_cnt, &mfc_keys)
            }
        };
        match erase_res {
            Ok(cleared_pages) => {
                play_beep(sound_on, false);
                let entry = LogEntry {
                    waktu,
                    uid_hex: uid_hex.clone(),
                    uid_dec,
                    label: String::new(),
                    data: "Hapus Data NDEF".into(),
                    status: format!("DIHAPUS ({}p)", cleared_pages),
                    kind: LogKind::EraseOk,
                };
                let _ = append_auto_log(DEFAULT_LOG_PATH, &entry);

                let mut st = state.lock().unwrap();
                st.written_uids.remove(&uid_hex);
                st.logs.push(entry);
                st.erase_once_armed = false;
                if !erase_continuous {
                    st.erase_tab_armed = false;
                }
                st.status_banner = (
                    format!("BERHASIL DIHAPUS: Kartu {} bersih & siap ditulis ulang.", uid_hex),
                    LogKind::EraseOk,
                );
            }
            Err(err_msg) => {
                play_beep(sound_on, true);
                let mut st = state.lock().unwrap();
                st.erase_once_armed = false;
                if !erase_continuous {
                    st.erase_tab_armed = false;
                }
                st.status_banner = (
                    format!("GAGAL menghapus {}: {}", uid_hex, err_msg),
                    LogKind::Error,
                );
            }
        }
        return;
    }

    // 5. MODE BACA & CLONE
    if mode == WorkMode::InspectTag {
        let mfc_keys = parse_custom_keys(&custom_keys_raw);
        let (ndef_text, raw_msg, mem_lines) = match proto {
            TagProtocol::Type2Pages => inspect_card_full(card, max_pages),
            TagProtocol::Type4IsoDep => inspect_type4_full(card),
            TagProtocol::MifareClassicNdef(sec_cnt) => {
                inspect_mifare_classic_ndef(card, sec_cnt, &mfc_keys)
            }
        };
        play_beep(sound_on, false);

        if webhook_on {
            dispatch_webhook_async(
                webhook_url,
                uid_hex.clone(),
                uid_dec,
                ndef_text.clone(),
                "inspect".into(),
            );
        }

        let lock_status_str = match lock_state {
            TagLockState::OtpLocked => "TERKUNCI PERMANEN (OTP Read-Only)".into(),
            TagLockState::PasswordProtected(start_page) => {
                format!("TERPROTEKSI PASSWORD (Mulai Page {})", start_page)
            }
            TagLockState::Writable => "Dapat Ditulis / Dihapus (Writable)".into(),
        };

        let first_line = ndef_text.lines().next().unwrap_or(&ndef_text).to_string();
        let info = InspectedCardInfo {
            uid_hex: uid_hex.clone(),
            chip_type: chip_label,
            lock_status: lock_status_str,
            is_locked,
            ndef_summary: ndef_text,
            raw_ndef_msg: raw_msg,
            memory_pages: mem_lines,
        };

        let mut st = state.lock().unwrap();
        st.inspected = info;
        st.status_banner = (
            format!("Kartu {} terbaca: {}", uid_hex, first_line),
            LogKind::ReadOk,
        );
        return;
    }

    // 6. MODE UID LOGGER, KEYBOARD HID & WEBHOOK HTTP
    if mode == WorkMode::UidLogger {
        play_beep(sound_on, false);
        let formatted_uid = match copy_fmt {
            UidCopyFormat::HexColon => uid_hex.clone(),
            UidCopyFormat::HexPlain => uid_plain.clone(),
            UidCopyFormat::ReverseHex => uid_rev_hex.clone(),
            UidCopyFormat::Decimal10 => uid_dec.clone(),
        };

        let hid_output = format_hid_payload(&hid_prefix, &formatted_uid, &hid_custom_suffix);
        if hid_mode {
            send_hid_keystrokes(&hid_output, hid_suffix);
        }
        if webhook_on {
            dispatch_webhook_async(
                webhook_url,
                uid_hex.clone(),
                uid_dec.clone(),
                hid_output.clone(),
                "uid_logger".into(),
            );
        }

        let entry = LogEntry {
            waktu,
            uid_hex: uid_hex.clone(),
            uid_dec: uid_dec.clone(),
            label: if hid_mode { "HID".into() } else { String::new() },
            data: if hid_mode {
                hid_output.clone()
            } else {
                format!("RevHex: {}", uid_rev_hex)
            },
            status: if hid_mode {
                "HID DIKETIK".into()
            } else {
                "TERBACA".into()
            },
            kind: LogKind::ReadOk,
        };
        let _ = append_auto_log(DEFAULT_LOG_PATH, &entry);

        let mut st = state.lock().unwrap();
        if auto_copy {
            st.pending_clipboard = Some(if hid_mode {
                hid_output.clone()
            } else {
                formatted_uid
            });
        }
        st.logs.push(entry);
        st.status_banner = (
            if hid_mode {
                format!("HID Diketikan: \"{}\" ({})", hid_output, uid_hex)
            } else {
                format!("UID tercatat: {} (Dec: {})", uid_hex, uid_dec)
            },
            LogKind::ReadOk,
        );
        return;
    }

    if mode == WorkMode::AboutGuide {
        let mut st = state.lock().unwrap();
        st.status_banner = (
            format!(
                "Kartu {} terdeteksi ({}). Pindah ke tab 'Tulis Tag' atau 'Sector & Spec' untuk memproses.",
                uid_hex, chip_label
            ),
            LogKind::ReadOk,
        );
        return;
    }

    // 7. MODE TULIS TAG (DENGAN DYNAMIC {UID} MIRRORING & PASSWORD NTAG)
    let Some(mut item) = target_item else {
        let mut st = state.lock().unwrap();
        st.status_banner = (
            format!(
                "Kartu {} ({}) terdeteksi. Isi formulir terlebih dahulu untuk menulis.",
                uid_hex, chip_label
            ),
            LogKind::ReadOk,
        );
        return;
    };

    let runtime_seq = RUNTIME_SEQ_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    item.payload = expand_dynamic_tokens(&item.payload, runtime_seq);

    if is_pro {
        item.payload = item.payload
            .replace("{UID}", &uid_plain)
            .replace("{UID_REV}", &uid_rev_hex);
    }

    let clean_summary = item.display_summary();
    if item.payload.trim().is_empty() && item.raw_ndef_msg.is_none() {
        return;
    }

    if is_duplicate {
        play_beep(sound_on, true);
        let mut st = state.lock().unwrap();
        st.status_banner = (
            format!("Dilewati: Kartu {} sudah pernah ditulis pada sesi ini.", uid_hex),
            LogKind::Error,
        );
        return;
    }

    let mfc_keys = parse_custom_keys(&custom_keys_raw);
    let write_result = match build_tlv_for_item(&item) {
        Ok(tlv) => match proto {
            TagProtocol::Type2Pages => write_and_verify_tlv(card, &tlv, max_pages),
            TagProtocol::Type4IsoDep => write_type4_ndef(card, &tlv, max_bytes),
            TagProtocol::MifareClassicNdef(sec_cnt) => {
                write_mifare_classic_ndef(card, &tlv, sec_cnt, &mfc_keys)
            }
        },
        Err(e) => Err(e),
    };

    match write_result {
        Ok(pages) => {
            let mut final_status = format!("SUKSES ({}p)", pages);

            if pwd_enable && !pwd_text.trim().is_empty() && proto == TagProtocol::Type2Pages {
                match set_ntag_password_protection(card, max_pages, &pwd_text) {
                    Ok(_) => final_status.push_str(" + PWD"),
                    Err(pe) => {
                        play_beep(sound_on, true);
                        let mut st = state.lock().unwrap();
                        st.status_banner =
                            (format!("Data tertulis, tapi gagal set password: {}", pe), LogKind::Error);
                        return;
                    }
                }
            }

            if lock_write && proto == TagProtocol::Type2Pages {
                match lock_tag_read_only(card, dyn_lock_page) {
                    Ok(_) => final_status.push_str(" + LOCKED"),
                    Err(le) => {
                        play_beep(sound_on, true);
                        let mut st = state.lock().unwrap();
                        st.status_banner =
                            (format!("Data tertulis, tapi gagal kunci OTP: {}", le), LogKind::Error);
                        return;
                    }
                }
            }

            play_beep(sound_on, false);

            if webhook_on {
                dispatch_webhook_async(
                    webhook_url,
                    uid_hex.clone(),
                    uid_dec.clone(),
                    clean_summary.clone(),
                    "write".into(),
                );
            }

            let entry = LogEntry {
                waktu,
                uid_hex: uid_hex.clone(),
                uid_dec,
                label: item.label.clone(),
                data: clean_summary.clone(),
                status: final_status,
                kind: LogKind::WriteOk,
            };
            let _ = append_auto_log(DEFAULT_LOG_PATH, &entry);

            let mut st = state.lock().unwrap();
            if !repeat_mode {
                let idx = st.current_idx;
                if idx < st.queue.len() {
                    st.queue[idx].done = true;
                    st.current_idx += 1;
                    if st.queue.len() > 1 {
                        if st.current_idx < st.queue.len() {
                            st.recoverable_session = None;
                            save_queue_session(&st.queue, st.current_idx);
                        } else {
                            clear_queue_session();
                        }
                    }
                }
            }
            st.written_uids.insert(uid_hex.clone());
            st.logs.push(entry);
            st.status_banner = (
                format!("SUKSES menulis '{}' ke kartu {}", clean_summary, uid_hex),
                LogKind::WriteOk,
            );
        }
        Err(err_msg) => {
            play_beep(sound_on, true);
            let mut st = state.lock().unwrap();
            st.status_banner =
                (format!("GAGAL pada kartu {}: {}", uid_hex, err_msg), LogKind::Error);
        }
    }
}

// ==================== ENGINE PEMBACAAN SECTOR & SPESIFIKASI KARTU ====================

fn parse_custom_keys(raw: &str) -> Vec<[u8; 6]> {
    let mut result = Vec::new();
    for line in raw.lines() {
        let clean: String = line
            .split('#')
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();

        if clean.len() == 12 {
            let mut key = [0u8; 6];
            let mut ok = true;
            for i in 0..6 {
                if let Ok(b) = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16) {
                    key[i] = b;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !result.contains(&key) {
                result.push(key);
            }
        }
    }

    if result.is_empty() {
        result.push([0xFF; 6]);
    }
    result
}

fn format_hex_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_hex_compact(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect()
}

fn format_ascii_clean(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn manufacturer_name_from_byte(code: u8) -> &'static str {
    match code {
        0x01 => "Motorola",
        0x02 => "STMicroelectronics",
        0x03 => "Hitachi",
        0x04 => "NXP Semiconductors",
        0x05 => "Infineon Technologies",
        0x06 => "Cylink",
        0x07 => "Texas Instruments",
        0x08 => "Fujitsu",
        0x09 => "Matsushita",
        0x0A => "NEC",
        0x0B => "Oki Electric",
        0x0C => "Toshiba",
        0x0D => "Mitsubishi Electric",
        0x0E => "Samsung Electronics",
        0x0F => "Hynix",
        0x10 => "LG Semiconductors",
        0x16 => "EM Microelectronic",
        0x2B => "Maxim Integrated",
        0x33 => "AMIC Technology",
        0x44 => "Gen2 / Alien",
        0x48 => "Fudan Microelectronics",
        0xFE => "Non-NXP / Generic UID (0xFE)",
        _ => "Unknown / Custom",
    }
}

fn pcsc_atr_card_code(atr: &[u8]) -> Option<u16> {
    if atr.len() >= 15 && atr[5] == 0x4F && atr[7..12] == [0xA0, 0x00, 0x00, 0x03, 0x06] {
        Some(u16::from_be_bytes([atr[13], atr[14]]))
    } else {
        None
    }
}

fn pcsc_authenticate_block(card: &Card, block_addr: u8, key: &[u8; 6], is_key_b: bool) -> bool {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    let load_apdu = [
        0xFF, 0x82, 0x00, 0x00, 0x06, key[0], key[1], key[2], key[3], key[4], key[5],
    ];
    let Ok(lresp) = card.transmit(&load_apdu, &mut rapdu_buf) else {
        return false;
    };
    if lresp.len() < 2 || lresp[lresp.len() - 2] != 0x90 || lresp[lresp.len() - 1] != 0x00 {
        return false;
    }

    let key_type = if is_key_b { 0x61 } else { 0x60 };

    let auth_apdu = [0xFF, 0x86, 0x00, 0x00, 0x05, 0x01, 0x00, block_addr, key_type, 0x00];
    if let Ok(aresp) = card.transmit(&auth_apdu, &mut rapdu_buf) {
        if aresp.len() >= 2 && aresp[aresp.len() - 2] == 0x90 && aresp[aresp.len() - 1] == 0x00 {
            return true;
        }
    }

    let legacy_apdu = [0xFF, 0x88, 0x00, block_addr, key_type, 0x00];
    if let Ok(aresp) = card.transmit(&legacy_apdu, &mut rapdu_buf) {
        if aresp.len() >= 2 && aresp[aresp.len() - 2] == 0x90 && aresp[aresp.len() - 1] == 0x00 {
            return true;
        }
    }

    false
}

fn pcsc_read_block_16(card: &Card, block_addr: u8) -> Option<[u8; 16]> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let read_apdu = [0xFF, 0xB0, 0x00, block_addr, 0x10];
    let resp = card.transmit(&read_apdu, &mut rapdu_buf).ok()?;
    if resp.len() >= 18 && resp[16] == 0x90 && resp[17] == 0x00 {
        let mut out = [0u8; 16];
        out.copy_from_slice(&resp[..16]);
        Some(out)
    } else {
        None
    }
}

fn analyze_and_dump_card(
    card: &Card,
    uid_bytes: &[u8],
    atr_bytes: &[u8],
    keys: &[[u8; 6]],
    timestamp: &str,
    max_sectors_to_scan: usize,
) -> SectorAnalysisResult {
    let uid_hex = format_uid_colon(uid_bytes);
    let mfg_byte = uid_bytes.first().copied().unwrap_or(0x00);
    let atr_card_code = pcsc_atr_card_code(atr_bytes);

    let is_classic_by_atr = matches!(
        atr_card_code,
        Some(0x0001) | Some(0x0002) | Some(0x0026) | Some(0x0038) | Some(0x0039)
    );

    let mut probe_classic = is_classic_by_atr;
    if !probe_classic && atr_card_code.is_none() {
        for k in keys {
            if pcsc_authenticate_block(card, 0, k, false)
                || pcsc_authenticate_block(card, 0, k, true)
            {
                probe_classic = true;
                break;
            }
        }
    }

    if probe_classic {
        let (sector_count, capacity_str, layout_str, total_blocks_str, default_sak, default_atqa) =
            match atr_card_code {
                Some(0x0002) => (
                    40usize,
                    "4 kB".to_string(),
                    "40 sectors (32x4 blocks + 8x16 blocks)".to_string(),
                    "256 blocks, with 16 bytes per block".to_string(),
                    "18".to_string(),
                    if uid_bytes.len() == 7 {
                        "42 00".to_string()
                    } else {
                        "02 00".to_string()
                    },
                ),
                Some(0x0026) => (
                    5usize,
                    "320 Bytes".to_string(),
                    "5 sectors, with 4 blocks per sector".to_string(),
                    "20 blocks, with 16 bytes per block".to_string(),
                    "09".to_string(),
                    "04 00".to_string(),
                ),
                _ => (
                    16usize,
                    "1 kB".to_string(),
                    "16 sectors, with 4 blocks per sector".to_string(),
                    "64 blocks, with 16 bytes per block".to_string(),
                    "08".to_string(),
                    if uid_bytes.len() == 7 {
                        "44 00".to_string()
                    } else {
                        "04 00".to_string()
                    },
                ),
            };

        let limit = sector_count.min(max_sectors_to_scan);
        let mut sectors = Vec::with_capacity(limit);
        let mut unlocked_count = 0usize;
        let mut block0_raw: Option<[u8; 16]> = None;
        let mut sector0_key_desc = "Terkunci (kunci tidak cocok)".to_string();
        let mut has_any_user_data = false;
        let mut has_ndef_aid = false;

        for sec in 0..limit {
            let (first_block, num_blocks) = if sec < 32 {
                (sec * 4, 4usize)
            } else {
                (128 + (sec - 32) * 16, 16usize)
            };

            let mut matched_key: Option<([u8; 6], bool)> = None;
            'key_loop: for k in keys {
                if pcsc_authenticate_block(card, first_block as u8, k, false) {
                    matched_key = Some((*k, false));
                    break 'key_loop;
                }
                if pcsc_authenticate_block(card, first_block as u8, k, true) {
                    matched_key = Some((*k, true));
                    break 'key_loop;
                }
            }

            if let Some((key_used, is_b)) = matched_key {
                unlocked_count += 1;
                let key_hex = format_hex_compact(&key_used);
                let key_side = if is_b { "key B" } else { "key A" };
                let auth_label = format!("{} ({})", key_hex, key_side);
                if sec == 0 {
                    sector0_key_desc = auth_label.clone();
                }

                let mut block_rows = Vec::with_capacity(num_blocks);
                for b_off in 0..num_blocks {
                    let b_idx = first_block + b_off;
                    let is_trailer = b_off + 1 == num_blocks;
                    let role = if b_idx == 0 {
                        "BLK0"
                    } else if is_trailer {
                        "TRLR"
                    } else {
                        "DATA"
                    };

                    if let Some(bytes) = pcsc_read_block_16(card, b_idx as u8) {
                        if b_idx == 0 {
                            block0_raw = Some(bytes);
                        } else if !is_trailer {
                            if bytes.iter().any(|&x| x != 0x00 && x != 0xFF) {
                                has_any_user_data = true;
                            }
                            if sec == 0 && (b_idx == 1 || b_idx == 2) {
                                if bytes.windows(2).any(|w| w == [0x03, 0xE1]) {
                                    has_ndef_aid = true;
                                }
                            }
                        }

                        block_rows.push(SectorBlockRow {
                            block_index: b_idx,
                            role: role.to_string(),
                            hex_bytes: format_hex_spaced(&bytes),
                            ascii_text: format_ascii_clean(&bytes),
                        });
                    } else {
                        block_rows.push(SectorBlockRow {
                            block_index: b_idx,
                            role: role.to_string(),
                            hex_bytes: "?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??".into(),
                            ascii_text: "................".into(),
                        });
                    }
                }

                sectors.push(SectorDumpEntry {
                    sector_index: sec,
                    unlocked: true,
                    auth_note: format!("Read with key: {}", auth_label),
                    blocks: block_rows,
                });
            } else {
                sectors.push(SectorDumpEntry {
                    sector_index: sec,
                    unlocked: false,
                    auth_note: "TERKUNCI (Key A/B tidak ada di kamus kunci)".into(),
                    blocks: Vec::new(),
                });
            }
        }

        let (sak_str, atqa_str, bcc_status, block0_section) = if let Some(b0) = block0_raw {
            let b0_hex = format_hex_spaced(&b0);
            if uid_bytes.len() == 4 {
                let bcc = b0[4];
                let expected_bcc = b0[0] ^ b0[1] ^ b0[2] ^ b0[3];
                let bcc_desc = if bcc == expected_bcc {
                    format!("0x{:02X} (valid)", bcc)
                } else {
                    format!("0x{:02X} (invalid, expected 0x{:02X})", bcc, expected_bcc)
                };
                let sak = format!("{:02X}", b0[5]);
                let atqa = format!("{:02X} {:02X}", b0[6], b0[7]);
                let mfg_data = format_hex_spaced(&b0[8..16]);

                let sec_txt = format!(
                    "[Block 0 analysis]\n\
                     Block 0 bytes: {}\n\
                     Check byte: {}\n\
                     Manufacturer data: {}\n\
                     Read with key: {}",
                    b0_hex, bcc_desc, mfg_data, sector0_key_desc
                );
                (sak, atqa, bcc_desc, sec_txt)
            } else {
                let mfg_data = format_hex_spaced(&b0[7..16]);
                let bcc_desc = "7-Byte UID (Cascade Tag 0x88)".to_string();
                let sec_txt = format!(
                    "[Block 0 analysis]\n\
                     Block 0 bytes: {}\n\
                     UID Length: 7 bytes\n\
                     Manufacturer data: {}\n\
                     Read with key: {}",
                    b0_hex, mfg_data, sector0_key_desc
                );
                (default_sak, default_atqa, bcc_desc, sec_txt)
            }
        } else {
            let bcc_desc = "Tidak terbaca (Sector 0 terkunci)".to_string();
            let sec_txt = format!(
                "[Block 0 analysis]\n\
                 Block 0 bytes: Terkunci (gagal autentikasi Sector 0)\n\
                 Read with key: {}",
                sector0_key_desc
            );
            (default_sak, default_atqa, bcc_desc, sec_txt)
        };

        let writable_str = if has_ndef_aid {
            "Yes (NDEF Formatted)"
        } else {
            "Not formatted"
        };
        let tag_empty_str = if has_any_user_data { "No" } else { "Yes" };

        let report = format!(
            "Tag type: ISO 14443-3A (NFC-A)\n\
             UID: {}\n\
             Manufacturer: 0x{:02X} ({})\n\
             Technologies: MifareClassic, NfcA, NdefFormatable\n\
             ATQA: {}\n\
             SAK: {}\n\
             Max transceive: 253 bytes\n\n\
             [Memory information]\n\
             Data format: MIFARE Classic\n\
             Capacity: {}\n\
             Layout: {}\n\
             Blocks: {}\n\
             Writable: {}\n\
             Tag empty: {}\n\n\
             {}\n\n\
             {} - Universal NFC Batch Studio v1.3",
            uid_hex,
            mfg_byte,
            manufacturer_name_from_byte(mfg_byte),
            atqa_str,
            sak_str,
            capacity_str,
            layout_str,
            total_blocks_str,
            writable_str,
            tag_empty_str,
            block0_section,
            timestamp
        );

        return SectorAnalysisResult {
            uid_hex,
            data_format: format!("MIFARE Classic ({})", capacity_str),
            atqa_str,
            sak_str,
            bcc_status,
            sectors_unlocked: unlocked_count,
            sectors_total: limit,
            full_spec_report: report,
            sectors,
        };
    }

    let (chip_label, max_pages, _, proto) = detect_tag_capacity(card);
    let lock_state = check_tag_lock_state(card, max_pages, proto);

    if proto == TagProtocol::Type2Pages {
        let total_pages = (4 + max_pages).min(232);
        let mut block_rows = Vec::new();
        let mut p0_to_p3 = [0u8; 16];
        let mut has_p0_3 = false;
        let mut has_user_data = false;
        let mut is_ndef_formatted = false;

        for page in 0..total_pages {
            let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
            let read_apdu = [0xFF, 0xB0, 0x00, page as u8, 0x04];
            if let Ok(resp) = card.transmit(&read_apdu, &mut rapdu_buf) {
                if resp.len() >= 6 && resp[4] == 0x90 && resp[5] == 0x00 {
                    let b = &resp[..4];
                    if page < 4 {
                        p0_to_p3[page * 4..page * 4 + 4].copy_from_slice(b);
                        if page == 3 {
                            has_p0_3 = true;
                            if b[0] == 0xE1 {
                                is_ndef_formatted = true;
                            }
                        }
                    } else if b.iter().any(|&x| x != 0x00 && x != 0xFE) {
                        has_user_data = true;
                    }

                    let role = match page {
                        0 | 1 => "UID ",
                        2 => "LOCK",
                        3 => "CC  ",
                        _ => "PAGE",
                    };
                    block_rows.push(SectorBlockRow {
                        block_index: page,
                        role: role.into(),
                        hex_bytes: format_hex_spaced(b),
                        ascii_text: format_ascii_clean(b),
                    });
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        let bcc_status = if has_p0_3 && uid_bytes.len() == 7 {
            let bcc0 = p0_to_p3[3];
            let exp0 = 0x88 ^ uid_bytes[0] ^ uid_bytes[1] ^ uid_bytes[2];
            let bcc1 = p0_to_p3[8];
            let exp1 = uid_bytes[3] ^ uid_bytes[4] ^ uid_bytes[5] ^ uid_bytes[6];
            if bcc0 == exp0 && bcc1 == exp1 {
                format!("0x{:02X} / 0x{:02X} (valid)", bcc0, bcc1)
            } else {
                format!("0x{:02X} / 0x{:02X} (mismatch)", bcc0, bcc1)
            }
        } else {
            "N/A".into()
        };

        let writable_str = match lock_state {
            TagLockState::OtpLocked => "Read-Only (OTP Locked)".to_string(),
            TagLockState::PasswordProtected(p) => {
                format!("Password Protected (AUTH0 = Page {})", p)
            }
            TagLockState::Writable => {
                if is_ndef_formatted {
                    "Yes (NFC Forum Type 2)".to_string()
                } else {
                    "Not formatted".to_string()
                }
            }
        };

        let cap_bytes = max_pages * 4;
        let report = format!(
            "Tag type: ISO 14443-3A (NFC-A)\n\
             UID: {}\n\
             Manufacturer: 0x{:02X} ({})\n\
             Technologies: NfcA, MifareUltralight, Ndef\n\
             ATQA: 44 00\n\
             SAK: 00\n\
             Max transceive: 253 bytes\n\n\
             [Memory information]\n\
             Data format: NFC Forum Type 2 ({})\n\
             Capacity: {} Bytes (User Memory)\n\
             Layout: {} user pages, with 4 bytes per page\n\
             Writable: {}\n\
             Tag empty: {}\n\n\
             [Page 0..3 Header Analysis]\n\
             Header bytes: {}\n\
             Check byte (BCC0/BCC1): {}\n\
             Capability Container (CC): {:02X} {:02X} {:02X} {:02X}\n\n\
             {} - Universal NFC Batch Studio v1.3",
            uid_hex,
            mfg_byte,
            manufacturer_name_from_byte(mfg_byte),
            chip_label,
            cap_bytes,
            max_pages,
            writable_str,
            if has_user_data { "No" } else { "Yes" },
            format_hex_spaced(&p0_to_p3),
            bcc_status,
            p0_to_p3[12],
            p0_to_p3[13],
            p0_to_p3[14],
            p0_to_p3[15],
            timestamp
        );

        SectorAnalysisResult {
            uid_hex,
            data_format: chip_label,
            atqa_str: "44 00".into(),
            sak_str: "00".into(),
            bcc_status,
            sectors_unlocked: 1,
            sectors_total: 1,
            full_spec_report: report,
            sectors: vec![SectorDumpEntry {
                sector_index: 0,
                unlocked: true,
                auth_note: "NFC Forum Type 2 Pages (Tanpa Kunci Sector)".into(),
                blocks: block_rows,
            }],
        }
    } else {
        let atr_hex = if atr_bytes.is_empty() {
            "-".into()
        } else {
            format_hex_spaced(atr_bytes)
        };
        let report = format!(
            "Tag type: ISO 14443-4 (ISO-DEP / Type 4)\n\
             UID: {}\n\
             Manufacturer: 0x{:02X} ({})\n\
             Technologies: IsoDep, NfcA, Ndef\n\
             ATQA: 44 03\n\
             SAK: 20\n\
             ATR: {}\n\n\
             [Memory information]\n\
             Data format: NFC Forum Type 4 (DESFire / Smartcard)\n\
             Capacity: {}\n\
             Writable: Yes\n\n\
             {} - Universal NFC Batch Studio v1.3",
            uid_hex,
            mfg_byte,
            manufacturer_name_from_byte(mfg_byte),
            atr_hex,
            chip_label,
            timestamp
        );

        SectorAnalysisResult {
            uid_hex,
            data_format: chip_label,
            atqa_str: "44 03".into(),
            sak_str: "20".into(),
            bcc_status: "ISO-DEP".into(),
            sectors_unlocked: 0,
            sectors_total: 0,
            full_spec_report: report,
            sectors: Vec::new(),
        }
    }
}

fn save_sector_dump_txt(path: &PathBuf, analysis: &SectorAnalysisResult) -> Result<(), String> {
    let mut out = String::new();
    out.push_str(&analysis.full_spec_report);
    out.push_str("\n\n==================== SECTOR & BLOCK DUMP ====================\n");
    for sec in &analysis.sectors {
        out.push_str(&format!(
            "\n+Sector: {:02} ({})\n",
            sec.sector_index, sec.auth_note
        ));
        if sec.unlocked {
            for blk in &sec.blocks {
                out.push_str(&format!(
                    "  Block {:03} [{}]: {} | {}\n",
                    blk.block_index, blk.role, blk.hex_bytes, blk.ascii_text
                ));
            }
        }
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

// ==================== FUNGSI OPERASI TAG NDEF ====================

fn lock_tag_read_only(card: &Card, dyn_lock_page: Option<u8>) -> Result<(), String> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    let read_p2 = [0xFF, 0xB0, 0x00, 0x02, 0x04];
    let p2_resp = card
        .transmit(&read_p2, &mut rapdu_buf)
        .map_err(|e| format!("Gagal baca Page 2: {:?}", e))?;

    if p2_resp.len() < 6 || p2_resp[4] != 0x90 || p2_resp[5] != 0x00 {
        return Err("Gagal membaca status lock Page 2.".into());
    }

    let b0 = p2_resp[0];
    let b1 = p2_resp[1];

    if let Some(dpage) = dyn_lock_page {
        let dyn_apdu = [0xFF, 0xD6, 0x00, dpage, 0x04, 0xFF, 0xFF, 0xFF, 0x00];
        let _ = card.transmit(&dyn_apdu, &mut rapdu_buf);
    }

    let lock_apdu = [0xFF, 0xD6, 0x00, 0x02, 0x04, b0, b1, 0xFF, 0xFF];
    let lresp = card
        .transmit(&lock_apdu, &mut rapdu_buf)
        .map_err(|e| format!("Gagal kirim perintah kunci: {:?}", e))?;

    if lresp.len() < 2 || lresp[lresp.len() - 2] != 0x90 || lresp[lresp.len() - 1] != 0x00 {
        return Err("Reader menolak penguncian Page 2.".into());
    }

    Ok(())
}

fn inspect_type4_full(card: &Card) -> (String, Option<Vec<u8>>, Vec<String>) {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let select_ndef_app = [
        0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
    ];
    let _ = card.transmit(&select_ndef_app, &mut rapdu_buf);

    let select_ef = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04];
    if card.transmit(&select_ef, &mut rapdu_buf).is_err() {
        return ("Gagal memilih file NDEF Type 4.".into(), None, Vec::new());
    }

    let read_len = [0x00, 0xB0, 0x00, 0x00, 0x02];
    let Ok(lresp) = card.transmit(&read_len, &mut rapdu_buf) else {
        return ("Gagal membaca panjang NDEF Type 4.".into(), None, Vec::new());
    };
    if lresp.len() < 4 || lresp[2] != 0x90 {
        return ("File NDEF Type 4 tidak valid.".into(), None, Vec::new());
    }
    let nlen = u16::from_be_bytes([lresp[0], lresp[1]]) as usize;
    if nlen == 0 {
        return ("Kartu Type 4 Kosong (NDEF 0 Byte)".into(), None, Vec::new());
    }

    let total_to_read = nlen.min(4096);
    let mut msg_slice = Vec::with_capacity(total_to_read);
    let mut offset = 0usize;
    while offset < total_to_read {
        let chunk_len = (total_to_read - offset).min(128) as u8;
        let file_off = (2 + offset) as u16;
        let read_body = [
            0x00,
            0xB0,
            (file_off >> 8) as u8,
            (file_off & 0xFF) as u8,
            chunk_len,
        ];
        let Ok(bresp) = card.transmit(&read_body, &mut rapdu_buf) else {
            return ("Gagal membaca isi NDEF Type 4.".into(), None, Vec::new());
        };
        if bresp.len() < (chunk_len as usize) + 2
            || bresp[bresp.len() - 2] != 0x90
            || bresp[bresp.len() - 1] != 0x00
        {
            return ("Data NDEF Type 4 terpotong.".into(), None, Vec::new());
        }
        msg_slice.extend_from_slice(&bresp[..chunk_len as usize]);
        offset += chunk_len as usize;
    }
    let parsed = parse_ndef_record(&msg_slice);
    let mut dump = Vec::new();
    for (idx, chunk) in msg_slice.chunks(4).enumerate() {
        let hex_str: String = chunk.iter().map(|b| format!("{:02X} ", b)).collect();
        dump.push(format!("T4+{:03}: {}", idx * 4, hex_str.trim()));
    }
    (parsed, Some(msg_slice), dump)
}

fn write_type4_ndef(card: &Card, tlv_data: &[u8], max_bytes: usize) -> Result<usize, String> {
    let ndef_msg = if tlv_data.first() == Some(&0x03) {
        if tlv_data.get(1) == Some(&0xFF) && tlv_data.len() >= 4 {
            let l = u16::from_be_bytes([tlv_data[2], tlv_data[3]]) as usize;
            &tlv_data[4..4 + l.min(tlv_data.len() - 4)]
        } else if tlv_data.len() >= 2 {
            let l = tlv_data[1] as usize;
            &tlv_data[2..2 + l.min(tlv_data.len() - 2)]
        } else {
            return Err("Format TLV tidak valid.".into());
        }
    } else {
        tlv_data
    };

    if ndef_msg.len() + 2 > max_bytes {
        return Err(format!(
            "Data {} B melebihi kapasitas Type 4 ({} B).",
            ndef_msg.len(),
            max_bytes
        ));
    }

    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let select_ndef_app = [
        0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
    ];
    let _ = card.transmit(&select_ndef_app, &mut rapdu_buf);

    let select_ef = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04];
    let sresp = card
        .transmit(&select_ef, &mut rapdu_buf)
        .map_err(|e| format!("Gagal pilih file NDEF Type 4: {:?}", e))?;
    if sresp.len() < 2 || sresp[sresp.len() - 2] != 0x90 {
        return Err("Kartu Type 4 tidak memiliki file NDEF E104.".into());
    }

    let reset_len = [0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x00];
    let _ = card.transmit(&reset_len, &mut rapdu_buf);

    let mut offset = 0usize;
    while offset < ndef_msg.len() {
        let end = (offset + 128).min(ndef_msg.len());
        let chunk = &ndef_msg[offset..end];
        let file_off = (2 + offset) as u16;
        let mut apdu = Vec::with_capacity(5 + chunk.len());
        apdu.extend_from_slice(&[
            0x00,
            0xD6,
            (file_off >> 8) as u8,
            (file_off & 0xFF) as u8,
            chunk.len() as u8,
        ]);
        apdu.extend_from_slice(chunk);
        let wresp = card
            .transmit(&apdu, &mut rapdu_buf)
            .map_err(|e| format!("Gagal tulis Type 4: {:?}", e))?;
        if wresp.len() < 2 || wresp[wresp.len() - 2] != 0x90 {
            return Err("Kartu Type 4 menolak penulisan data.".into());
        }
        offset = end;
    }

    let nlen = ndef_msg.len() as u16;
    let set_len = [
        0x00,
        0xD6,
        0x00,
        0x00,
        0x02,
        (nlen >> 8) as u8,
        (nlen & 0xFF) as u8,
    ];
    let fresp = card
        .transmit(&set_len, &mut rapdu_buf)
        .map_err(|e| format!("Gagal simpan panjang NDEF Type 4: {:?}", e))?;
    if fresp.len() < 2 || fresp[fresp.len() - 2] != 0x90 {
        return Err("Gagal finalisasi NLEN Type 4.".into());
    }

    Ok((ndef_msg.len() + 3) / 4)
}

fn erase_type4_ndef(card: &Card) -> Result<usize, String> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let select_ndef_app = [
        0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
    ];
    let _ = card.transmit(&select_ndef_app, &mut rapdu_buf);

    let select_ef = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04];
    let _ = card.transmit(&select_ef, &mut rapdu_buf);

    let reset_len = [0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x00];
    let resp = card
        .transmit(&reset_len, &mut rapdu_buf)
        .map_err(|e| format!("Gagal hapus Type 4: {:?}", e))?;
    if resp.len() < 2 || resp[resp.len() - 2] != 0x90 {
        return Err("Kartu Type 4 menolak penghapusan.".into());
    }
    Ok(1)
}

fn inspect_card_full(
    card: &Card,
    max_pages: usize,
) -> (String, Option<Vec<u8>>, Vec<String>) {
    let mut raw_user = Vec::new();
    let mut mem_lines = Vec::new();
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let total_pages_to_scan = (4 + max_pages).min(226);

    for page in 0..total_pages_to_scan {
        let read_apdu = [0xFF, 0xB0, 0x00, page as u8, 0x04];
        match card.transmit(&read_apdu, &mut rapdu_buf) {
            Ok(resp) if resp.len() >= 6 && resp[4] == 0x90 && resp[5] == 0x00 => {
                let bytes = &resp[..4];
                let tag_role = match page {
                    0 | 1 => "UID ",
                    2 => "LOCK",
                    3 => "CC  ",
                    _ => "USER",
                };
                let ascii: String = bytes
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();

                mem_lines.push(format!(
                    "P{:03} [{}]: {:02X} {:02X} {:02X} {:02X}  | {}",
                    page, tag_role, bytes[0], bytes[1], bytes[2], bytes[3], ascii
                ));

                if page >= 4 {
                    raw_user.extend_from_slice(bytes);
                    if raw_user.first() == Some(&0x03) && bytes.contains(&0xFE) {
                        break;
                    }
                    if page == 4 && bytes[0] == 0xFE {
                        break;
                    }
                }
            }
            _ => break,
        }
    }

    if raw_user.is_empty() {
        return ("Gagal membaca memori pengguna kartu.".into(), None, mem_lines);
    }

    let mut i = 0;
    while i < raw_user.len() {
        match raw_user[i] {
            0x00 => i += 1,
            0xFE => return ("Kartu Kosong (Belum ada data NDEF)".into(), None, mem_lines),
            0x03 => {
                if i + 1 >= raw_user.len() {
                    break;
                }
                let (msg_len, msg_start) = if raw_user[i + 1] == 0xFF {
                    if i + 3 >= raw_user.len() {
                        break;
                    }
                    let l = u16::from_be_bytes([raw_user[i + 2], raw_user[i + 3]]) as usize;
                    (l, i + 4)
                } else {
                    (raw_user[i + 1] as usize, i + 2)
                };

                if msg_len == 0 {
                    return ("Kartu Kosong (NDEF 0 Byte)".into(), None, mem_lines);
                }
                if msg_start + msg_len > raw_user.len() {
                    return (
                        "Data NDEF melebihi jangkauan baca atau terpotong.".into(),
                        None,
                        mem_lines,
                    );
                }

                let msg_slice = raw_user[msg_start..msg_start + msg_len].to_vec();
                let parsed = parse_ndef_record(&msg_slice);
                return (parsed, Some(msg_slice), mem_lines);
            }
            _ => break,
        }
    }

    ("Kartu Kosong / Non-NDEF".into(), None, mem_lines)
}

fn parse_single_ndef_record(
    tnf: u8,
    rec_type: &[u8],
    payload: &[u8],
) -> String {
    if tnf == 0x01 && rec_type == b"U" && !payload.is_empty() {
        let prefix = match payload[0] {
            0x01 => "http://www.",
            0x02 => "https://www.",
            0x03 => "http://",
            0x04 => "https://",
            0x05 => "tel:",
            0x06 => "mailto:",
            _ => "",
        };
        let rest = String::from_utf8_lossy(&payload[1..]);
        return format!("{}{}", prefix, rest);
    }

    if tnf == 0x01 && rec_type == b"T" && !payload.is_empty() {
        let lang_len = (payload[0] & 0x3F) as usize;
        if 1 + lang_len <= payload.len() {
            return String::from_utf8_lossy(&payload[1 + lang_len..]).to_string();
        }
    }

    if tnf == 0x02 && rec_type == b"application/vnd.wfa.wsc" {
        if let Some(wifi_desc) = parse_wifi_wsc_payload(payload) {
            return wifi_desc;
        }
    }

    if tnf == 0x02 && (rec_type == b"text/vcard" || rec_type == b"text/x-vcard") {
        let body = String::from_utf8_lossy(payload);
        return format_vcard_multiline(&body);
    }

    if tnf == 0x04 && rec_type == b"android.com:pkg" {
        return format!("Android App: {}", String::from_utf8_lossy(payload));
    }

    if tnf == 0x02 {
        let mime = String::from_utf8_lossy(rec_type);
        let body = String::from_utf8_lossy(payload);
        return format!("[{}] {}", mime, body);
    }

    String::from_utf8_lossy(payload).to_string()
}

fn parse_ndef_record(rec: &[u8]) -> String {
    if rec.len() < 3 {
        return "Record NDEF tidak valid.".into();
    }

    let mut pos = 0usize;
    let mut outputs = Vec::new();

    while pos + 3 <= rec.len() {
        let header = rec[pos];
        let me = (header & 0x40) != 0;
        let sr = (header & 0x10) != 0;
        let il = (header & 0x08) != 0;
        let tnf = header & 0x07;
        let type_len = rec[pos + 1] as usize;

        let (payload_len, mut idx) = if sr {
            (rec[pos + 2] as usize, pos + 3)
        } else {
            if pos + 6 > rec.len() {
                if outputs.is_empty() {
                    return "Record NDEF rusak.".into();
                }
                break;
            }
            let l = u32::from_be_bytes([rec[pos + 2], rec[pos + 3], rec[pos + 4], rec[pos + 5]])
                as usize;
            (l, pos + 6)
        };

        let id_len = if il {
            if idx >= rec.len() {
                if outputs.is_empty() {
                    return "Record NDEF rusak.".into();
                }
                break;
            }
            let l = rec[idx] as usize;
            idx += 1;
            l
        } else {
            0
        };

        if idx + type_len + id_len + payload_len > rec.len() {
            if outputs.is_empty() {
                return "Panjang payload NDEF tidak sesuai.".into();
            }
            break;
        }

        let rec_type = &rec[idx..idx + type_len];
        idx += type_len + id_len;
        let payload = &rec[idx..idx + payload_len];
        outputs.push(parse_single_ndef_record(tnf, rec_type, payload));

        pos = idx + payload_len;
        if me {
            break;
        }
    }

    if outputs.is_empty() {
        "Record NDEF tidak valid.".into()
    } else {
        outputs.join("\n")
    }
}

fn parse_wifi_wsc_payload(data: &[u8]) -> Option<String> {
    let mut i = 0;
    while i + 4 <= data.len() {
        let tag = u16::from_be_bytes([data[i], data[i + 1]]);
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        i += 4;
        if i + len > data.len() {
            break;
        }
        let val = &data[i..i + len];
        i += len;

        if tag == 0x100E {
            let mut ssid = String::new();
            let mut pass = String::new();
            let mut j = 0;
            while j + 4 <= val.len() {
                let sub_tag = u16::from_be_bytes([val[j], val[j + 1]]);
                let sub_len = u16::from_be_bytes([val[j + 2], val[j + 3]]) as usize;
                j += 4;
                if j + sub_len > val.len() {
                    break;
                }
                let sub_val = &val[j..j + sub_len];
                j += sub_len;

                if sub_tag == 0x1045 {
                    ssid = String::from_utf8_lossy(sub_val).to_string();
                } else if sub_tag == 0x1027 {
                    pass = String::from_utf8_lossy(sub_val).to_string();
                }
            }
            if !ssid.is_empty() {
                return Some(if pass.is_empty() {
                    format!("Wi-Fi: {} (Open)", ssid)
                } else {
                    format!("Wi-Fi: {} (Pass: {})", ssid, pass)
                });
            }
        }
    }
    None
}

fn erase_and_verify_ndef(card: &Card, max_pages: usize) -> Result<usize, String> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    let empty_tlv_apdu = [0xFF, 0xD6, 0x00, 0x04, 0x04, 0x03, 0x00, 0xFE, 0x00];
    let resp = card
        .transmit(&empty_tlv_apdu, &mut rapdu_buf)
        .map_err(|e| format!("Gagal akses kartu: {:?}", e))?;

    if resp.len() < 2 || resp[resp.len() - 2] != 0x90 || resp[resp.len() - 1] != 0x00 {
        return Err("Kartu menolak penghapusan (terkunci OTP atau terproteksi password).".into());
    }

    let pages_to_wipe = max_pages.min(222);
    let mut cleared = 1usize;

    for offset in 1..pages_to_wipe {
        let page = (4 + offset) as u8;
        let zero_apdu = [0xFF, 0xD6, 0x00, page, 0x04, 0x00, 0x00, 0x00, 0x00];
        if let Ok(r) = card.transmit(&zero_apdu, &mut rapdu_buf) {
            if r.len() >= 2 && r[r.len() - 2] == 0x90 && r[r.len() - 1] == 0x00 {
                cleared += 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }

    let read_p4 = [0xFF, 0xB0, 0x00, 0x04, 0x04];
    let vresp = card
        .transmit(&read_p4, &mut rapdu_buf)
        .map_err(|e| format!("Gagal verifikasi hapus: {:?}", e))?;

    if vresp.len() < 6 || vresp[..4] != [0x03, 0x00, 0xFE, 0x00] {
        return Err("Verifikasi penghapusan Page 4 tidak sesuai (kartu masih terkunci password / OTP).".into());
    }

    Ok(cleared)
}

fn read_uid_bytes(card: &Card) -> Option<Vec<u8>> {
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    for apdu_get_uid in [
        [0xFF, 0xCA, 0x00, 0x00, 0x00],
        [0xFF, 0xCA, 0x00, 0x00, 0x07],
        [0xFF, 0xCA, 0x00, 0x00, 0x04],
    ] {
        if let Ok(rapdu) = card.transmit(&apdu_get_uid, &mut rapdu_buf) {
            if rapdu.len() >= 2 && rapdu[rapdu.len() - 2] == 0x90 && rapdu[rapdu.len() - 1] == 0x00
            {
                let uid = &rapdu[..rapdu.len() - 2];
                if !uid.is_empty() {
                    return Some(uid.to_vec());
                }
            }
        }
    }

    let read_p0 = [0xFF, 0xB0, 0x00, 0x00, 0x08];
    if let Ok(p0) = card.transmit(&read_p0, &mut rapdu_buf) {
        if p0.len() >= 10 && p0[8] == 0x90 && p0[9] == 0x00 {
            let uid = vec![p0[0], p0[1], p0[2], p0[4], p0[5], p0[6], p0[7]];
            return Some(uid);
        }
    }

    None
}

fn format_uid_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn format_uid_plain(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect()
}

fn format_uid_reverse_hex(bytes: &[u8]) -> String {
    bytes.iter().rev().map(|b| format!("{:02X}", b)).collect()
}

fn format_uid_decimal(bytes: &[u8]) -> String {
    if bytes.len() >= 4 {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let val = u32::from_le_bytes(arr);
        format!("{:010}", val)
    } else {
        "-".into()
    }
}

fn build_ndef_record(tnf: u8, rec_type: &[u8], payload: &[u8]) -> Vec<u8> {
    let is_short = payload.len() <= 255;
    let header = if is_short {
        0xD0 | (tnf & 0x07)
    } else {
        0xC0 | (tnf & 0x07)
    };

    let mut msg = Vec::with_capacity(6 + rec_type.len() + payload.len());
    msg.push(header);
    msg.push(rec_type.len() as u8);
    if is_short {
        msg.push(payload.len() as u8);
    } else {
        msg.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    }
    msg.extend_from_slice(rec_type);
    msg.extend_from_slice(payload);
    msg
}

fn build_ndef_uri_tlv(uri: &str) -> Result<Vec<u8>, String> {
    let (prefix_code, stripped) = if let Some(rest) = uri.strip_prefix("http://www.") {
        (0x01u8, rest)
    } else if let Some(rest) = uri.strip_prefix("https://www.") {
        (0x02u8, rest)
    } else if let Some(rest) = uri.strip_prefix("http://") {
        (0x03u8, rest)
    } else if let Some(rest) = uri.strip_prefix("https://") {
        (0x04u8, rest)
    } else if let Some(rest) = uri.strip_prefix("tel:") {
        (0x05u8, rest)
    } else if let Some(rest) = uri.strip_prefix("mailto:") {
        (0x06u8, rest)
    } else {
        (0x00u8, uri)
    };

    let mut payload = Vec::with_capacity(1 + stripped.len());
    payload.push(prefix_code);
    payload.extend_from_slice(stripped.as_bytes());

    let ndef_msg = build_ndef_record(0x01, b"U", &payload);
    wrap_ndef_tlv(&ndef_msg)
}

fn build_ndef_text_tlv(text: &str) -> Result<Vec<u8>, String> {
    let mut payload = Vec::with_capacity(3 + text.len());
    payload.push(0x02);
    payload.extend_from_slice(b"id");
    payload.extend_from_slice(text.as_bytes());

    let ndef_msg = build_ndef_record(0x01, b"T", &payload);
    wrap_ndef_tlv(&ndef_msg)
}

fn build_ndef_vcard_tlv(vcard: &str) -> Result<Vec<u8>, String> {
    let ndef_msg = build_ndef_record(0x02, b"text/vcard", vcard.as_bytes());
    wrap_ndef_tlv(&ndef_msg)
}

fn build_ndef_aar_tlv(package_name: &str) -> Result<Vec<u8>, String> {
    let ndef_msg = build_ndef_record(0x04, b"android.com:pkg", package_name.trim().as_bytes());
    wrap_ndef_tlv(&ndef_msg)
}

fn build_ndef_wifi_tlv(ssid: &str, password: &str, is_open: bool) -> Result<Vec<u8>, String> {
    let ssid_bytes = ssid.trim().as_bytes();
    let pass_bytes = password.trim().as_bytes();
    if ssid_bytes.is_empty() {
        return Err("Nama SSID Wi-Fi tidak boleh kosong.".into());
    }

    let mut cred = Vec::with_capacity(48 + ssid_bytes.len() + pass_bytes.len());
    cred.extend_from_slice(&[0x10, 0x26, 0x00, 0x01, 0x01]);
    cred.extend_from_slice(&[0x10, 0x45]);
    cred.extend_from_slice(&(ssid_bytes.len() as u16).to_be_bytes());
    cred.extend_from_slice(ssid_bytes);

    if is_open || pass_bytes.is_empty() {
        cred.extend_from_slice(&[0x10, 0x03, 0x00, 0x02, 0x00, 0x01]);
        cred.extend_from_slice(&[0x10, 0x0F, 0x00, 0x02, 0x00, 0x01]);
    } else {
        cred.extend_from_slice(&[0x10, 0x03, 0x00, 0x02, 0x00, 0x22]);
        cred.extend_from_slice(&[0x10, 0x0F, 0x00, 0x02, 0x00, 0x0C]);
        cred.extend_from_slice(&[0x10, 0x27]);
        cred.extend_from_slice(&(pass_bytes.len() as u16).to_be_bytes());
        cred.extend_from_slice(pass_bytes);
    }

    cred.extend_from_slice(&[0x10, 0x20, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);

    let mut outer = Vec::with_capacity(4 + cred.len());
    outer.extend_from_slice(&[0x10, 0x0E]);
    outer.extend_from_slice(&(cred.len() as u16).to_be_bytes());
    outer.extend_from_slice(&cred);

    let ndef_msg = build_ndef_record(0x02, b"application/vnd.wfa.wsc", &outer);
    wrap_ndef_tlv(&ndef_msg)
}

fn wrap_ndef_tlv(ndef_msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut tlv = Vec::with_capacity(ndef_msg.len() + 6);
    tlv.push(0x03);
    if ndef_msg.len() < 0xFF {
        tlv.push(ndef_msg.len() as u8);
    } else {
        tlv.push(0xFF);
        tlv.push(((ndef_msg.len() >> 8) & 0xFF) as u8);
        tlv.push((ndef_msg.len() & 0xFF) as u8);
    }
    tlv.extend_from_slice(ndef_msg);
    tlv.push(0xFE);

    while tlv.len() % 4 != 0 {
        tlv.push(0x00);
    }
    Ok(tlv)
}

fn write_and_verify_tlv(
    card: &Card,
    tlv_data: &[u8],
    max_pages: usize,
) -> Result<usize, String> {
    let total_pages = tlv_data.len() / 4;

    if total_pages > max_pages {
        return Err(format!(
            "Data butuh {} page ({} B), melebihi kapasitas kartu ({} B).",
            total_pages,
            tlv_data.len(),
            max_pages * 4
        ));
    }

    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    // Pastikan Capability Container (Page 3) sudah terformat NFC Forum Type 2 (0xE1)
    let read_cc = [0xFF, 0xB0, 0x00, 0x03, 0x04];
    if let Ok(cc_resp) = card.transmit(&read_cc, &mut rapdu_buf) {
        if cc_resp.len() >= 6
            && cc_resp[4] == 0x90
            && cc_resp[5] == 0x00
            && cc_resp[0] != 0xE1
        {
            let cc_size_byte = if max_pages <= 12 {
                0x06
            } else if max_pages <= 36 {
                0x12
            } else if max_pages <= 126 {
                0x3E
            } else {
                0x6D
            };
            let init_cc = [0xFF, 0xD6, 0x00, 0x03, 0x04, 0xE1, 0x10, cc_size_byte, 0x00];
            let _ = card.transmit(&init_cc, &mut rapdu_buf);
        }
    }

    for (i, chunk) in tlv_data.chunks(4).enumerate() {
        let page = 4u8 + (i as u8);
        let write_apdu = [
            0xFF, 0xD6, 0x00, page, 0x04, chunk[0], chunk[1], chunk[2], chunk[3],
        ];

        let resp = card
            .transmit(&write_apdu, &mut rapdu_buf)
            .map_err(|e| format!("Gagal tulis page {}: {:?}", page, e))?;

        if resp.len() < 2 || resp[resp.len() - 2] != 0x90 || resp[resp.len() - 1] != 0x00 {
            return Err(format!(
                "Penulisan ditolak di page {} (kartu terkunci OTP atau terproteksi password).",
                page
            ));
        }
    }

    // Bersihkan 1 page setelah terminator jika masih di dalam area user memory
    if total_pages < max_pages {
        let trail_page = 4u8 + (total_pages as u8);
        let clear_trail = [0xFF, 0xD6, 0x00, trail_page, 0x04, 0x00, 0x00, 0x00, 0x00];
        let _ = card.transmit(&clear_trail, &mut rapdu_buf);
    }

    for (i, expected_chunk) in tlv_data.chunks(4).enumerate() {
        let page = 4u8 + (i as u8);
        let read_apdu = [0xFF, 0xB0, 0x00, page, 0x04];

        let resp = card
            .transmit(&read_apdu, &mut rapdu_buf)
            .map_err(|e| format!("Gagal verifikasi page {}: {:?}", page, e))?;

        if resp.len() < 6 || resp[4] != 0x90 || resp[5] != 0x00 {
            return Err(format!("Verifikasi gagal di page {}.", page));
        }

        if &resp[..4] != expected_chunk {
            return Err(format!("Data tidak cocok di page {}.", page));
        }
    }

    Ok(total_pages)
}

fn mifare_classic_ndef_data_blocks(sector_count: usize) -> Vec<u8> {
    let mut blocks = Vec::new();
    for sec in 1..sector_count {
        if sec == 16 {
            continue; // Sector 16 adalah MAD2 directory pada MIFARE Classic 4K
        }
        let (first_block, num_data_blocks) = if sec < 32 {
            (sec * 4, 3usize)
        } else {
            (128 + (sec - 32) * 16, 15usize)
        };
        for off in 0..num_data_blocks {
            blocks.push((first_block + off) as u8);
        }
    }
    blocks
}

fn mifare_auth_sector_any_key(card: &Card, block_addr: u8, custom_keys: &[[u8; 6]]) -> bool {
    let extra_keys: [[u8; 6]; 4] = [
        [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7],
        [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5],
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    for k in extra_keys.iter().chain(custom_keys.iter()) {
        if pcsc_authenticate_block(card, block_addr, k, false)
            || pcsc_authenticate_block(card, block_addr, k, true)
        {
            return true;
        }
    }
    false
}

fn write_mifare_classic_ndef(
    card: &Card,
    tlv_data: &[u8],
    sector_count: usize,
    custom_keys: &[[u8; 6]],
) -> Result<usize, String> {
    let data_blocks = mifare_classic_ndef_data_blocks(sector_count);
    let max_bytes = data_blocks.len() * 16;
    if tlv_data.len() > max_bytes {
        return Err(format!(
            "Data butuh {} B, melebihi kapasitas NDEF MIFARE Classic ({} B).",
            tlv_data.len(),
            max_bytes
        ));
    }

    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];

    // Format Sector 0 MAD1 (Block 1 & 2) jika dapat diakses
    if mifare_auth_sector_any_key(card, 1, custom_keys) {
        let mut mad_b1 = [0x03u8, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1];
        // Hitung CRC8 sederhana untuk byte 1..16 MAD1
        let mut crc: u8 = 0xC7;
        for &b in &mad_b1[1..16] {
            crc ^= b;
            for _ in 0..8 {
                if (crc & 0x80) != 0 {
                    crc = (crc << 1) ^ 0x1D;
                } else {
                    crc <<= 1;
                }
            }
        }
        mad_b1[0] = crc;
        let mad_b2 = [0x03u8, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1, 0x03, 0xE1];

        let mut apdu1 = vec![0xFF, 0xD6, 0x00, 0x01, 0x10];
        apdu1.extend_from_slice(&mad_b1);
        let _ = card.transmit(&apdu1, &mut rapdu_buf);

        let mut apdu2 = vec![0xFF, 0xD6, 0x00, 0x02, 0x10];
        apdu2.extend_from_slice(&mad_b2);
        let _ = card.transmit(&apdu2, &mut rapdu_buf);
    }

    let mut blocks_written = 0usize;
    for (idx, chunk) in tlv_data.chunks(16).enumerate() {
        let blk = data_blocks[idx];
        if !mifare_auth_sector_any_key(card, blk, custom_keys) {
            return Err(format!("Gagal autentikasi MIFARE Classic pada Block {}.", blk));
        }
        let mut block16 = [0u8; 16];
        block16[..chunk.len()].copy_from_slice(chunk);

        let mut apdu = vec![0xFF, 0xD6, 0x00, blk, 0x10];
        apdu.extend_from_slice(&block16);
        let resp = card
            .transmit(&apdu, &mut rapdu_buf)
            .map_err(|e| format!("Gagal tulis Block {}: {:?}", blk, e))?;
        if resp.len() < 2 || resp[resp.len() - 2] != 0x90 {
            return Err(format!("Kartu menolak penulisan Block {}.", blk));
        }
        blocks_written += 1;
    }

    Ok(blocks_written)
}

fn inspect_mifare_classic_ndef(
    card: &Card,
    sector_count: usize,
    custom_keys: &[[u8; 6]],
) -> (String, Option<Vec<u8>>, Vec<String>) {
    let data_blocks = mifare_classic_ndef_data_blocks(sector_count);
    let mut raw_user = Vec::new();
    let mut mem_lines = Vec::new();

    for &blk in &data_blocks {
        if !mifare_auth_sector_any_key(card, blk, custom_keys) {
            break;
        }
        let Some(bytes) = pcsc_read_block_16(card, blk) else {
            break;
        };
        mem_lines.push(format!(
            "B{:03} [DATA]: {}  | {}",
            blk,
            format_hex_spaced(&bytes),
            format_ascii_clean(&bytes)
        ));
        raw_user.extend_from_slice(&bytes);
        if raw_user.first() == Some(&0x03) && bytes.contains(&0xFE) {
            break;
        }
        if blk == 4 && bytes[0] == 0xFE {
            break;
        }
    }

    if raw_user.is_empty() {
        return ("Gagal membaca data NDEF MIFARE Classic.".into(), None, mem_lines);
    }

    let mut i = 0usize;
    while i < raw_user.len() {
        match raw_user[i] {
            0x00 => i += 1,
            0xFE => return ("Kartu MIFARE Classic Kosong (Belum ada NDEF)".into(), None, mem_lines),
            0x03 => {
                if i + 1 >= raw_user.len() {
                    break;
                }
                let (msg_len, msg_start) = if raw_user[i + 1] == 0xFF {
                    if i + 3 >= raw_user.len() {
                        break;
                    }
                    let l = u16::from_be_bytes([raw_user[i + 2], raw_user[i + 3]]) as usize;
                    (l, i + 4)
                } else {
                    (raw_user[i + 1] as usize, i + 2)
                };

                if msg_len == 0 {
                    return ("Kartu MIFARE Classic Kosong (NDEF 0 Byte)".into(), None, mem_lines);
                }
                if msg_start + msg_len > raw_user.len() {
                    return (
                        "Data NDEF MIFARE Classic melebihi jangkauan baca.".into(),
                        None,
                        mem_lines,
                    );
                }

                let msg_slice = raw_user[msg_start..msg_start + msg_len].to_vec();
                let parsed = parse_ndef_record(&msg_slice);
                return (parsed, Some(msg_slice), mem_lines);
            }
            _ => break,
        }
    }

    ("Kartu MIFARE Classic Kosong / Non-NDEF".into(), None, mem_lines)
}

fn erase_mifare_classic_ndef(
    card: &Card,
    sector_count: usize,
    custom_keys: &[[u8; 6]],
) -> Result<usize, String> {
    let data_blocks = mifare_classic_ndef_data_blocks(sector_count);
    let mut rapdu_buf = [0; MAX_BUFFER_SIZE];
    let mut cleared = 0usize;

    for (idx, &blk) in data_blocks.iter().enumerate() {
        if !mifare_auth_sector_any_key(card, blk, custom_keys) {
            if idx == 0 {
                return Err("Gagal autentikasi MIFARE Classic Block 4.".into());
            }
            break;
        }
        let mut block16 = [0u8; 16];
        if idx == 0 {
            block16[0] = 0x03;
            block16[1] = 0x00;
            block16[2] = 0xFE;
        }
        let mut apdu = vec![0xFF, 0xD6, 0x00, blk, 0x10];
        apdu.extend_from_slice(&block16);
        if let Ok(resp) = card.transmit(&apdu, &mut rapdu_buf) {
            if resp.len() >= 2 && resp[resp.len() - 2] == 0x90 {
                cleared += 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }

    Ok(cleared)
}

fn count_unquoted_delimiter(line: &str, delim: char) -> usize {
    let mut in_quotes = false;
    let mut count = 0;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == delim && !in_quotes {
            count += 1;
        }
    }
    count
}

fn detect_csv_delimiter(path: &Path) -> u8 {
    if let Ok(raw_bytes) = fs::read(path) {
        let content = String::from_utf8_lossy(&raw_bytes);
        let cleaned = content.trim_start_matches('\u{feff}');
        let mut semi_total = 0usize;
        let mut comma_total = 0usize;
        let mut tab_total = 0usize;
        let mut sampled = 0usize;

        for line in cleaned.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            semi_total += count_unquoted_delimiter(trimmed, ';');
            comma_total += count_unquoted_delimiter(trimmed, ',');
            tab_total += count_unquoted_delimiter(trimmed, '\t');
            sampled += 1;
            if sampled >= 5 {
                break;
            }
        }

        if semi_total > 0 && semi_total >= comma_total {
            return b';';
        }
        if tab_total > 0 && comma_total == 0 && semi_total == 0 {
            return b'\t';
        }
    }
    b','
}

fn load_items_from_path(path: &Path) -> Result<Vec<QueueItem>, String> {
    let delimiter = detect_csv_delimiter(path);
    let raw_bytes = fs::read(path).map_err(|e| e.to_string())?;
    let text_utf8 = String::from_utf8_lossy(&raw_bytes);
    let stripped_bom = text_utf8.trim_start_matches('\u{feff}');

    let mut rdr = ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .trim(Trim::All)
        .from_reader(stripped_bom.as_bytes());

    let mut items = Vec::new();
    for (idx, result) in rdr.records().enumerate() {
        let record = result.map_err(|e| format!("Baris {} rusak: {}", idx + 1, e))?;
        let val = record
            .get(0)
            .unwrap_or("")
            .trim()
            .trim_start_matches('\u{feff}');
        let label = record.get(1).unwrap_or("").trim().to_string();
        let col_type = record.get(2).unwrap_or("").trim().to_ascii_lowercase();

        if val.is_empty() {
            continue;
        }
        if idx == 0
            && (val.eq_ignore_ascii_case("url")
                || val.eq_ignore_ascii_case("link")
                || val.eq_ignore_ascii_case("data")
                || val.eq_ignore_ascii_case("payload")
                || val.eq_ignore_ascii_case("isi")
                || val.eq_ignore_ascii_case("konten")
                || val.eq_ignore_ascii_case("content")
                || val.eq_ignore_ascii_case("record"))
        {
            continue;
        }

        if let Some(text_body) = val.strip_prefix("text:") {
            items.push(QueueItem {
                label,
                payload: text_body.trim().to_string(),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::PlainText,
                raw_ndef_msg: None,
                done: false,
            });
        } else if col_type == "text" || col_type == "teks" {
            items.push(QueueItem {
                label,
                payload: val.to_string(),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::PlainText,
                raw_ndef_msg: None,
                done: false,
            });
        } else if let Some(wifi_body) = val.strip_prefix("wifi:") {
            let mut parts = wifi_body.splitn(2, '|');
            let ssid = parts.next().unwrap_or("").trim().to_string();
            let pass = parts.next().unwrap_or("").trim().to_string();
            let is_open = pass.is_empty();
            items.push(QueueItem {
                label,
                payload: format!("Wi-Fi: {}", ssid),
                secondary: pass,
                is_open_wifi: is_open,
                kind: RecordKind::WiFi,
                raw_ndef_msg: None,
                done: false,
            });
        } else if col_type == "wifi" {
            let mut parts = val.splitn(2, '|');
            let ssid = parts.next().unwrap_or("").trim().to_string();
            let pass = parts.next().unwrap_or("").trim().to_string();
            let is_open = pass.is_empty();
            items.push(QueueItem {
                label,
                payload: format!("Wi-Fi: {}", ssid),
                secondary: pass,
                is_open_wifi: is_open,
                kind: RecordKind::WiFi,
                raw_ndef_msg: None,
                done: false,
            });
        } else if let Some(vcard_body) = val.strip_prefix("vcard:") {
            let parts: Vec<&str> = vcard_body.split('|').collect();
            let name = parts.first().copied().unwrap_or("").trim();
            if !name.is_empty() {
                let org = parts.get(1).copied().unwrap_or("");
                let addr = parts.get(2).copied().unwrap_or("");
                let tel = parts.get(3).copied().unwrap_or("");
                let email = parts.get(4).copied().unwrap_or("");
                let web = parts.get(5).copied().unwrap_or("");
                let vcard_str = format_vcard_payload(name, org, addr, tel, email, web);
                items.push(QueueItem {
                    label: if label.is_empty() {
                        name.to_string()
                    } else {
                        label
                    },
                    payload: vcard_str,
                    secondary: String::new(),
                    is_open_wifi: false,
                    kind: RecordKind::VCard,
                    raw_ndef_msg: None,
                    done: false,
                });
            }
        } else if col_type == "vcard" {
            let parts: Vec<&str> = val.split('|').collect();
            let name = parts.first().copied().unwrap_or("").trim();
            if !name.is_empty() {
                let org = parts.get(1).copied().unwrap_or("");
                let addr = parts.get(2).copied().unwrap_or("");
                let tel = parts.get(3).copied().unwrap_or("");
                let email = parts.get(4).copied().unwrap_or("");
                let web = parts.get(5).copied().unwrap_or("");
                let vcard_str = format_vcard_payload(name, org, addr, tel, email, web);
                items.push(QueueItem {
                    label: if label.is_empty() {
                        name.to_string()
                    } else {
                        label
                    },
                    payload: vcard_str,
                    secondary: String::new(),
                    is_open_wifi: false,
                    kind: RecordKind::VCard,
                    raw_ndef_msg: None,
                    done: false,
                });
            }
        } else if let Some(pkg_body) = val.strip_prefix("app:") {
            items.push(QueueItem {
                label,
                payload: format!("App: {}", pkg_body.trim()),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::AndroidApp,
                raw_ndef_msg: None,
                done: false,
            });
        } else if col_type == "app" {
            items.push(QueueItem {
                label,
                payload: format!("App: {}", val),
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::AndroidApp,
                raw_ndef_msg: None,
                done: false,
            });
        } else {
            let normalized = if val.starts_with("http://")
                || val.starts_with("https://")
                || val.starts_with("tel:")
                || val.starts_with("mailto:")
                || val.starts_with("geo:")
            {
                val.to_string()
            } else {
                format!("https://{}", val)
            };

            items.push(QueueItem {
                label,
                payload: normalized,
                secondary: String::new(),
                is_open_wifi: false,
                kind: RecordKind::Uri,
                raw_ndef_msg: None,
                done: false,
            });
        }
    }

    Ok(items)
}

fn regional_csv_delimiter(lang: AppLang) -> u8 {
    match lang {
        AppLang::Id => b';',
        AppLang::En => b',',
    }
}

fn create_utf8_bom_csv_writer(path: &PathBuf, delimiter: u8) -> Result<csv::Writer<fs::File>, String> {
    use std::io::Write;
    let mut file = fs::File::create(path).map_err(|e| e.to_string())?;
    // Tulis UTF-8 BOM agar Excel lintas regional (Indonesia/EU/US) membuka karakter UTF-8 secara presisi
    file.write_all(&[0xEF, 0xBB, 0xBF])
        .map_err(|e| e.to_string())?;
    Ok(WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(file))
}

fn save_sample_csv(path: &PathBuf, _lang: AppLang) -> Result<(), String> {
    // Gunakan pemisah koma standar (',') agar langsung terpisah rapi ke Kolom A & B di Excel
    let mut wtr = create_utf8_bom_csv_writer(path, b',')?;
    wtr.write_record(["Data", "Label_Kartu"])
        .map_err(|e| e.to_string())?;
    let rows = [
        ("https://tokoanda.com/meja-01", "Meja 01"),
        ("https://tokoanda.com/cek?uid={UID}", "Dynamic UID"),
        ("wifi:WifiTamu|kopi1234", "Standee Wi-Fi"),
        (
            "vcard:Budi Santoso|Studio Kreatif|Jakarta|08123456789|halo@contohdomain.com|https://contohdomain.com",
            "Kartu Nama",
        ),
        ("text:KARTU-INVENTARIS-001", "Aset 01"),
    ];
    for (data, label) in rows {
        wtr.write_record([data, label]).map_err(|e| e.to_string())?;
    }
    wtr.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn save_queue_to_csv(path: &PathBuf, queue: &[QueueItem], lang: AppLang) -> Result<(), String> {
    let delim = regional_csv_delimiter(lang);
    let mut wtr = create_utf8_bom_csv_writer(path, delim)?;
    wtr.write_record(["Data", "Label_Kartu"])
        .map_err(|e| e.to_string())?;
    for item in queue {
        let raw_col = match item.kind {
            RecordKind::PlainText => format!("text:{}", item.payload),
            RecordKind::WiFi => {
                let ssid = item.payload.strip_prefix("Wi-Fi: ").unwrap_or(&item.payload);
                format!("wifi:{}|{}", ssid, item.secondary)
            }
            RecordKind::VCard => {
                let mut fn_v = "";
                let mut org_v = "";
                let mut adr_v = String::new();
                let mut tel_v = "";
                let mut email_v = "";
                let mut url_v = "";
                for line in item.payload.lines() {
                    if let Some(v) = line.strip_prefix("FN:") {
                        fn_v = v.trim();
                    } else if let Some(v) = line.strip_prefix("ORG:") {
                        org_v = v.trim();
                    } else if let Some(v) = line.strip_prefix("ADR:") {
                        adr_v = v.trim_matches(';').replace(';', ", ");
                    } else if let Some(v) = line.strip_prefix("TEL:") {
                        tel_v = v.trim();
                    } else if let Some(v) = line.strip_prefix("EMAIL:") {
                        email_v = v.trim();
                    } else if let Some(v) = line.strip_prefix("URL:") {
                        url_v = v.trim();
                    }
                }
                format!(
                    "vcard:{}|{}|{}|{}|{}|{}",
                    fn_v, org_v, adr_v, tel_v, email_v, url_v
                )
            }
            RecordKind::AndroidApp => {
                let pkg = item.payload.strip_prefix("App: ").unwrap_or(&item.payload);
                format!("app:{}", pkg)
            }
            _ => item.payload.clone(),
        };
        wtr.write_record([&raw_col, &item.label])
            .map_err(|e| e.to_string())?;
    }
    wtr.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn append_auto_log(path: &str, entry: &LogEntry) -> Result<(), String> {
    let file_exists = Path::new(path).exists();
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;

    let mut wtr = WriterBuilder::new().has_headers(false).from_writer(file);
    if !file_exists {
        wtr.write_record([
            "Waktu",
            "UID_Hex",
            "UID_Decimal",
            "Label",
            "Data_URL",
            "Status",
        ])
        .map_err(|e| e.to_string())?;
    }
    wtr.write_record([
        &entry.waktu,
        &entry.uid_hex,
        &entry.uid_dec,
        &entry.label,
        &entry.data,
        &entry.status,
    ])
    .map_err(|e| e.to_string())?;
    wtr.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn export_logs_to_path(path: &PathBuf, logs: &[LogEntry], lang: AppLang) -> Result<(), String> {
    let delim = regional_csv_delimiter(lang);
    let mut wtr = create_utf8_bom_csv_writer(path, delim)?;
    wtr.write_record([
        "Waktu",
        "UID_Hex",
        "UID_Decimal",
        "Label",
        "Data_URL",
        "Status",
    ])
    .map_err(|e| e.to_string())?;
    for entry in logs {
        wtr.write_record([
            &entry.waktu,
            &entry.uid_hex,
            &entry.uid_dec,
            &entry.label,
            &entry.data,
            &entry.status,
        ])
        .map_err(|e| e.to_string())?;
    }
    wtr.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md5_first_4_bytes_nfc_tools() {
        assert_eq!(md5_first_4_bytes("12345678"), [0x25, 0xD5, 0x5A, 0xD2]);
        assert_eq!(md5_first_4_bytes("1234"), [0x81, 0xDC, 0x9B, 0xDB]);
    }

    #[test]
    fn test_parse_ntag_pwd_4bytes_and_hex_prefix() {
        assert_eq!(parse_ntag_pwd_4bytes("12345678").unwrap(), [0x25, 0xD5, 0x5A, 0xD2]);
        assert_eq!(parse_ntag_pwd_4bytes("hex:25D55AD2").unwrap(), [0x25, 0xD5, 0x5A, 0xD2]);
        assert_eq!(parse_ntag_pwd_4bytes("HEX:a1b2c3d4").unwrap(), [0xA1, 0xB2, 0xC3, 0xD4]);
        assert!(parse_ntag_pwd_4bytes("hex:1234").is_err());
        assert!(parse_ntag_pwd_4bytes("   ").is_err());
    }

    #[test]
    fn test_build_pwd_candidates_priorities() {
        let c8 = build_pwd_candidates("12345678");
        assert_eq!(c8.len(), 2);
        assert_eq!(c8[0], ([0x25, 0xD5, 0x5A, 0xD2], "MD5 NFC Tools"));
        assert_eq!(c8[1], ([0x12, 0x34, 0x56, 0x78], "8-digit Hex (kompatibilitas)"));

        let c4 = build_pwd_candidates("1234");
        assert_eq!(c4.len(), 2);
        assert_eq!(c4[0], ([0x81, 0xDC, 0x9B, 0xDB], "MD5 NFC Tools"));
        assert_eq!(c4[1], ([0x31, 0x32, 0x33, 0x34], "4-karakter ASCII (kompatibilitas)"));

        let c_hex = build_pwd_candidates("hex:25D55AD2");
        assert_eq!(c_hex, vec![([0x25, 0xD5, 0x5A, 0xD2], "Manual Hex (hex:)")]);
    }

    #[test]
    fn test_count_unquoted_delimiter_cross_regional() {
        let semi_line = r#""https://toko.com/a,b";Label 01"#;
        assert_eq!(count_unquoted_delimiter(semi_line, ';'), 1);
        assert_eq!(count_unquoted_delimiter(semi_line, ','), 0);

        let comma_line = r#""https://toko.com/a;b",Label 01"#;
        assert_eq!(count_unquoted_delimiter(comma_line, ','), 1);
        assert_eq!(count_unquoted_delimiter(comma_line, ';'), 0);
    }
}
