#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub mod win_device;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "macos")]
pub mod delegate;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "linux")]
pub mod gtk_sudo;

#[cfg(target_os = "android")]
pub mod android_log;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use base::message_proto::CursorData;
#[cfg(all(
    not(all(target_os = "windows", not(target_pointer_width = "64"))),
    not(any(target_os = "android", target_os = "ios"))
))]
use hbb_common::sysinfo::System;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use hbb_common::sysinfo::Pid;
use hbb_common::ResultType;
use std::sync::{Arc, Mutex};

// Restrict names because installers interpolate them into privileged scripts and paths.
#[cfg(any(windows, target_os = "macos"))]
fn validate_install_app_name(app_name: &str) -> ResultType<()> {
    let mut bytes = app_name.bytes();
    let Some(first) = bytes.next() else {
        hbb_common::bail!("Application name must not be empty.");
    };
    // Keep leading hyphens valid on Windows for existing custom clients. macOS
    // rejects them because pgrep interprets a leading hyphen as an option.
    let valid_first =
        first.is_ascii_alphanumeric() || first == b'_' || (cfg!(windows) && first == b'-');
    if !valid_first
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        let valid_prefix = if cfg!(windows) {
            "a letter, number, underscore, or hyphen"
        } else {
            "a letter, number, or underscore"
        };
        hbb_common::bail!(
            "Application name must start with {valid_prefix} and contain only letters, numbers, hyphens, and underscores."
        );
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "android", target_os = "ios")))]
pub const SERVICE_INTERVAL: u64 = 300;
pub const WINDOWS_LAN_EXE_NAME: &str = "rustdesk-lan.exe";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WindowsServiceStatus {
    pub supported: bool,
    pub installed: bool,
    pub running: bool,
    pub is_system_session: bool,
    pub sas_enabled: bool,
    pub is_app_installed: bool,
    pub matches_current_exe: bool,
    pub service_name: String,
    pub service_exe: String,
    pub error: String,
}

impl WindowsServiceStatus {
    pub fn unsupported() -> Self {
        Self {
            supported: false,
            installed: false,
            running: false,
            is_system_session: false,
            sas_enabled: false,
            is_app_installed: false,
            matches_current_exe: false,
            service_name: crate::get_app_name(),
            service_exe: String::new(),
            error: String::new(),
        }
    }
}

pub fn get_windows_service_status() -> WindowsServiceStatus {
    #[cfg(windows)]
    {
        windows::query_windows_service_status()
    }
    #[cfg(not(windows))]
    {
        WindowsServiceStatus::unsupported()
    }
}

pub fn get_windows_service_status_json() -> String {
    serde_json::to_string(&get_windows_service_status()).unwrap_or_else(|_| "{}".to_owned())
}

pub fn install_current_exe_service() -> ResultType<()> {
    #[cfg(windows)]
    {
        windows::install_current_exe_service_impl()
    }
    #[cfg(not(windows))]
    {
        hbb_common::bail!("Windows system service management is only supported on Windows")
    }
}

pub fn uninstall_current_exe_service() -> ResultType<()> {
    #[cfg(windows)]
    {
        windows::uninstall_current_exe_service_impl()
    }
    #[cfg(not(windows))]
    {
        hbb_common::bail!("Windows system service management is only supported on Windows")
    }
}

#[allow(dead_code)]
pub(crate) fn extract_windows_service_exe_path(bin_path: &str) -> String {
    let trimmed = bin_path.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].trim().to_owned();
        }
        return rest.trim().to_owned();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned()
}

#[allow(dead_code)]
pub(crate) fn normalize_windows_path_for_compare(path: &str) -> String {
    let mut normalized = path.trim().replace('/', "\\");
    if let Some(stripped) = normalized.strip_prefix(r"\\?\") {
        normalized = stripped.to_owned();
    }
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized.to_ascii_lowercase()
}

#[allow(dead_code)]
pub(crate) fn windows_exe_file_name_from_path(exe_path: &str, fallback_app_name: &str) -> String {
    let trimmed = exe_path.trim().trim_matches('"');
    if let Some(name) = trimmed
        .rsplit(|c| c == '\\' || c == '/')
        .next()
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    if fallback_app_name.eq_ignore_ascii_case(crate::common::LAN_APP_NAME) {
        WINDOWS_LAN_EXE_NAME.to_owned()
    } else {
        format!("{fallback_app_name}.exe")
    }
}

#[allow(dead_code)]
pub(crate) fn resolve_windows_installed_exe_in_dir<F>(
    dir: &str,
    app_name: &str,
    mut exists: F,
) -> String
where
    F: FnMut(&str) -> bool,
{
    let dir = dir.trim_end_matches(['\\', '/']);
    let app_exe = format!("{dir}\\{app_name}.exe");
    if app_name.eq_ignore_ascii_case(crate::common::LAN_APP_NAME) {
        let lan_exe = format!("{dir}\\{WINDOWS_LAN_EXE_NAME}");
        if exists(&lan_exe) {
            return lan_exe;
        }
        if exists(&app_exe) {
            return app_exe;
        }
        return lan_exe;
    }
    app_exe
}

#[allow(dead_code)]
pub(crate) fn normalize_windows_portable_dir_for_cli(dir: &str) -> Option<String> {
    let trimmed = dir.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.trim_end_matches(['\\', '/']);
    if stripped.is_empty() {
        return None;
    }
    // Preserve drive roots such as `E:\` as `E:/` so a trailing backslash never
    // escapes the closing quote in Windows CommandLineToArgvW / sc.exe parsing.
    if stripped.len() == 2 && stripped.as_bytes()[1] == b':' {
        Some(format!("{stripped}/"))
    } else {
        Some(stripped.to_owned())
    }
}

#[allow(dead_code)]
pub(crate) fn build_windows_server_command(exe: &str, portable_dir: Option<&str>) -> String {
    if let Some(dir) = portable_dir.and_then(normalize_windows_portable_dir_for_cli) {
        format!(
            "\"{exe}\" --server \"{}{dir}\"",
            crate::common::PORTABLE_DIR_ARG_PREFIX
        )
    } else {
        format!("\"{exe}\" --server")
    }
}

#[allow(dead_code)]
pub(crate) fn build_windows_service_sc_binpath(exe: &str, portable_dir: Option<&str>) -> String {
    if let Some(dir) = portable_dir.and_then(normalize_windows_portable_dir_for_cli) {
        format!(
            "\\\"{exe}\\\" --service \\\"{}{dir}\\\"",
            crate::common::PORTABLE_DIR_ARG_PREFIX
        )
    } else {
        format!("\\\"{exe}\\\" --service")
    }
}

lazy_static::lazy_static! {
    static ref INSTALLING_SERVICE: Arc<Mutex<bool>>= Default::default();
}

pub fn installing_service() -> bool {
    INSTALLING_SERVICE.lock().unwrap().clone()
}

pub fn is_xfce() -> bool {
    #[cfg(target_os = "linux")]
    {
        return std::env::var_os("XDG_CURRENT_DESKTOP") == Some(std::ffi::OsString::from("XFCE"));
    }
    #[cfg(not(target_os = "linux"))]
    {
        return false;
    }
}

pub fn breakdown_callback() {
    #[cfg(target_os = "linux")]
    crate::input_service::clear_remapped_keycode();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::input_service::release_device_modifiers();
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn change_resolution(name: &str, width: usize, height: usize) -> ResultType<()> {
    let cur_resolution = current_resolution(name)?;
    // For MacOS
    // to-do: Make sure the following comparison works.
    // For Linux
    // Just run "xrandr", dpi may not be taken into consideration.
    // For Windows
    // dmPelsWidth and dmPelsHeight is the same to width and height
    // Because this process is running in dpi awareness mode.
    if cur_resolution.width as usize == width && cur_resolution.height as usize == height {
        return Ok(());
    }
    hbb_common::log::warn!("Change resolution of '{}' to ({},{})", name, width, height);
    change_resolution_directly(name, width, height)
}

// Android
#[cfg(target_os = "android")]
pub fn get_active_username() -> String {
    "android".into()
}

#[cfg(target_os = "android")]
pub const PA_SAMPLE_RATE: u32 = 48000;

#[cfg(target_os = "android")]
#[derive(Default)]
pub struct WakeLock(Option<android_wakelock::WakeLock>);

#[cfg(target_os = "android")]
impl WakeLock {
    pub fn new(tag: &str) -> Self {
        let tag = format!("{}:{tag}", crate::get_app_name());
        match android_wakelock::partial(tag) {
            Ok(lock) => Self(Some(lock)),
            Err(e) => {
                hbb_common::log::error!("Failed to get wakelock: {e:?}");
                Self::default()
            }
        }
    }
}

#[cfg(not(target_os = "ios"))]
pub fn get_wakelock(_display: bool) -> WakeLock {
    hbb_common::log::info!("new wakelock, require display on: {_display}");
    #[cfg(target_os = "android")]
    return crate::platform::WakeLock::new("server");
    // display: keep screen on
    // idle: keep cpu on
    // sleep: prevent system from sleeping, even manually
    #[cfg(not(target_os = "android"))]
    return crate::platform::WakeLock::new(_display, true, false);
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(crate) struct InstallingService; // please use a constructor

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl InstallingService {
    #[cfg(target_os = "linux")]
    pub fn new() -> Self {
        *INSTALLING_SERVICE.lock().unwrap() = true;
        Self
    }

    #[cfg(windows)]
    pub fn try_new() -> Option<Self> {
        let mut installing = INSTALLING_SERVICE.lock().unwrap();
        if *installing {
            return None;
        }
        *installing = true;
        Some(Self)
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl Drop for InstallingService {
    fn drop(&mut self) {
        *INSTALLING_SERVICE.lock().unwrap() = false;
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[inline]
pub fn is_prelogin() -> bool {
    false
}

// Note: This method is inefficient on Windows. It will get all the processes.
// It should only be called when performance is not critical.
// If we wanted to get the command line ourselves, there would be a lot of new code.
#[allow(dead_code)]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn get_pids_of_process_with_args<S1: AsRef<str>, S2: AsRef<str>>(
    name: S1,
    args: &[S2],
) -> Vec<Pid> {
    // This function does not work when the process is 32-bit and the OS is 64-bit Windows,
    // `process.cmd()` always returns [] in this case.
    // So we use `windows::get_pids_with_args_by_wmic()` instead.
    #[cfg(all(target_os = "windows", not(target_pointer_width = "64")))]
    {
        return windows::get_pids_with_args_by_wmic(name, args);
    }
    #[cfg(not(all(target_os = "windows", not(target_pointer_width = "64"))))]
    {
        let name = name.as_ref().to_lowercase();
        let system = System::new_all();
        system
            .processes()
            .iter()
            .filter(|(_, process)| {
                process.name().to_lowercase() == name
                    && process.cmd().len() == args.len() + 1
                    && args.iter().enumerate().all(|(i, arg)| {
                        process.cmd()[i + 1].to_lowercase() == arg.as_ref().to_lowercase()
                    })
            })
            .map(|(&pid, _)| pid)
            .collect()
    }
}

// Note: This method is inefficient on Windows. It will get all the processes.
// It should only be called when performance is not critical.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_pids_of_process_with_first_arg<S1: AsRef<str>, S2: AsRef<str>>(
    name: S1,
    arg: S2,
) -> Vec<Pid> {
    // This function does not work when the process is 32-bit and the OS is 64-bit Windows,
    // `process.cmd()` always returns [] in this case.
    // So we use `windows::get_pids_with_first_arg_by_wmic()` instead.
    #[cfg(all(target_os = "windows", not(target_pointer_width = "64")))]
    {
        return windows::get_pids_with_first_arg_by_wmic(name, arg);
    }
    #[cfg(not(all(target_os = "windows", not(target_pointer_width = "64"))))]
    {
        let name = name.as_ref().to_lowercase();
        let system = System::new_all();
        system
            .processes()
            .iter()
            .filter(|(_, process)| {
                process.name().to_lowercase() == name
                    && process.cmd().len() >= 2
                    && process.cmd()[1].to_lowercase() == arg.as_ref().to_lowercase()
            })
            .map(|(&pid, _)| pid)
            .collect()
    }
}

#[cfg(test)]
mod windows_service_helper_tests {
    use super::*;

    #[test]
    fn extract_windows_service_exe_handles_quoted_and_unquoted_binpaths() {
        assert_eq!(
            extract_windows_service_exe_path(
                r#""C:\Program Files\RustDeskLAN\rustdesk-lan.exe" --service"#
            ),
            r"C:\Program Files\RustDeskLAN\rustdesk-lan.exe"
        );
        assert_eq!(
            extract_windows_service_exe_path(
                r#""E:\My Tools\rustdesk-lan.exe" --service "--portable-dir=E:\My Tools""#
            ),
            r"E:\My Tools\rustdesk-lan.exe"
        );
        assert_eq!(
            extract_windows_service_exe_path(r"C:\Tools\rustdesk-lan.exe --service"),
            r"C:\Tools\rustdesk-lan.exe"
        );
    }

    #[test]
    fn resolve_windows_installed_exe_prefers_rustdesk_lan_exe_with_fallback() {
        // Default for RustDeskLAN is rustdesk-lan.exe even before files exist.
        assert_eq!(
            resolve_windows_installed_exe_in_dir(
                r"C:\Program Files\RustDeskLAN",
                "RustDeskLAN",
                |_| false
            ),
            r"C:\Program Files\RustDeskLAN\rustdesk-lan.exe"
        );
        // Falls back to RustDeskLAN.exe if only legacy name exists.
        assert_eq!(
            resolve_windows_installed_exe_in_dir(
                r"C:\Program Files\RustDeskLAN",
                "RustDeskLAN",
                |p| p.ends_with("RustDeskLAN.exe")
            ),
            r"C:\Program Files\RustDeskLAN\RustDeskLAN.exe"
        );
        // Official RustDesk stays RustDesk.exe.
        assert_eq!(
            resolve_windows_installed_exe_in_dir(
                r"C:\Program Files\RustDesk",
                "RustDesk",
                |_| false
            ),
            r"C:\Program Files\RustDesk\RustDesk.exe"
        );
    }

    #[test]
    fn windows_command_builders_quote_portable_dir_safely() {
        assert_eq!(
            build_windows_server_command(r"C:\Program Files\RustDeskLAN\rustdesk-lan.exe", None),
            r#""C:\Program Files\RustDeskLAN\rustdesk-lan.exe" --server"#
        );
        assert_eq!(
            build_windows_server_command(
                r"C:\Users\me\AppData\Local\rustdesk-lan\rustdesk-lan.exe",
                Some(r"E:\USB Tools\rustdesk-lan\")
            ),
            r#""C:\Users\me\AppData\Local\rustdesk-lan\rustdesk-lan.exe" --server "--portable-dir=E:\USB Tools\rustdesk-lan""#
        );
        // Drive root avoids trailing backslash before closing quote.
        assert_eq!(
            build_windows_service_sc_binpath(
                r"C:\Users\me\AppData\Local\rustdesk-lan\rustdesk-lan.exe",
                Some(r"E:\")
            ),
            r#"\"C:\Users\me\AppData\Local\rustdesk-lan\rustdesk-lan.exe\" --service \"--portable-dir=E:/\""#
        );
        assert_eq!(
            windows_exe_file_name_from_path(
                r"C:\Program Files\RustDeskLAN\rustdesk-lan.exe",
                "RustDeskLAN"
            ),
            "rustdesk-lan.exe"
        );
        assert_eq!(
            normalize_windows_path_for_compare(r"\\?\C:\Program Files\RustDeskLAN\rustdesk-lan.exe"),
            normalize_windows_path_for_compare(r"c:/program files/rustdesklan/rustdesk-lan.exe")
        );
    }

    #[test]
    fn windows_service_status_json_has_expected_fields() {
        let json = get_windows_service_status_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert!(parsed.get("installed").is_some());
        assert!(parsed.get("running").is_some());
        assert!(parsed.get("is_system_session").is_some());
        assert!(parsed.get("sas_enabled").is_some());
        assert!(parsed.get("service_name").is_some());
        assert!(parsed.get("error").is_some());
    }
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn install_app_names_enforce_ascii_command_safety() {
        for app_name in [
            "RustDesk",
            "RustDesk-2",
            "A",
            "A-0",
            "1RustDesk",
            "_RustDesk",
            "Rust_Desk",
        ] {
            assert!(validate_install_app_name(app_name).is_ok(), "{app_name}");
        }
        for app_name in ["", "Rust.Desk", "Rust Desk", "RüstDesk", "RustDesk;touch"] {
            assert!(validate_install_app_name(app_name).is_err(), "{app_name}");
        }

        #[cfg(windows)]
        assert!(validate_install_app_name("-RustDesk").is_ok());
        #[cfg(target_os = "macos")]
        assert!(validate_install_app_name("-RustDesk").is_err());
    }
}
