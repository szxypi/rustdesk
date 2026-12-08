#[cfg(any(test, not(target_os = "linux")))]
mod audio_resampler;
mod keyboard;
/// cbindgen:ignore
pub mod platform;
pub use platform::{
    clip_cursor, get_cursor, get_cursor_data, get_cursor_pos, get_focused_display,
    set_cursor_pos, start_os_service,
};
/// cbindgen:ignore
mod server;
pub use self::server::*;
mod client;
pub mod lan;
mod rendezvous_mediator;
pub use self::rendezvous_mediator::*;
/// cbindgen:ignore
pub mod common;
pub mod ipc;
#[cfg(not(feature = "flutter"))]
pub mod ui;
pub(crate) mod update_hash;
mod version;
pub use version::*;
#[cfg(feature = "flutter")]
mod bridge_generated;
#[cfg(feature = "flutter")]
pub mod flutter;
#[cfg(feature = "flutter")]
pub mod flutter_ffi;
use common::*;
mod auth_2fa;
mod trusted_devices;
mod clipboard;
pub mod core_main;
mod lang;
mod port_forward;
mod port_forward_mux;
mod tray;
mod whiteboard;

mod ui_cm_interface;
mod ui_interface;
mod ui_session_interface;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod clipboard_file;

pub mod privacy_mode;

#[cfg(windows)]
pub mod virtual_display_manager;

mod kcp_stream;
