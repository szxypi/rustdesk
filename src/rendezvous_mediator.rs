use std::sync::atomic::{AtomicBool, Ordering};

use base::config::keys::*;
use hbb_common::{
    allow_err,
    config::{self, option2bool, Config},
    log, sleep,
    tokio::{self, select, sync::Notify},
};

use crate::server::{check_zombie, new as new_server, ConnectionMeta, ServerPtr};

static MANUAL_RESTARTED: AtomicBool = AtomicBool::new(false);
static MANUAL_RESTART_NOTIFY: Notify = Notify::const_new();
pub(crate) static NEEDS_DEPLOY: AtomicBool = AtomicBool::new(false);

pub struct RendezvousMediator;

pub(crate) fn reset_needs_deploy_notification() {}

async fn wait_for_retry(delay: f32, restarted: tokio::sync::futures::Notified<'_>) {
    select! {
        _ = sleep(delay) => {}
        _ = restarted => {}
    }
}

impl RendezvousMediator {
    pub fn restart() {
        MANUAL_RESTARTED.store(true, Ordering::SeqCst);
        MANUAL_RESTART_NOTIFY.notify_waiters();
        log::info!("LAN server reload signaled");
    }

    pub async fn start_all() {
        if config::is_outgoing_only() {
            loop {
                sleep(1.).await;
            }
        }
        check_zombie();
        let server = new_server();
        let server_cloned = server.clone();
        tokio::spawn(async move {
            direct_server(server_cloned).await;
        });
        std::thread::spawn(move || {
            allow_err!(super::lan::start_listening());
        });
        scrap::codec::test_av1();
        log::info!("LAN-only mode active: rendezvous, relay, NAT probe, cloud sync, and auto-updater are disabled");
        loop {
            if config::option2bool("stop-service", &Config::get_option("stop-service"))
                || crate::platform::installing_service()
            {
                server.write().unwrap().close_connections();
            }
            let restarted = MANUAL_RESTART_NOTIFY.notified();
            if !MANUAL_RESTARTED.swap(false, Ordering::SeqCst) {
                wait_for_retry(1.0, restarted).await;
            } else {
                sleep(0.033).await;
            }
        }
    }
}

async fn direct_server(server: ServerPtr) {
    let mut listener = None;
    let mut active_port: u16 = 0;
    let mut active_configured = String::new();
    loop {
        let disabled = Config::get_option(OPTION_DIRECT_SERVER) == "N"
            || option2bool("stop-service", &Config::get_option("stop-service"));
        let configured_opt = Config::get_option("direct-access-port").trim().to_owned();
        if !disabled && listener.is_none() {
            let candidates = crate::lan::direct_listen_candidate_ports(&configured_opt);
            let mut bound = None;
            let mut last_err = String::new();
            for &candidate in &candidates {
                match hbb_common::tcp::listen_any(candidate as _).await {
                    Ok(l) => {
                        if candidate != candidates[0] {
                            log::warn!(
                                "Direct LAN TCP port {} unavailable, fell back to port {}",
                                candidates[0],
                                candidate
                            );
                        }
                        bound = Some((l, candidate));
                        break;
                    }
                    Err(err) => {
                        log::warn!(
                            "Failed to bind direct LAN server on TCP port {}: {}",
                            candidate,
                            err
                        );
                        last_err = err.to_string();
                    }
                }
            }
            if let Some((l, port)) = bound {
                listener = Some(l);
                active_port = port;
                active_configured = configured_opt.clone();
                crate::lan::set_direct_server_status(true, port, String::new());
                log::info!(
                    "Direct LAN server listening on: {:?} (active port {})",
                    listener.as_ref().map(|l| l.local_addr()),
                    port
                );
            } else {
                active_port = 0;
                crate::lan::set_direct_server_status(
                    false,
                    0,
                    format!(
                        "Failed to listen on TCP port {:?}: {}",
                        candidates, last_err
                    ),
                );
                let mut retries = 0;
                while retries < 3 {
                    if Config::get_option("direct-access-port").trim() != configured_opt {
                        break;
                    }
                    sleep(1.).await;
                    retries += 1;
                }
            }
        }
        if let Some(l) = listener.as_mut() {
            if disabled || configured_opt != active_configured {
                log::info!("Exit direct access listen on port {}", active_port);
                listener = None;
                active_port = 0;
                crate::lan::set_direct_server_status(false, 0, String::new());
                continue;
            }
            if let Ok(Ok((stream, addr))) = hbb_common::timeout(1000, l.accept()).await {
                crate::lan::configure_lan_tcp_socket(&stream);
                log::info!("direct LAN access from {} on port {}", addr, active_port);
                let local_addr = stream
                    .local_addr()
                    .unwrap_or(Config::get_any_listen_addr(true));
                let server = server.clone();
                tokio::spawn(async move {
                    allow_err!(
                        crate::server::create_direct_lan_connection(
                            server,
                            hbb_common::Stream::from(stream, local_addr),
                            addr,
                            ConnectionMeta::default(),
                        )
                        .await
                    );
                });
            } else {
                sleep(0.05).await;
            }
        } else {
            if disabled {
                crate::lan::set_direct_server_status(false, 0, String::new());
            }
            sleep(1.).await;
        }
    }
}
