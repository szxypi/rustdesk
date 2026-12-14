//! Live end-to-end UDP `TailRtcSession` combining ICE/STUN, DTLS 1.2, SRTP/SRTCP,
//! RTP/RTCP (H.264/H.265/Opus/Generic), TWCC/Trendline GCC BWE, Token-Bucket Pacer,
//! PR-SCTP/DCEP DataChannels, and cross-layer `HttpTransferPacer` congestion signaling.

use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
};

use crate::tailhttp::HttpTransferPacer;

use super::{
    bwe::Bwe,
    demux::{bind_dual_stack_udp, demux_packet, is_tailscale_addr, normalize_peer_addr, PacketKind},
    dtls::{ChannelDatagramConn, DtlsIdentity, DtlsRole, DtlsSession},
    ice_stun::{generate_ice_credentials, IceAgent, IceRole},
    pacer::{PacerBackpressure, SendOutcome, TokenBucketPacer},
    rtp_rtcp::{
        build_rtcp_nack, build_rtcp_pli, build_rtcp_rr, build_rtcp_sr, build_rtcp_sr_clock,
        depacketize_opus, parse_rtcp_compound, parse_rtp_header, stamp_twcc_seq,
        unwrap_rtx_packet, AudioTxRing, GenericFrameDepacketizer, H264Depacketizer,
        H265Depacketizer, RtcpFirState, RtpHistoryRing, RtpRecvTracker, RtpSender, SlabSink,
        TwccReceiver, VideoTxSlab, DEFAULT_GENERIC_PT, RTCP_SR_INTERVAL_MS, SLAB_SLOT_SIZE,
    },
    sdp::{
        build_offer, generate_answer, parse_answer, parse_offer_with_preferred, DtlsSetup,
        MediaDirection, ParsedSdpOffer, SdpAnswerParams, SdpOfferParams, VideoCodec,
    },
    sctp::{
        SctpConfig, SctpEndpoint, SctpError, SctpEvent, SctpSendResult, SCTP_MAX_CHUNK_PAYLOAD,
        SCTP_MAX_MSG_SIZE, SCTP_PPID_BINARY,
    },
    srtp::{SrtpContext, SrtpKeyMaterial, SRTP_AUTH_TAG_LEN},
};

pub const DEFAULT_MIN_BITRATE_BPS: u32 = 300_000;
pub const DEFAULT_MAX_BITRATE_BPS: u32 = 25_000_000;
pub const DEFAULT_MTU: u16 = 1200;
const KEYFRAME_DEBOUNCE_MS: u64 = 300;
const TWCC_FEEDBACK_INTERVAL_MS: u64 = 50;
const NACK_COOLDOWN_MS: u64 = 20;
const REORDER_MAX_FRAMES: usize = 4;
const APP_TX_RELIABLE_RESERVE: usize = 64;
const PENDING_APP_BACKPRESSURE_LIMIT: usize = 64;

pub const INPUT_STREAM_ID: u16 = 0;
pub const MOUSE_STREAM_ID: u16 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// Host / SDP answerer (DTLS server by default, ICE controlled, SCTP responder).
    Host,
    /// Client / SDP offerer (DTLS client by default, ICE controlling, SCTP initiator).
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLane {
    Video,
    Audio,
    MouseUnreliable,
    InputControl,
    FileTransfer,
}

#[derive(Clone)]
pub struct TailRtcConfig {
    pub role: SessionRole,
    pub tailscale_only: bool,
    pub min_bitrate_bps: u32,
    pub max_bitrate_bps: u32,
    pub mtu: u16,
    pub preferred_codec: Option<String>,
    pub host_ips: Vec<String>,
    pub http_pacer: Option<Arc<HttpTransferPacer>>,
    #[cfg(test)]
    pub test_drop_tx: Option<Arc<dyn Fn(&[u8]) -> bool + Send + Sync>>,
}

impl Default for TailRtcConfig {
    fn default() -> Self {
        Self {
            role: SessionRole::Host,
            tailscale_only: false,
            min_bitrate_bps: DEFAULT_MIN_BITRATE_BPS,
            max_bitrate_bps: DEFAULT_MAX_BITRATE_BPS,
            mtu: DEFAULT_MTU,
            preferred_codec: None,
            host_ips: Vec::new(),
            http_pacer: None,
            #[cfg(test)]
            test_drop_tx: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TailRtcStats {
    pub rtt_ms: f64,
    pub target_bitrate_bps: u64,
    pub acked_bitrate_bps: u64,
    pub loss_rate: f64,
    pub rtx_sent: u64,
    pub pacer_drops: u64,
    pub sctp_rtx: u64,
    pub video_tx_pkts: u64,
    pub video_rx_pkts: u64,
    pub audio_tx_pkts: u64,
    pub mouse_tx_msgs: u64,
    pub input_tx_msgs: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub connected: bool,
}

#[derive(Debug)]
enum SessionCommand {
    SendGenericVideo {
        payload: Bytes,
        rtp_ts: u32,
        is_keyframe: bool,
        codec_id: u8,
    },
    SendH264 {
        frame: Bytes,
        is_avcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        sps: Option<Bytes>,
        pps: Option<Bytes>,
    },
    SendH265 {
        frame: Bytes,
        is_hvcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        vps: Option<Bytes>,
        sps: Option<Bytes>,
        pps: Option<Bytes>,
    },
    SendAudio {
        payload: Bytes,
        rtp_ts_48khz: u32,
    },
    SendMouse {
        payload: Bytes,
    },
    SendInput {
        payload: Bytes,
    },
    RequestKeyframe,
    Close,
}

struct SharedState {
    stats: Mutex<TailRtcStats>,
    peer_addr: Mutex<Option<SocketAddr>>,
    target_bitrate_bps: AtomicU64,
    keyframe_requested: AtomicBool,
    connected: AtomicBool,
    disconnected: AtomicBool,
    connected_notify: Notify,
    http_pacer: Option<Arc<HttpTransferPacer>>,
    pacer_registered: AtomicBool,
}

impl SharedState {
    fn new(initial_target_bps: u32, http_pacer: Option<Arc<HttpTransferPacer>>) -> Self {
        let mut stats = TailRtcStats::default();
        stats.target_bitrate_bps = initial_target_bps as u64;
        Self {
            stats: Mutex::new(stats),
            peer_addr: Mutex::new(None),
            target_bitrate_bps: AtomicU64::new(initial_target_bps as u64),
            keyframe_requested: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            disconnected: AtomicBool::new(false),
            connected_notify: Notify::new(),
            http_pacer,
            pacer_registered: AtomicBool::new(false),
        }
    }

    fn register_pacer_session(&self) {
        if !self.pacer_registered.swap(true, Ordering::AcqRel) {
            if let Some(ref p) = self.http_pacer {
                p.session_started();
            }
        }
    }

    fn unregister_pacer_session(&self) {
        if self.pacer_registered.swap(false, Ordering::AcqRel) {
            if let Some(ref p) = self.http_pacer {
                p.session_ended();
            }
        }
    }
}

impl Drop for SharedState {
    fn drop(&mut self) {
        self.unregister_pacer_session();
    }
}

/// Lightweight cloneable handle to read live stats or close a running `TailRtcSession`.
#[derive(Clone)]
pub struct TailRtcSessionControl {
    shared: Arc<SharedState>,
    cmd_tx: Option<mpsc::Sender<SessionCommand>>,
}

impl TailRtcSessionControl {
    pub fn stats(&self) -> TailRtcStats {
        self.shared
            .stats
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn is_disconnected(&self) -> bool {
        self.shared.disconnected.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.shared.disconnected.store(true, Ordering::Release);
        self.shared.connected_notify.notify_waiters();
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.try_send(SessionCommand::Close);
        }
        self.shared.unregister_pacer_session();
    }
}

/// Live bidirectional TailRTC UDP session handle.
pub struct TailRtcSession {
    config: TailRtcConfig,
    identity: DtlsIdentity,
    local_ufrag: String,
    local_pwd: String,
    video_ssrc: u32,
    rtx_ssrc: u32,
    audio_ssrc: u32,
    local_addr: SocketAddr,
    is_dual_stack: bool,
    udp_socket: Option<UdpSocket>,

    shared: Arc<SharedState>,
    cmd_tx: Option<mpsc::Sender<SessionCommand>>,
    app_rx: Option<mpsc::Receiver<BytesMut>>,
    io_task: Option<JoinHandle<()>>,
    next_video_ts: AtomicU64,
    next_audio_ts: AtomicU64,
}

impl TailRtcSession {
    /// Creates a new unbound-peer session with an ephemeral dual-stack UDP socket,
    /// fresh ECDSA P-256 DTLS identity, and RFC 8839 ICE credentials.
    pub fn new(config: TailRtcConfig) -> Result<Self> {
        let bound = bind_dual_stack_udp(0)?;
        let local_addr = bound
            .socket
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.local_port));
        let identity = DtlsIdentity::generate()?;
        let (local_ufrag, local_pwd) = generate_ice_credentials();

        let mut rng = rand::thread_rng();
        let mut next_ssrc = || -> u32 {
            let v = rng.next_u32();
            if v == 0 {
                0x5452_0001
            } else {
                v
            }
        };
        let video_ssrc = next_ssrc();
        let mut rtx_ssrc = next_ssrc();
        if rtx_ssrc == video_ssrc {
            rtx_ssrc = video_ssrc.wrapping_add(1);
        }
        let mut audio_ssrc = next_ssrc();
        if audio_ssrc == video_ssrc || audio_ssrc == rtx_ssrc {
            audio_ssrc = rtx_ssrc.wrapping_add(1);
        }

        let initial_bps = 4_000_000u32.clamp(config.min_bitrate_bps, config.max_bitrate_bps);
        let shared = Arc::new(SharedState::new(initial_bps, config.http_pacer.clone()));

        Ok(Self {
            config,
            identity,
            local_ufrag,
            local_pwd,
            video_ssrc,
            rtx_ssrc,
            audio_ssrc,
            local_addr,
            is_dual_stack: bound.is_dual_stack,
            udp_socket: Some(bound.socket),
            shared,
            cmd_tx: None,
            app_rx: None,
            io_task: None,
            next_video_ts: AtomicU64::new(90_000),
            next_audio_ts: AtomicU64::new(48_000),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.shared.peer_addr.lock().ok().and_then(|g| *g)
    }

    pub fn local_fingerprint(&self) -> &str {
        &self.identity.fingerprint
    }

    /// Client role: generates an RFC 8843 BUNDLE SDP offer advertising our local UDP port & host IPs.
    pub fn create_offer(&self, host_ips: &[String]) -> Result<String> {
        let ips: Vec<&str> = if !host_ips.is_empty() {
            host_ips.iter().map(String::as_str).collect()
        } else if !self.config.host_ips.is_empty() {
            self.config.host_ips.iter().map(String::as_str).collect()
        } else {
            vec!["127.0.0.1"]
        };
        let params = SdpOfferParams {
            local_ufrag: &self.local_ufrag,
            local_pwd: &self.local_pwd,
            local_fingerprint: &self.identity.fingerprint,
            setup: DtlsSetup::Actpass,
            local_port: self.local_port(),
            host_ips: &ips,
            offer_h265: true,
            offer_audio: true,
            audio_direction: MediaDirection::SendRecv,
            offer_application: true,
            sctp_port: 5000,
            max_message_size: SCTP_MAX_MSG_SIZE as u32,
            sdp_version: 2,
        };
        build_offer(&params).map_err(|e| anyhow!("build SDP offer failed: {e}"))
    }

    /// Client role: parses the Host's SDP answer and starts the live UDP I/O task.
    pub fn apply_answer(&mut self, answer_sdp: &str) -> Result<()> {
        let parsed = parse_answer(answer_sdp).map_err(|e| anyhow!("parse SDP answer failed: {e}"))?;
        let dtls_role = match parsed.remote_setup {
            DtlsSetup::Active => DtlsRole::Server,
            DtlsSetup::Passive | DtlsSetup::Actpass => DtlsRole::Client,
        };
        self.start_io_loop(parsed, dtls_role)
    }

    /// Host role: parses the Client's SDP offer, builds an SDP answer, and starts the live UDP I/O task.
    pub fn handle_offer(&mut self, offer_sdp: &str, host_ips: &[String]) -> Result<String> {
        let parsed = parse_offer_with_preferred(offer_sdp, self.config.preferred_codec.as_deref())
            .map_err(|e| anyhow!("parse SDP offer failed: {e}"))?;

        let local_is_dtls_server = parsed.remote_setup != DtlsSetup::Passive;
        let dtls_role = if local_is_dtls_server {
            DtlsRole::Server
        } else {
            DtlsRole::Client
        };

        let resolved_ips: Vec<String> = if !host_ips.is_empty() {
            host_ips.to_vec()
        } else if !self.config.host_ips.is_empty() {
            self.config.host_ips.clone()
        } else {
            vec![infer_local_ip_for_candidates(&parsed.candidates)]
        };
        let ip_refs: Vec<&str> = resolved_ips.iter().map(String::as_str).collect();

        let answer = generate_answer(&SdpAnswerParams {
            offer: &parsed,
            local_ufrag: &self.local_ufrag,
            local_pwd: &self.local_pwd,
            local_fingerprint: &self.identity.fingerprint,
            local_is_dtls_server,
            video_ssrc: self.video_ssrc,
            rtx_ssrc: self.rtx_ssrc,
            audio_ssrc: self.audio_ssrc,
            accept_audio: parsed.has_audio,
            accept_application: parsed.has_application,
            sdp_version: 2,
            local_port: self.local_port(),
            host_ips: &ip_refs,
        })
        .map_err(|e| anyhow!("generate SDP answer failed: {e}"))?;

        self.start_io_loop(parsed, dtls_role)?;
        Ok(answer)
    }

    fn start_io_loop(&mut self, remote_sdp: ParsedSdpOffer, dtls_role: DtlsRole) -> Result<()> {
        let socket = self
            .udp_socket
            .take()
            .ok_or_else(|| anyhow!("session I/O loop already started"))?;

        let (cmd_tx, cmd_rx) = mpsc::channel(512);
        let (app_tx, app_rx) = mpsc::channel(512);

        self.shared.register_pacer_session();

        let ice_role = match self.config.role {
            SessionRole::Host => IceRole::Controlled,
            SessionRole::Client => IceRole::Controlling,
        };
        let mut ice = IceAgent::new(
            ice_role,
            self.local_ufrag.clone(),
            self.local_pwd.clone(),
            self.config.tailscale_only,
        );
        let remote_cands: Vec<SocketAddr> = remote_sdp
            .candidates
            .iter()
            .filter_map(|c| {
                let ip: IpAddr = c.ip.parse().ok()?;
                Some(SocketAddr::new(ip, c.port))
            })
            .collect();
        if let Some(first) = remote_cands.first().copied() {
            if let Ok(mut g) = self.shared.peer_addr.lock() {
                *g = Some(first);
            }
        }
        ice.set_remote(
            remote_sdp.remote_ufrag.clone(),
            remote_sdp.remote_pwd.clone(),
            remote_cands,
        );

        let ctx = IoLoopInit {
            socket,
            is_dual_stack: self.is_dual_stack,
            local_addr: self.local_addr,
            identity: self.identity.clone(),
            dtls_role,
            remote_sdp,
            ice,
            video_ssrc: self.video_ssrc,
            rtx_ssrc: self.rtx_ssrc,
            audio_ssrc: self.audio_ssrc,
            config: self.config.clone(),
            shared: Arc::clone(&self.shared),
            cmd_rx,
            app_tx,
        };

        let handle = tokio::spawn(async move {
            run_session_io_loop(ctx).await;
        });

        self.cmd_tx = Some(cmd_tx);
        self.app_rx = Some(app_rx);
        self.io_task = Some(handle);
        Ok(())
    }

    /// Waits until ICE + DTLS + SRTP + SCTP + `"input"` DataChannel are established, or times out.
    pub async fn wait_connected(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.shared.connected.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.shared.disconnected.load(Ordering::Acquire) {
                return Err(anyhow!("TailRTC session disconnected during handshake"));
            }
            let notified = self.shared.connected_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shared.connected.load(Ordering::Acquire) {
                return Ok(());
            }
            if self.shared.disconnected.load(Ordering::Acquire) {
                return Err(anyhow!("TailRTC session disconnected during handshake"));
            }
            match tokio::time::timeout_at(deadline, notified).await {
                Ok(()) => continue,
                Err(_) => return Err(anyhow!("TailRTC handshake timed out after {timeout:?}")),
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        self.shared.connected.load(Ordering::Acquire)
            && !self.shared.disconnected.load(Ordering::Acquire)
    }

    pub fn is_disconnected(&self) -> bool {
        self.shared.disconnected.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> TailRtcStats {
        self.shared
            .stats
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn control_handle(&self) -> TailRtcSessionControl {
        TailRtcSessionControl {
            shared: Arc::clone(&self.shared),
            cmd_tx: self.cmd_tx.clone(),
        }
    }

    pub fn target_bitrate_bps(&self) -> u64 {
        self.shared.target_bitrate_bps.load(Ordering::Acquire)
    }

    pub fn take_keyframe_requested(&self) -> bool {
        self.shared
            .keyframe_requested
            .swap(false, Ordering::AcqRel)
    }

    pub fn http_pacer(&self) -> Option<&Arc<HttpTransferPacer>> {
        self.config.http_pacer.as_ref()
    }

    /// Sends a payload on a specific traffic lane (generic RustDesk frame / audio / mouse / input / file).
    pub async fn send_lane(&self, lane: SessionLane, payload: Bytes) -> Result<()> {
        if self.shared.disconnected.load(Ordering::Acquire) {
            return Err(anyhow!("TailRTC session is disconnected"));
        }
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| anyhow!("TailRTC session not started"))?;

        let cmd = match lane {
            SessionLane::Video => {
                let ts = self.next_video_ts.fetch_add(3000, Ordering::Relaxed) as u32;
                SessionCommand::SendGenericVideo {
                    payload,
                    rtp_ts: ts,
                    is_keyframe: false,
                    codec_id: 0,
                }
            }
            SessionLane::Audio => {
                if payload.len() > SCTP_MAX_MSG_SIZE {
                    return Err(anyhow!(
                        "payload ({} bytes) exceeds SCTP max message size ({SCTP_MAX_MSG_SIZE})",
                        payload.len()
                    ));
                }
                let ts = self.next_audio_ts.fetch_add(960, Ordering::Relaxed) as u32;
                SessionCommand::SendAudio {
                    payload,
                    rtp_ts_48khz: ts,
                }
            }
            SessionLane::MouseUnreliable => {
                if payload.len() > SCTP_MAX_MSG_SIZE {
                    return Err(anyhow!(
                        "payload ({} bytes) exceeds SCTP max message size ({SCTP_MAX_MSG_SIZE})",
                        payload.len()
                    ));
                }
                SessionCommand::SendMouse { payload }
            }
            SessionLane::InputControl => {
                if payload.len() > SCTP_MAX_MSG_SIZE {
                    return Err(anyhow!(
                        "payload ({} bytes) exceeds SCTP max message size ({SCTP_MAX_MSG_SIZE})",
                        payload.len()
                    ));
                }
                SessionCommand::SendInput { payload }
            }
            SessionLane::FileTransfer => {
                if payload.len() > SCTP_MAX_MSG_SIZE {
                    return Err(anyhow!(
                        "payload ({} bytes) exceeds SCTP max message size ({SCTP_MAX_MSG_SIZE})",
                        payload.len()
                    ));
                }
                if let Some(ref pacer) = self.config.http_pacer {
                    pacer
                        .pace(payload.len(), &self.shared.disconnected)
                        .await;
                    if self.shared.disconnected.load(Ordering::Acquire) {
                        return Err(anyhow!("TailRTC session closed during paced transfer"));
                    }
                }
                SessionCommand::SendInput { payload }
            }
        };

        tx.send(cmd)
            .await
            .map_err(|_| anyhow!("TailRTC I/O task closed"))
    }

    /// Sends a raw H.264 video frame over RTP/SRTP (Annex B or AVCC).
    pub async fn send_h264_frame(
        &self,
        frame: Bytes,
        is_avcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        sps: Option<Bytes>,
        pps: Option<Bytes>,
    ) -> Result<()> {
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| anyhow!("TailRTC session not started"))?;
        tx.send(SessionCommand::SendH264 {
            frame,
            is_avcc,
            rtp_ts,
            is_keyframe,
            sps,
            pps,
        })
        .await
        .map_err(|_| anyhow!("TailRTC I/O task closed"))
    }

    /// Sends a raw H.265/HEVC video frame over RTP/SRTP (Annex B or HVCC).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_h265_frame(
        &self,
        frame: Bytes,
        is_hvcc: bool,
        rtp_ts: u32,
        is_keyframe: bool,
        vps: Option<Bytes>,
        sps: Option<Bytes>,
        pps: Option<Bytes>,
    ) -> Result<()> {
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| anyhow!("TailRTC session not started"))?;
        tx.send(SessionCommand::SendH265 {
            frame,
            is_hvcc,
            rtp_ts,
            is_keyframe,
            vps,
            sps,
            pps,
        })
        .await
        .map_err(|_| anyhow!("TailRTC I/O task closed"))
    }

    /// Requests a keyframe from the remote sender via RTCP PLI.
    pub async fn request_keyframe(&self) -> Result<()> {
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| anyhow!("TailRTC session not started"))?;
        tx.send(SessionCommand::RequestKeyframe)
            .await
            .map_err(|_| anyhow!("TailRTC I/O task closed"))
    }

    /// Receives the next inbound reassembled payload from any lane (Video / Audio / Mouse / Input).
    pub async fn recv(&mut self) -> Option<BytesMut> {
        let rx = self.app_rx.as_mut()?;
        rx.recv().await
    }

    /// Closes the session and signals the background I/O task to terminate.
    pub fn close(&mut self) {
        self.shared.disconnected.store(true, Ordering::Release);
        self.shared.connected_notify.notify_waiters();
        if let Some(ref tx) = self.cmd_tx {
            let _ = tx.try_send(SessionCommand::Close);
        }
        self.shared.unregister_pacer_session();
    }
}

impl Drop for TailRtcSession {
    fn drop(&mut self) {
        self.close();
    }
}

struct IoLoopInit {
    socket: UdpSocket,
    is_dual_stack: bool,
    local_addr: SocketAddr,
    identity: DtlsIdentity,
    dtls_role: DtlsRole,
    remote_sdp: ParsedSdpOffer,
    ice: IceAgent,
    video_ssrc: u32,
    rtx_ssrc: u32,
    audio_ssrc: u32,
    config: TailRtcConfig,
    shared: Arc<SharedState>,
    cmd_rx: mpsc::Receiver<SessionCommand>,
    app_tx: mpsc::Sender<BytesMut>,
}

struct DtlsReady {
    dtls: Arc<DtlsSession>,
    srtp_keys: SrtpKeyMaterial,
    app_tx: mpsc::UnboundedSender<Vec<u8>>,
    app_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
}

/// Reorders out-of-order and RTX-recovered packets for a generic RustDesk frame before delivery.
struct GenericReorderBuffer {
    frames: BTreeMap<u32, GenericFrameSlots>,
}

struct GenericFrameSlots {
    packets: BTreeMap<u16, Vec<u8>>,
    start_seq: Option<u16>,
    end_seq: Option<u16>,
}

impl GenericReorderBuffer {
    fn new() -> Self {
        Self {
            frames: BTreeMap::new(),
        }
    }

    fn insert(
        &mut self,
        pkt: &[u8],
        hdr: &super::rtp_rtcp::RtpHeader,
        dep: &mut GenericFrameDepacketizer,
    ) -> Option<BytesMut> {
        let pay_end = pkt.len().saturating_sub(hdr.padding_len);
        if hdr.header_len + 2 > pay_end {
            return None;
        }
        let flags = pkt[hdr.header_len];
        let is_start = (flags & super::rtp_rtcp::GENERIC_FLAG_START) != 0;
        let is_end = (flags & super::rtp_rtcp::GENERIC_FLAG_END) != 0;

        // Fast path: single-packet frame
        if is_start && is_end {
            return dep
                .push_rtp(pkt, hdr)
                .map(|f| BytesMut::from(f.data.as_slice()));
        }

        while self.frames.len() >= REORDER_MAX_FRAMES && !self.frames.contains_key(&hdr.timestamp) {
            if let Some(&oldest_ts) = self.frames.keys().next() {
                self.frames.remove(&oldest_ts);
            } else {
                break;
            }
        }

        let entry = self.frames.entry(hdr.timestamp).or_insert(GenericFrameSlots {
            packets: BTreeMap::new(),
            start_seq: None,
            end_seq: None,
        });
        if is_start {
            entry.start_seq = Some(hdr.seq);
        }
        if is_end {
            entry.end_seq = Some(hdr.seq);
        }
        entry.packets.entry(hdr.seq).or_insert_with(|| pkt.to_vec());

        let (start, end) = match (entry.start_seq, entry.end_seq) {
            (Some(s), Some(e)) => (s, e),
            _ => return None,
        };

        let count = end.wrapping_sub(start) as usize + 1;
        if count > 2048 || entry.packets.len() < count {
            return None;
        }
        for i in 0..count {
            let seq = start.wrapping_add(i as u16);
            if !entry.packets.contains_key(&seq) {
                return None;
            }
        }

        let completed = self.frames.remove(&hdr.timestamp)?;
        dep.reset();
        let mut result = None;
        for i in 0..count {
            let seq = start.wrapping_add(i as u16);
            if let Some(p) = completed.packets.get(&seq) {
                if let Some(phdr) = parse_rtp_header(p, 0, 0) {
                    if let Some(f) = dep.push_rtp(p, &phdr) {
                        result = Some(BytesMut::from(f.data.as_slice()));
                    }
                }
            }
        }
        result
    }
}

fn unix_now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn infer_local_ip_for_candidates(cands: &[super::sdp::SdpCandidate]) -> String {
    for c in cands {
        if let Ok(ip) = c.ip.parse::<IpAddr>() {
            let bind_addr = match ip {
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
            };
            if let Ok(sock) = std::net::UdpSocket::bind(bind_addr) {
                if sock.connect(SocketAddr::new(ip, c.port.max(1))).is_ok() {
                    if let Ok(local) = sock.local_addr() {
                        return local.ip().to_string();
                    }
                }
            }
        }
    }
    "127.0.0.1".to_string()
}

/// Infers the local IP address that routes to `target`.
pub fn infer_local_ip_for_target(target: SocketAddr) -> String {
    let bind_addr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    };
    if let Ok(sock) = std::net::UdpSocket::bind(bind_addr) {
        if sock.connect(target).is_ok() {
            if let Ok(local) = sock.local_addr() {
                return local.ip().to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

fn is_enobufs(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        err.raw_os_error() == Some(105)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        err.raw_os_error() == Some(55)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10055)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        windows,
    )))]
    {
        let _ = err;
        false
    }
}

fn try_send_udp(
    socket: &UdpSocket,
    is_dual_stack: bool,
    buf: &[u8],
    dest: SocketAddr,
    #[cfg(test)] drop_fn: Option<&Arc<dyn Fn(&[u8]) -> bool + Send + Sync>>,
) -> SendOutcome {
    #[cfg(test)]
    if let Some(pred) = drop_fn {
        if pred(buf) {
            return SendOutcome::Sent(buf.len());
        }
    }

    let Some(norm) = normalize_peer_addr(dest, is_dual_stack) else {
        return SendOutcome::FatalDrop;
    };
    match socket.try_send_to(buf, norm) {
        Ok(n) => SendOutcome::Sent(n),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => SendOutcome::WouldBlock,
        Err(e) if is_enobufs(&e) => SendOutcome::NoBufs,
        Err(_) => SendOutcome::FatalDrop,
    }
}

async fn run_session_io_loop(mut ctx: IoLoopInit) {
    let start_instant = Instant::now();
    let now_us = |s: Instant| -> u64 { s.elapsed().as_micros() as u64 };
    let now_ms = |s: Instant| -> u64 { s.elapsed().as_millis() as u64 };

    let remote_dummy = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    let (dtls_conn, dtls_out_rx_init) = ChannelDatagramConn::new(ctx.local_addr, remote_dummy);
    let mut dtls_out_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>> = Some(dtls_out_rx_init);
    let mut dtls_started = false;
    let mut dtls_ready_rx: Option<oneshot::Receiver<Result<DtlsReady, String>>> = None;
    let mut dtls_session: Option<Arc<DtlsSession>> = None;
    let mut dtls_app_tx: Option<mpsc::UnboundedSender<Vec<u8>>> = None;
    let mut dtls_app_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>> = None;
    let mut dtls_child_tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut srtp: Option<SrtpContext> = None;

    let max_pay = ctx.config.mtu.saturating_sub(20).min(1180);
    let negotiated_video_pt = if ctx.remote_sdp.video_pt != 0 {
        ctx.remote_sdp.video_pt
    } else {
        104
    };
    let negotiated_rtx_pt = if ctx.remote_sdp.rtx_pt != 0 {
        ctx.remote_sdp.rtx_pt
    } else {
        105
    };
    let negotiated_audio_pt = if ctx.remote_sdp.audio_pt != 0 {
        ctx.remote_sdp.audio_pt
    } else {
        111
    };
    let twcc_ext_id = if ctx.remote_sdp.twcc_ext_id != 0 {
        ctx.remote_sdp.twcc_ext_id
    } else {
        3
    };
    let playout_ext_id = if ctx.remote_sdp.playout_delay_ext_id != 0 {
        ctx.remote_sdp.playout_delay_ext_id
    } else {
        5
    };

    let mut video_sender = RtpSender::new(ctx.video_ssrc, DEFAULT_GENERIC_PT, max_pay);
    video_sender.set_playout_delay(playout_ext_id);
    video_sender.set_twcc(twcc_ext_id);

    let mut audio_sender = RtpSender::new(ctx.audio_ssrc, negotiated_audio_pt, 512);
    let mut tx_slab = VideoTxSlab::new();
    let mut audio_ring = AudioTxRing::new();
    let mut rtp_history = RtpHistoryRing::new();
    let mut bwe = Bwe::new(ctx.config.min_bitrate_bps, ctx.config.max_bitrate_bps);
    let mut pacer = TokenBucketPacer::new();

    let mut h264_dep = H264Depacketizer::new();
    let mut h265_dep = H265Depacketizer::new();
    let mut generic_dep = GenericFrameDepacketizer::new();
    let mut generic_reorder = GenericReorderBuffer::new();
    let mut rx_tracker = RtpRecvTracker::new();
    let mut twcc_rx = TwccReceiver::new();
    let mut fir_state = RtcpFirState::default();

    let sctp_is_client = ctx.dtls_role == DtlsRole::Client;
    let sctp_port = if ctx.remote_sdp.sctp_port != 0 {
        ctx.remote_sdp.sctp_port
    } else {
        5000
    };
    let mut sctp = SctpEndpoint::new(SctpConfig {
        local_port: sctp_port,
        remote_port: sctp_port,
        is_client: sctp_is_client,
        peer_max_message_size: (ctx.remote_sdp.max_message_size as usize)
            .clamp(1024, SCTP_MAX_MSG_SIZE),
    });
    let mut sctp_channels_opened = false;
    let mut pending_input_msgs: VecDeque<Bytes> = VecDeque::new();
    let mut pending_mouse_msgs: VecDeque<Bytes> = VecDeque::new();
    let mut pending_app_deliveries: VecDeque<BytesMut> = VecDeque::new();

    let mut twcc_seq: u16 = 1;
    let mut rtx_seq: u16 = 1;
    let mut io_rtt_ms: f64 = 5.0;
    let mut remote_video_ssrc: u32 = ctx.remote_sdp.video_ssrc;
    let mut last_rx_video_pt: u8 = DEFAULT_GENERIC_PT;
    let mut last_sr_ms: u64 = 0;
    let mut last_rr_ms: u64 = 0;
    let mut last_twcc_fb_ms: u64 = 0;
    let mut last_kf_req_ms: u64 = 0;
    let mut prev_notified_bps: u64 = bwe.target_bps as u64;
    let mut next_periodic_at = tokio::time::Instant::now() + Duration::from_millis(5);
    let mut pacer_wakeup_at: Option<tokio::time::Instant> = None;

    // Local stats counters synced periodically to `ctx.shared.stats`.
    let mut stats = TailRtcStats {
        target_bitrate_bps: bwe.target_bps as u64,
        ..Default::default()
    };

    let mut rx_buf = [0u8; 2048];
    let mut protected_slot_idx: Option<u32> = None;
    let mut protected_slot_len: usize = 0;
    let mut protected_slot_twcc: Option<u16> = None;

    // Immediately kick initial STUN probes on startup.
    for (dest, pkt) in ctx
        .ice
        .poll_outbound_checks(now_ms(start_instant), now_us(start_instant))
    {
        let _ = try_send_udp(
            &ctx.socket,
            ctx.is_dual_stack,
            &pkt,
            dest,
            #[cfg(test)]
            None,
        );
    }

    loop {
        if ctx.shared.disconnected.load(Ordering::Acquire) {
            break;
        }
        drain_pending_app_deliveries(&ctx.app_tx, &mut pending_app_deliveries);

        let next_deadline = match pacer_wakeup_at {
            Some(p) if p < next_periodic_at => p,
            _ => next_periodic_at,
        };

        enum LoopEvent {
            Udp(std::io::Result<(usize, SocketAddr)>),
            DtlsOut(Option<Vec<u8>>),
            DtlsReady(std::result::Result<Result<DtlsReady, String>, oneshot::error::RecvError>),
            DtlsApp(Option<Vec<u8>>),
            AppPermit,
            Cmd(Option<SessionCommand>),
            Tick,
        }

        let app_backpressured = pending_app_deliveries.len() >= PENDING_APP_BACKPRESSURE_LIMIT;
        let has_pending_app = !pending_app_deliveries.is_empty();

        let ev = tokio::select! {
            biased;
            res = ctx.socket.recv_from(&mut rx_buf) => LoopEvent::Udp(res),
            out = async {
                match dtls_out_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => LoopEvent::DtlsOut(out),
            ready = async {
                match dtls_ready_rx.as_mut() {
                    Some(rx) => rx.await,
                    None => std::future::pending().await,
                }
            } => LoopEvent::DtlsReady(ready),
            permit = async {
                if has_pending_app {
                    ctx.app_tx.reserve().await
                } else {
                    std::future::pending().await
                }
            } => {
                if let Ok(p) = permit {
                    if let Some(msg) = pending_app_deliveries.pop_front() {
                        p.send(msg);
                    }
                }
                LoopEvent::AppPermit
            }
            app = async {
                if app_backpressured {
                    std::future::pending().await
                } else {
                    match dtls_app_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }
            } => LoopEvent::DtlsApp(app),
            cmd = ctx.cmd_rx.recv() => LoopEvent::Cmd(cmd),
            _ = tokio::time::sleep_until(next_deadline) => LoopEvent::Tick,
        };

        let cur_us = now_us(start_instant);
        let cur_ms = now_ms(start_instant);

        match ev {
            LoopEvent::Udp(Ok((n, from))) => {
                if n > 0 && (!ctx.config.tailscale_only || is_tailscale_addr(from)) {
                    stats.bytes_recv = stats.bytes_recv.saturating_add(n as u64);
                    let pkt = &mut rx_buf[..n];

                    match demux_packet(pkt) {
                        PacketKind::Stun => {
                            let act = ctx.ice.on_stun_packet(pkt, from, cur_ms, cur_us);
                            for (dest, resp) in act.outbound {
                                let _ = try_send_udp(
                                    &ctx.socket,
                                    ctx.is_dual_stack,
                                    &resp,
                                    dest,
                                    #[cfg(test)]
                                    None,
                                );
                            }
                            if act.disconnected_by_403 {
                                ctx.shared.disconnected.store(true, Ordering::Release);
                                break;
                            }
                            if let Some(rtt) = act.measured_rtt_ms {
                                io_rtt_ms = rtt;
                                stats.rtt_ms = rtt;
                                if let Some(new_bps) = bwe.on_initial_rtt(rtt) {
                                    notify_bitrate(
                                        &ctx.shared,
                                        &mut stats,
                                        &mut prev_notified_bps,
                                        new_bps as u64,
                                    );
                                }
                            }
                            if let Some(peer) = ctx.ice.active_peer() {
                                if let Ok(mut g) = ctx.shared.peer_addr.lock() {
                                    *g = Some(peer);
                                }
                            }
                            if ctx.ice.is_connected() && !dtls_started {
                                dtls_started = true;
                                dtls_ready_rx = Some(spawn_dtls_handshake(
                                    ctx.dtls_role,
                                    ctx.identity.clone(),
                                    ctx.remote_sdp.remote_fingerprint.clone(),
                                    Arc::clone(&dtls_conn),
                                ));
                            }
                        }
                        PacketKind::Dtls => {
                            dtls_conn.push_inbound(pkt.to_vec());
                        }
                        PacketKind::Rtp => {
                            if let Some(ref mut srtp_ctx) = srtp {
                                if let Ok(plain_len) = srtp_ctx.unprotect_rtp_in_place(pkt, n) {
                                    let plain = &pkt[..plain_len];
                                    if let Some(hdr) =
                                        parse_rtp_header(plain, twcc_ext_id, playout_ext_id)
                                    {
                                        if let Some(tseq) = hdr.twcc_seq {
                                            twcc_rx.record_packet(tseq, cur_us as i64);
                                        }

                                        if hdr.pt == negotiated_audio_pt {
                                            if let Some(audio) = depacketize_opus(plain, &hdr) {
                                                try_send_lossy(
                                                    &ctx.app_tx,
                                                    BytesMut::from(audio.data.as_slice()),
                                                );
                                            }
                                        } else if hdr.pt == negotiated_rtx_pt {
                                            let mut unwrapped = [0u8; SLAB_SLOT_SIZE];
                                            let target_ssrc = if remote_video_ssrc != 0 {
                                                remote_video_ssrc
                                            } else {
                                                hdr.ssrc
                                            };
                                            if let Ok((ulen, orig_seq)) = unwrap_rtx_packet(
                                                plain,
                                                last_rx_video_pt,
                                                target_ssrc,
                                                &mut unwrapped,
                                            ) {
                                                if let Some(uhdr) = parse_rtp_header(
                                                    &unwrapped[..ulen],
                                                    twcc_ext_id,
                                                    playout_ext_id,
                                                ) {
                                                    stats.video_rx_pkts =
                                                        stats.video_rx_pkts.saturating_add(1);
                                                    rx_tracker.on_rtp_packet(
                                                        orig_seq,
                                                        uhdr.timestamp,
                                                        90_000,
                                                        cur_us,
                                                    );
                                                    deliver_video_rtp(
                                                        &unwrapped[..ulen],
                                                        &uhdr,
                                                        ctx.remote_sdp.video_codec,
                                                        &mut generic_reorder,
                                                        &mut generic_dep,
                                                        &mut h264_dep,
                                                        &mut h265_dep,
                                                        &ctx.app_tx,
                                                    );
                                                }
                                            }
                                        } else {
                                            if remote_video_ssrc == 0 {
                                                remote_video_ssrc = hdr.ssrc;
                                            }
                                            last_rx_video_pt = hdr.pt;
                                            stats.video_rx_pkts =
                                                stats.video_rx_pkts.saturating_add(1);
                                            rx_tracker.on_rtp_packet(
                                                hdr.seq,
                                                hdr.timestamp,
                                                90_000,
                                                cur_us,
                                            );
                                            deliver_video_rtp(
                                                plain,
                                                &hdr,
                                                ctx.remote_sdp.video_codec,
                                                &mut generic_reorder,
                                                &mut generic_dep,
                                                &mut h264_dep,
                                                &mut h265_dep,
                                                &ctx.app_tx,
                                            );

                                            // Immediate NACK on missing sequences with RTT-scaled retry cooldown
                                            let nack_cooldown = nack_cooldown_for_rtt(io_rtt_ms);
                                            let missing = rx_tracker
                                                .collect_nack_list(cur_ms, nack_cooldown);
                                            if !missing.is_empty() {
                                                if let Some(peer) = ctx.ice.active_peer() {
                                                    let mut nbuf = [0u8; 1024];
                                                    if let Ok(nlen) = build_rtcp_nack(
                                                        ctx.video_ssrc,
                                                        hdr.ssrc,
                                                        &missing,
                                                        &mut nbuf,
                                                    ) {
                                                        if let Ok(plen) = srtp_ctx
                                                            .protect_rtcp_in_place(&mut nbuf, nlen)
                                                        {
                                                            let _ = try_send_udp(
                                                                &ctx.socket,
                                                                ctx.is_dual_stack,
                                                                &nbuf[..plen],
                                                                peer,
                                                                #[cfg(test)]
                                                                None,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                            if rx_tracker.needs_pli {
                                                rx_tracker.needs_pli = false;
                                                if let Some(peer) = ctx.ice.active_peer() {
                                                    let mut pbuf = [0u8; 64];
                                                    if let Ok(plen_raw) = build_rtcp_pli(
                                                        ctx.video_ssrc,
                                                        hdr.ssrc,
                                                        &mut pbuf,
                                                    ) {
                                                        if let Ok(plen) = srtp_ctx
                                                            .protect_rtcp_in_place(
                                                                &mut pbuf, plen_raw,
                                                            )
                                                        {
                                                            let _ = try_send_udp(
                                                                &ctx.socket,
                                                                ctx.is_dual_stack,
                                                                &pbuf[..plen],
                                                                peer,
                                                                #[cfg(test)]
                                                                None,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        PacketKind::Rtcp => {
                            if let Some(ref mut srtp_ctx) = srtp {
                                if let Ok(plain_len) = srtp_ctx.unprotect_rtcp_in_place(pkt, n) {
                                    let plain = &pkt[..plain_len];
                                    let rtcp_ev = parse_rtcp_compound(
                                        plain,
                                        ctx.video_ssrc,
                                        unix_now_us(),
                                        Some(&mut fir_state),
                                    );

                                    if rtcp_ev.got_sr {
                                        rx_tracker.on_sr(rtcp_ev.sr_ntp_mid, cur_us);
                                    }
                                    if let Some(rtt) = rtcp_ev.rtt_ms {
                                        if rtt > 0.0 {
                                            io_rtt_ms = rtt;
                                            stats.rtt_ms = rtt;
                                        }
                                    }
                                    if rtcp_ev.got_nack && !rtcp_ev.nack_seqs.is_empty() {
                                        if let Some(peer) = ctx.ice.active_peer() {
                                            let pacer_params =
                                                TokenBucketPacer::compute_params(&bwe, io_rtt_ms);
                                            let mut rtx_out = [0u8; SLAB_SLOT_SIZE];
                                            let rtx_count = rtp_history.process_nack(
                                                &rtcp_ev.nack_seqs,
                                                negotiated_rtx_pt,
                                                ctx.rtx_ssrc,
                                                &mut rtx_seq,
                                                &mut twcc_seq,
                                                cur_ms,
                                                |raw_rtx, stamped_twcc| {
                                                    let rlen = raw_rtx.len();
                                                    if rlen + SRTP_AUTH_TAG_LEN > rtx_out.len() {
                                                        return false;
                                                    }
                                                    rtx_out[..rlen].copy_from_slice(raw_rtx);
                                                    let Ok(plen) = srtp_ctx
                                                        .protect_rtp_in_place(&mut rtx_out, rlen)
                                                    else {
                                                        return false;
                                                    };
                                                    match try_send_udp(
                                                        &ctx.socket,
                                                        ctx.is_dual_stack,
                                                        &rtx_out[..plen],
                                                        peer,
                                                        #[cfg(test)]
                                                        None,
                                                    ) {
                                                        SendOutcome::Sent(sent_n) => {
                                                            if let Some(tseq) = stamped_twcc {
                                                                bwe.on_packet_sent(
                                                                    tseq,
                                                                    cur_us as i64,
                                                                    sent_n as u16,
                                                                    true,
                                                                );
                                                            }
                                                            pacer.deduct_rtx(
                                                                sent_n,
                                                                pacer_params.max_burst_bytes,
                                                            );
                                                            stats.bytes_sent = stats
                                                                .bytes_sent
                                                                .saturating_add(sent_n as u64);
                                                            true
                                                        }
                                                        _ => false,
                                                    }
                                                },
                                            );
                                            stats.rtx_sent =
                                                stats.rtx_sent.saturating_add(rtx_count as u64);
                                        }
                                    }
                                    if let Some((tw_start, tw_end)) = rtcp_ev.twcc_range {
                                        if let Ok(maybe_bps) = bwe
                                            .on_twcc_feedback(&plain[tw_start..tw_end], cur_us as i64)
                                        {
                                            stats.acked_bitrate_bps = bwe.acked_bps.max(0.0) as u64;
                                            stats.loss_rate = bwe.last_loss_rate;
                                            stats.target_bitrate_bps = bwe.target_bps as u64;
                                            if let Some(new_bps) = maybe_bps {
                                                notify_bitrate(
                                                    &ctx.shared,
                                                    &mut stats,
                                                    &mut prev_notified_bps,
                                                    new_bps as u64,
                                                );
                                            }
                                        }
                                    }
                                    if rtcp_ev.got_pli || rtcp_ev.got_fir {
                                        if cur_ms.saturating_sub(last_kf_req_ms)
                                            >= KEYFRAME_DEBOUNCE_MS
                                        {
                                            last_kf_req_ms = cur_ms;
                                            ctx.shared
                                                .keyframe_requested
                                                .store(true, Ordering::Release);
                                        }
                                    }
                                }
                            }
                        }
                        PacketKind::Unknown => {}
                    }
                }
            }
            LoopEvent::Udp(Err(_)) => {}

            LoopEvent::DtlsOut(Some(dgram)) => {
                if let Some(peer) = ctx.ice.active_peer() {
                    let _ = try_send_udp(
                        &ctx.socket,
                        ctx.is_dual_stack,
                        &dgram,
                        peer,
                        #[cfg(test)]
                        ctx.config.test_drop_tx.as_ref(),
                    );
                    stats.bytes_sent = stats.bytes_sent.saturating_add(dgram.len() as u64);
                }
            }
            LoopEvent::DtlsOut(None) => {
                dtls_out_rx = None;
            }

            LoopEvent::DtlsReady(res) => {
                dtls_ready_rx = None;
                match res {
                    Ok(Ok(ready)) => match SrtpContext::new(&ready.srtp_keys) {
                        Ok(sctx) => {
                            srtp = Some(sctx);
                            dtls_session = Some(ready.dtls);
                            dtls_app_tx = Some(ready.app_tx);
                            dtls_app_rx = Some(ready.app_rx);
                            dtls_child_tasks = ready.tasks;
                            ctx.ice.set_dtls_connected(true, cur_ms);
                            if let Some(ref tx) = dtls_app_tx {
                                let mut send_sctp = make_sctp_sender(tx);
                                sctp.start(cur_ms, &mut send_sctp);
                            }
                        }
                        Err(_) => {
                            ctx.shared.disconnected.store(true, Ordering::Release);
                            break;
                        }
                    },
                    _ => {
                        ctx.shared.disconnected.store(true, Ordering::Release);
                        break;
                    }
                }
            }

            LoopEvent::AppPermit => {
                drain_pending_app_deliveries(&ctx.app_tx, &mut pending_app_deliveries);
            }

            LoopEvent::DtlsApp(Some(sctp_pkt)) => {
                if let Some(ref tx) = dtls_app_tx {
                    let mut send_sctp = make_sctp_sender(tx);
                    let _ = sctp.feed_packet(&sctp_pkt, cur_ms, &mut send_sctp);
                    handle_sctp_events(
                        &mut sctp,
                        sctp_is_client,
                        &mut sctp_channels_opened,
                        cur_ms,
                        &mut send_sctp,
                        &ctx.shared,
                        &ctx.app_tx,
                        &mut pending_app_deliveries,
                        &mut stats,
                    );
                    flush_pending_sctp(
                        &mut sctp,
                        &mut pending_input_msgs,
                        &mut pending_mouse_msgs,
                        cur_ms,
                        &mut send_sctp,
                        &mut stats,
                    );
                }
            }
            LoopEvent::DtlsApp(None) => {
                ctx.shared.disconnected.store(true, Ordering::Release);
                break;
            }

            LoopEvent::Cmd(Some(cmd)) => match cmd {
                SessionCommand::SendGenericVideo {
                    payload,
                    rtp_ts,
                    is_keyframe,
                    codec_id,
                } => {
                    video_sender.pt = DEFAULT_GENERIC_PT;
                    let mut sink = SlabSink::new(&mut tx_slab, cur_ms);
                    if video_sender
                        .packetize_generic_frame(&payload, rtp_ts, is_keyframe, codec_id, &mut sink)
                        .is_ok()
                    {
                        video_sender.last_rtp_mono_ms = cur_ms;
                    }
                }
                SessionCommand::SendH264 {
                    frame,
                    is_avcc,
                    rtp_ts,
                    is_keyframe,
                    sps,
                    pps,
                } => {
                    video_sender.pt = negotiated_video_pt;
                    let mut sink = SlabSink::new(&mut tx_slab, cur_ms);
                    if video_sender
                        .packetize_h264(
                            &frame,
                            is_avcc,
                            rtp_ts,
                            is_keyframe,
                            sps.as_deref(),
                            pps.as_deref(),
                            &mut sink,
                        )
                        .is_ok()
                    {
                        video_sender.last_rtp_mono_ms = cur_ms;
                    }
                }
                SessionCommand::SendH265 {
                    frame,
                    is_hvcc,
                    rtp_ts,
                    is_keyframe,
                    vps,
                    sps,
                    pps,
                } => {
                    video_sender.pt = negotiated_video_pt;
                    let mut sink = SlabSink::new(&mut tx_slab, cur_ms);
                    if video_sender
                        .packetize_h265(
                            &frame,
                            is_hvcc,
                            rtp_ts,
                            is_keyframe,
                            vps.as_deref(),
                            sps.as_deref(),
                            pps.as_deref(),
                            &mut sink,
                        )
                        .is_ok()
                    {
                        video_sender.last_rtp_mono_ms = cur_ms;
                    }
                }
                SessionCommand::SendAudio {
                    payload,
                    rtp_ts_48khz,
                } => {
                    if audio_ring.push(&payload, rtp_ts_48khz).is_err() {
                        // Oversized RustDesk protobuf AudioFrame falls back cleanly to ordered SCTP.
                        pending_input_msgs.push_back(payload);
                    }
                }
                SessionCommand::SendMouse { payload } => {
                    if payload.len() <= SCTP_MAX_CHUNK_PAYLOAD {
                        pending_mouse_msgs.push_back(payload);
                    } else {
                        pending_input_msgs.push_back(payload);
                    }
                }
                SessionCommand::SendInput { payload } => {
                    pending_input_msgs.push_back(payload);
                }
                SessionCommand::RequestKeyframe => {
                    if let (Some(ref mut srtp_ctx), Some(peer)) = (&mut srtp, ctx.ice.active_peer())
                    {
                        let mut pbuf = [0u8; 64];
                        let media_ssrc = if remote_video_ssrc != 0 {
                            remote_video_ssrc
                        } else {
                            ctx.video_ssrc
                        };
                        if let Ok(plen_raw) = build_rtcp_pli(ctx.video_ssrc, media_ssrc, &mut pbuf)
                        {
                            if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut pbuf, plen_raw) {
                                let _ = try_send_udp(
                                    &ctx.socket,
                                    ctx.is_dual_stack,
                                    &pbuf[..plen],
                                    peer,
                                    #[cfg(test)]
                                    None,
                                );
                            }
                        }
                    }
                }
                SessionCommand::Close => {
                    ctx.shared.disconnected.store(true, Ordering::Release);
                    break;
                }
            },
            LoopEvent::Cmd(None) => {
                ctx.shared.disconnected.store(true, Ordering::Release);
                break;
            }

            LoopEvent::Tick => {
                pacer_wakeup_at = None;
            }
        }

        // Non-starvable periodic control/feedback tick: runs whenever the persistent
        // deadline has elapsed, even under continuous UDP/command saturation.
        let now_tok = tokio::time::Instant::now();
        if now_tok >= next_periodic_at {
            let period = if ctx.shared.connected.load(Ordering::Acquire) {
                Duration::from_millis(10)
            } else {
                Duration::from_millis(5)
            };
            next_periodic_at = now_tok + period;

            if !ctx.ice.check_consent_freshness(cur_ms) {
                ctx.shared.disconnected.store(true, Ordering::Release);
                break;
            }
            for (dest, pkt) in ctx.ice.poll_outbound_checks(cur_ms, cur_us) {
                let _ = try_send_udp(
                    &ctx.socket,
                    ctx.is_dual_stack,
                    &pkt,
                    dest,
                    #[cfg(test)]
                    None,
                );
            }
            if let Some(ref tx) = dtls_app_tx {
                let mut send_sctp = make_sctp_sender(tx);
                sctp.tick(cur_ms, &mut send_sctp);
                handle_sctp_events(
                    &mut sctp,
                    sctp_is_client,
                    &mut sctp_channels_opened,
                    cur_ms,
                    &mut send_sctp,
                    &ctx.shared,
                    &ctx.app_tx,
                    &mut pending_app_deliveries,
                    &mut stats,
                );
            }

            // Periodic RTCP SR (500 ms), RR (500 ms), TWCC feedback (50 ms), and due NACK retries
            if let (Some(ref mut srtp_ctx), Some(peer)) = (&mut srtp, ctx.ice.active_peer()) {
                if cur_ms.saturating_sub(last_sr_ms) >= RTCP_SR_INTERVAL_MS {
                    last_sr_ms = cur_ms;
                    let now_unix = unix_now_us();
                    if video_sender.packets_sent > 0 {
                        let mut sbuf = [0u8; 64];
                        if let Ok(slen) = build_rtcp_sr(&video_sender, now_unix, cur_ms, &mut sbuf)
                        {
                            if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut sbuf, slen) {
                                let _ = try_send_udp(
                                    &ctx.socket,
                                    ctx.is_dual_stack,
                                    &sbuf[..plen],
                                    peer,
                                    #[cfg(test)]
                                    None,
                                );
                            }
                        }
                    }
                    if audio_sender.packets_sent > 0 {
                        let mut abuf = [0u8; 64];
                        if let Ok(alen) = build_rtcp_sr_clock(
                            &audio_sender,
                            48_000,
                            now_unix,
                            cur_ms,
                            &mut abuf,
                        ) {
                            if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut abuf, alen) {
                                let _ = try_send_udp(
                                    &ctx.socket,
                                    ctx.is_dual_stack,
                                    &abuf[..plen],
                                    peer,
                                    #[cfg(test)]
                                    None,
                                );
                            }
                        }
                    }
                }

                if remote_video_ssrc != 0
                    && cur_ms.saturating_sub(last_rr_ms) >= RTCP_SR_INTERVAL_MS
                {
                    last_rr_ms = cur_ms;
                    let rb = rx_tracker.build_report_block(remote_video_ssrc, cur_us);
                    let mut rbuf = [0u8; 64];
                    if let Ok(rlen) = build_rtcp_rr(ctx.video_ssrc, &rb, &mut rbuf) {
                        if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut rbuf, rlen) {
                            let _ = try_send_udp(
                                &ctx.socket,
                                ctx.is_dual_stack,
                                &rbuf[..plen],
                                peer,
                                #[cfg(test)]
                                None,
                            );
                        }
                    }
                }

                if cur_ms.saturating_sub(last_twcc_fb_ms) >= TWCC_FEEDBACK_INTERVAL_MS {
                    last_twcc_fb_ms = cur_ms;
                    let mut tbuf = [0u8; 1200];
                    let media_ssrc = if remote_video_ssrc != 0 {
                        remote_video_ssrc
                    } else {
                        ctx.video_ssrc
                    };
                    if let Some(tlen) =
                        twcc_rx.build_feedback(ctx.video_ssrc, media_ssrc, &mut tbuf[..1150])
                    {
                        if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut tbuf, tlen) {
                            let _ = try_send_udp(
                                &ctx.socket,
                                ctx.is_dual_stack,
                                &tbuf[..plen],
                                peer,
                                #[cfg(test)]
                                None,
                            );
                        }
                    }
                }

                if remote_video_ssrc != 0 && rx_tracker.missing_count() > 0 {
                    let nack_cooldown = nack_cooldown_for_rtt(io_rtt_ms);
                    let missing = rx_tracker.collect_nack_list(cur_ms, nack_cooldown);
                    if !missing.is_empty() {
                        let mut nbuf = [0u8; 1024];
                        if let Ok(nlen) =
                            build_rtcp_nack(ctx.video_ssrc, remote_video_ssrc, &missing, &mut nbuf)
                        {
                            if let Ok(plen) = srtp_ctx.protect_rtcp_in_place(&mut nbuf, nlen) {
                                let _ = try_send_udp(
                                    &ctx.socket,
                                    ctx.is_dual_stack,
                                    &nbuf[..plen],
                                    peer,
                                    #[cfg(test)]
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Flush pending SCTP messages if established
        if let Some(ref tx) = dtls_app_tx {
            let mut send_sctp = make_sctp_sender(tx);
            flush_pending_sctp(
                &mut sctp,
                &mut pending_input_msgs,
                &mut pending_mouse_msgs,
                cur_ms,
                &mut send_sctp,
                &mut stats,
            );
        }

        // Priority Audio drain BEFORE video pacer
        if let (Some(ref mut srtp_ctx), Some(peer)) = (&mut srtp, ctx.ice.active_peer()) {
            let mut apkt = [0u8; 544];
            while let Some(slot) = audio_ring.peek() {
                let pay_len = slot.len as usize;
                if let Ok(raw_len) = audio_sender.packetize_opus(
                    &slot.data[..pay_len],
                    slot.rtp_ts,
                    cur_ms,
                    &mut apkt,
                ) {
                    if let Ok(plen) = srtp_ctx.protect_rtp_in_place(&mut apkt, raw_len) {
                        if let SendOutcome::Sent(sent_n) = try_send_udp(
                            &ctx.socket,
                            ctx.is_dual_stack,
                            &apkt[..plen],
                            peer,
                            #[cfg(test)]
                            ctx.config.test_drop_tx.as_ref(),
                        ) {
                            stats.audio_tx_pkts = stats.audio_tx_pkts.saturating_add(1);
                            stats.bytes_sent = stats.bytes_sent.saturating_add(sent_n as u64);
                        }
                    }
                }
                audio_ring.release();
            }

            // Drain Video TX slab through TokenBucketPacer
            if !tx_slab.is_empty() {
                let mut sent_twcc_events: Vec<(u16, u16)> = Vec::new();
                let drain = pacer.drain_slab(
                    &mut tx_slab,
                    &bwe,
                    io_rtt_ms,
                    cur_us,
                    cur_ms,
                    |slot_idx, slot_buf, raw_len, hdr_len, twcc_off| {
                        let send_len = if protected_slot_idx == Some(slot_idx) {
                            protected_slot_len
                        } else {
                            if raw_len < 12 || raw_len + SRTP_AUTH_TAG_LEN > SLAB_SLOT_SIZE {
                                return SendOutcome::FatalDrop;
                            }
                            rtp_history.record(&slot_buf[..raw_len], hdr_len, twcc_off, cur_ms);
                            let cand_twcc = twcc_seq;
                            let has_twcc = stamp_twcc_seq(&mut slot_buf[..raw_len], twcc_off, cand_twcc);
                            let Ok(plen) = srtp_ctx.protect_rtp_in_place(slot_buf, raw_len) else {
                                return SendOutcome::FatalDrop;
                            };
                            if has_twcc {
                                twcc_seq = cand_twcc.wrapping_add(1);
                                protected_slot_twcc = Some(cand_twcc);
                            } else {
                                protected_slot_twcc = None;
                            }
                            protected_slot_idx = Some(slot_idx);
                            protected_slot_len = plen;
                            plen
                        };

                        let outcome = try_send_udp(
                            &ctx.socket,
                            ctx.is_dual_stack,
                            &slot_buf[..send_len],
                            peer,
                            #[cfg(test)]
                            ctx.config.test_drop_tx.as_ref(),
                        );
                        match outcome {
                            SendOutcome::Sent(sent_n) => {
                                if let Some(tseq) = protected_slot_twcc.take() {
                                    sent_twcc_events.push((tseq, sent_n as u16));
                                }
                                protected_slot_idx = None;
                                protected_slot_len = 0;
                            }
                            SendOutcome::FatalDrop => {
                                protected_slot_idx = None;
                                protected_slot_len = 0;
                                protected_slot_twcc = None;
                            }
                            SendOutcome::WouldBlock | SendOutcome::NoBufs => {}
                        }
                        outcome
                    },
                );
                for (tseq, sz) in sent_twcc_events {
                    bwe.on_packet_sent(tseq, cur_us as i64, sz, false);
                }

                stats.video_tx_pkts = stats.video_tx_pkts.saturating_add(drain.sent_packets);
                stats.bytes_sent = stats.bytes_sent.saturating_add(drain.sent_bytes);
                stats.pacer_drops = tx_slab.drops();
                if drain.dropped_packets > 0 {
                    protected_slot_idx = None;
                    protected_slot_len = 0;
                    protected_slot_twcc = None;
                }
                if drain.request_keyframe {
                    protected_slot_idx = None;
                    protected_slot_len = 0;
                    protected_slot_twcc = None;
                    if cur_ms.saturating_sub(last_kf_req_ms) >= KEYFRAME_DEBOUNCE_MS {
                        last_kf_req_ms = cur_ms;
                        ctx.shared.keyframe_requested.store(true, Ordering::Release);
                    }
                }
                pacer_wakeup_at = if !tx_slab.is_empty() {
                    let now_p = tokio::time::Instant::now();
                    match drain.backpressure {
                        PacerBackpressure::Paced => {
                            Some(now_p + Duration::from_micros(drain.next_wait_us.max(200)))
                        }
                        PacerBackpressure::NoBufs | PacerBackpressure::WouldBlock => {
                            Some(now_p + Duration::from_millis(2))
                        }
                        PacerBackpressure::None => None,
                    }
                } else {
                    None
                };
            } else {
                pacer_wakeup_at = None;
            }
        }

        // Publish updated stats snapshot
        stats.connected = ctx.shared.connected.load(Ordering::Acquire);
        if let Ok(mut g) = ctx.shared.stats.lock() {
            *g = stats.clone();
        }
    }

    for h in dtls_child_tasks {
        h.abort();
    }
    if let Some(dtls) = dtls_session.take() {
        let _ = tokio::time::timeout(Duration::from_millis(100), dtls.close()).await;
    }
    dtls_conn.close_channel();
    ctx.shared.connected.store(false, Ordering::Release);
    ctx.shared.disconnected.store(true, Ordering::Release);
    ctx.shared.connected_notify.notify_waiters();
    ctx.shared.unregister_pacer_session();
}

fn nack_cooldown_for_rtt(rtt_ms: f64) -> u64 {
    if rtt_ms.is_finite() && rtt_ms > 0.0 {
        ((rtt_ms * 1.25).ceil() as u64).clamp(NACK_COOLDOWN_MS, 150)
    } else {
        NACK_COOLDOWN_MS
    }
}

fn try_send_lossy(app_tx: &mpsc::Sender<BytesMut>, data: BytesMut) {
    if app_tx.capacity() > APP_TX_RELIABLE_RESERVE {
        let _ = app_tx.try_send(data);
    }
}

fn deliver_reliable(
    app_tx: &mpsc::Sender<BytesMut>,
    pending: &mut VecDeque<BytesMut>,
    data: BytesMut,
) {
    if pending.is_empty() {
        match app_tx.try_send(data) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(d)) => pending.push_back(d),
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    } else {
        pending.push_back(data);
    }
}

fn drain_pending_app_deliveries(
    app_tx: &mpsc::Sender<BytesMut>,
    pending: &mut VecDeque<BytesMut>,
) {
    while let Some(msg) = pending.pop_front() {
        match app_tx.try_send(msg) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(d)) => {
                pending.push_front(d);
                break;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                pending.clear();
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deliver_video_rtp(
    pkt: &[u8],
    hdr: &super::rtp_rtcp::RtpHeader,
    codec: VideoCodec,
    generic_reorder: &mut GenericReorderBuffer,
    generic_dep: &mut GenericFrameDepacketizer,
    h264_dep: &mut H264Depacketizer,
    h265_dep: &mut H265Depacketizer,
    app_tx: &mpsc::Sender<BytesMut>,
) {
    let maybe_bytes = if hdr.pt == DEFAULT_GENERIC_PT {
        generic_reorder.insert(pkt, hdr, generic_dep)
    } else {
        match codec {
            VideoCodec::H264 => h264_dep
                .push_rtp(pkt, hdr)
                .map(|f| BytesMut::from(f.data.as_slice())),
            VideoCodec::H265 => h265_dep
                .push_rtp(pkt, hdr)
                .map(|f| BytesMut::from(f.data.as_slice())),
        }
    };
    if let Some(frame_bytes) = maybe_bytes {
        try_send_lossy(app_tx, frame_bytes);
    }
}

fn notify_bitrate(
    shared: &SharedState,
    stats: &mut TailRtcStats,
    prev_notified_bps: &mut u64,
    new_bps: u64,
) {
    let prev = *prev_notified_bps;
    *prev_notified_bps = new_bps;
    stats.target_bitrate_bps = new_bps;
    shared.target_bitrate_bps.store(new_bps, Ordering::Release);
    if let Some(ref pacer) = shared.http_pacer {
        pacer.note_bitrate_change(prev, new_bps);
    }
}

fn make_sctp_sender(
    tx: &mpsc::UnboundedSender<Vec<u8>>,
) -> impl FnMut(&[u8]) -> SctpSendResult + '_ {
    move |pkt: &[u8]| match tx.send(pkt.to_vec()) {
        Ok(()) => SctpSendResult::Sent(pkt.len()),
        Err(_) => SctpSendResult::Error,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_sctp_events(
    sctp: &mut SctpEndpoint,
    is_client: bool,
    channels_opened: &mut bool,
    cur_ms: u64,
    send_sctp: &mut impl FnMut(&[u8]) -> SctpSendResult,
    shared: &SharedState,
    app_tx: &mpsc::Sender<BytesMut>,
    pending_app_deliveries: &mut VecDeque<BytesMut>,
    stats: &mut TailRtcStats,
) {
    while let Some(ev) = sctp.poll_event() {
        match ev {
            SctpEvent::Established => {
                if is_client && !*channels_opened {
                    *channels_opened = true;
                    let _ = sctp.open_input_channel(INPUT_STREAM_ID, cur_ms, send_sctp);
                    let _ = sctp.open_mouse_channel(MOUSE_STREAM_ID, cur_ms, send_sctp);
                }
            }
            SctpEvent::DataChannelOpen { label, .. } => {
                if label == "input" || sctp.is_dc_open() {
                    shared.connected.store(true, Ordering::Release);
                    stats.connected = true;
                    shared.connected_notify.notify_waiters();
                }
            }
            SctpEvent::DataChannelAck { stream_id } => {
                if stream_id == INPUT_STREAM_ID || sctp.is_dc_open() {
                    shared.connected.store(true, Ordering::Release);
                    stats.connected = true;
                    shared.connected_notify.notify_waiters();
                }
            }
            SctpEvent::DataChannelMessage { data, .. } => {
                deliver_reliable(app_tx, pending_app_deliveries, BytesMut::from(data.as_slice()));
            }
            SctpEvent::Closed => {
                shared.disconnected.store(true, Ordering::Release);
                shared.connected_notify.notify_waiters();
            }
        }
    }
}

fn flush_pending_sctp(
    sctp: &mut SctpEndpoint,
    pending_input: &mut VecDeque<Bytes>,
    pending_mouse: &mut VecDeque<Bytes>,
    cur_ms: u64,
    send_sctp: &mut impl FnMut(&[u8]) -> SctpSendResult,
    stats: &mut TailRtcStats,
) {
    if !sctp.is_established() {
        return;
    }
    while let Some(msg) = pending_mouse.front() {
        match sctp.send_unordered_unreliable(MOUSE_STREAM_ID, SCTP_PPID_BINARY, msg, cur_ms, send_sctp)
        {
            Ok(()) => {
                pending_mouse.pop_front();
                stats.mouse_tx_msgs = stats.mouse_tx_msgs.saturating_add(1);
            }
            Err(SctpError::MessageTooLarge) => {
                pending_mouse.pop_front();
            }
            Err(_) => break,
        }
    }
    if !sctp.is_dc_open() {
        return;
    }
    let sid = sctp.default_dc_stream_id();
    while let Some(msg) = pending_input.front() {
        match sctp.send_message(sid, SCTP_PPID_BINARY, msg, cur_ms, send_sctp) {
            Ok(()) => {
                pending_input.pop_front();
                stats.input_tx_msgs = stats.input_tx_msgs.saturating_add(1);
            }
            Err(SctpError::MessageTooLarge) => {
                pending_input.pop_front();
            }
            Err(_) => break,
        }
    }
}

fn spawn_dtls_handshake(
    role: DtlsRole,
    identity: DtlsIdentity,
    expected_fp: String,
    conn: Arc<ChannelDatagramConn>,
) -> oneshot::Receiver<Result<DtlsReady, String>> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let res = DtlsSession::handshake(role, &identity, &expected_fp, conn).await;
        match res {
            Ok(dtls) => {
                let srtp_keys = dtls.srtp_keys().clone();
                let dtls_arc = Arc::new(dtls);
                let (app_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let (read_tx, app_rx) = mpsc::unbounded_channel::<Vec<u8>>();

                let dtls_r = Arc::clone(&dtls_arc);
                let r_task = tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match dtls_r.read_app_data(&mut buf, None).await {
                            Ok(n) if n > 0 => {
                                if read_tx.send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                });

                let dtls_w = Arc::clone(&dtls_arc);
                let w_task = tokio::spawn(async move {
                    while let Some(pkt) = write_rx.recv().await {
                        if dtls_w.write_app_data(&pkt, None).await.is_err() {
                            break;
                        }
                    }
                });

                let _ = tx.send(Ok(DtlsReady {
                    dtls: dtls_arc,
                    srtp_keys,
                    app_tx,
                    app_rx,
                    tasks: vec![r_task, w_task],
                }));
            }
            Err(e) => {
                let _ = tx.send(Err(e.to_string()));
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    async fn connect_pair(
        host_cfg: TailRtcConfig,
        client_cfg: TailRtcConfig,
    ) -> (TailRtcSession, TailRtcSession) {
        let mut host = TailRtcSession::new(host_cfg).unwrap();
        let mut client = TailRtcSession::new(client_cfg).unwrap();
        let offer = client.create_offer(&["127.0.0.1".to_string()]).unwrap();
        let answer = host
            .handle_offer(&offer, &["127.0.0.1".to_string()])
            .unwrap();
        client.apply_answer(&answer).unwrap();

        tokio::try_join!(
            host.wait_connected(Duration::from_secs(5)),
            client.wait_connected(Duration::from_secs(5))
        )
        .unwrap();
        (host, client)
    }

    #[tokio::test]
    async fn test_live_udp_loopback_all_lanes() {
        let pacer = Arc::new(HttpTransferPacer::new());
        let (mut host, mut client) = connect_pair(
            TailRtcConfig {
                role: SessionRole::Host,
                http_pacer: Some(Arc::clone(&pacer)),
                ..Default::default()
            },
            TailRtcConfig {
                role: SessionRole::Client,
                ..Default::default()
            },
        )
        .await;

        assert_eq!(pacer.snapshot().active_sessions, 1);

        // Video (multi-packet generic frame), Audio, InputControl, MouseUnreliable
        let video_payload = Bytes::from(vec![0xABu8; 4500]);
        let audio_payload = Bytes::from_static(b"opus-frame-48khz");
        let input_payload = Bytes::from_static(b"rustdesk-input-ctrl");
        let mouse_payload = Bytes::from_static(b"\x01\x00\x64\x00\xc8\x00\x01\x00\x00\x00");

        host.send_lane(SessionLane::Video, video_payload.clone())
            .await
            .unwrap();
        host.send_lane(SessionLane::Audio, audio_payload.clone())
            .await
            .unwrap();
        client
            .send_lane(SessionLane::InputControl, input_payload.clone())
            .await
            .unwrap();
        client
            .send_lane(SessionLane::MouseUnreliable, mouse_payload.clone())
            .await
            .unwrap();

        let mut client_got = Vec::new();
        for _ in 0..2 {
            let msg = tokio::time::timeout(Duration::from_secs(3), client.recv())
                .await
                .unwrap()
                .unwrap();
            client_got.push(msg.freeze());
        }
        assert!(client_got.contains(&video_payload));
        assert!(client_got.contains(&audio_payload));

        let mut host_got = Vec::new();
        for _ in 0..2 {
            let msg = tokio::time::timeout(Duration::from_secs(3), host.recv())
                .await
                .unwrap()
                .unwrap();
            host_got.push(msg.freeze());
        }
        assert!(host_got.contains(&input_payload));
        assert!(host_got.contains(&mouse_payload));

        let hstats = host.stats();
        assert!(hstats.connected);
        assert!(hstats.video_tx_pkts >= 4);
        assert!(hstats.audio_tx_pkts >= 1);
        assert!(hstats.bytes_sent > 4500);

        host.close();
        client.close();
    }

    #[tokio::test]
    async fn test_simulated_udp_loss_rtx_recovery_and_zero_hol_mouse() {
        let rtp_seen = Arc::new(AtomicU32::new(0));
        let rtp_seen_c = Arc::clone(&rtp_seen);
        // Drop the 2nd video RTP packet sent by host to prove RFC 4588 RTX recovers the frame.
        let drop_host_rtp = Arc::new(move |pkt: &[u8]| -> bool {
            if demux_packet(pkt) == PacketKind::Rtp {
                let n = rtp_seen_c.fetch_add(1, Ordering::Relaxed) + 1;
                return n == 2;
            }
            false
        });

        let (mut host, mut client) = connect_pair(
            TailRtcConfig {
                role: SessionRole::Host,
                test_drop_tx: Some(drop_host_rtp),
                ..Default::default()
            },
            TailRtcConfig {
                role: SessionRole::Client,
                ..Default::default()
            },
        )
        .await;

        let video_frame = Bytes::from((0..4000).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
        host.send_lane(SessionLane::Video, video_frame.clone())
            .await
            .unwrap();

        let got_frame = tokio::time::timeout(Duration::from_secs(3), client.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_frame.as_ref(), video_frame.as_ref());

        // Confirm RTX actually fired to recover the dropped RTP packet.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            host.stats().rtx_sent >= 1,
            "expected RTX retransmission, stats={:?}",
            host.stats()
        );

        // Now verify zero-HoL mouse delivery: send two mouse updates and an input message.
        let m1 = Bytes::from_static(b"MOUSE_MOVE_1");
        let m2 = Bytes::from_static(b"MOUSE_MOVE_2");
        client
            .send_lane(SessionLane::MouseUnreliable, m1.clone())
            .await
            .unwrap();
        client
            .send_lane(SessionLane::MouseUnreliable, m2.clone())
            .await
            .unwrap();
        let mut received = Vec::new();
        for _ in 0..2 {
            let m = tokio::time::timeout(Duration::from_secs(2), host.recv())
                .await
                .unwrap()
                .unwrap();
            received.push(m.freeze());
        }
        assert!(received.contains(&m1) && received.contains(&m2));

        host.close();
        client.close();
    }

    #[tokio::test]
    async fn test_cross_layer_bwe_drop_triggers_http_pacer_yield() {
        let pacer = Arc::new(HttpTransferPacer::new());
        let shared = SharedState::new(10_000_000, Some(Arc::clone(&pacer)));
        shared.register_pacer_session();
        assert_eq!(pacer.current_cap_bps(), 0);

        let mut stats = TailRtcStats::default();
        let mut prev_bps = 10_000_000u64;
        // 10% bitrate drop triggers HttpTransferPacer yield cap (2 MiB/s)
        notify_bitrate(&shared, &mut stats, &mut prev_bps, 9_000_000);
        assert_eq!(shared.target_bitrate_bps.load(Ordering::Acquire), 9_000_000);
        assert!(pacer.current_cap_bps() > 0);
        assert_eq!(pacer.snapshot().congestion_events, 1);
    }

    #[tokio::test]
    async fn test_oversized_sctp_rejected_and_does_not_wedge_queue() {
        let (mut host, mut client) = connect_pair(
            TailRtcConfig {
                role: SessionRole::Host,
                ..Default::default()
            },
            TailRtcConfig {
                role: SessionRole::Client,
                ..Default::default()
            },
        )
        .await;

        let oversized = Bytes::from(vec![0x42u8; SCTP_MAX_MSG_SIZE + 1]);
        assert!(client
            .send_lane(SessionLane::InputControl, oversized.clone())
            .await
            .is_err());
        assert!(client
            .send_lane(SessionLane::MouseUnreliable, oversized.clone())
            .await
            .is_err());
        assert!(client
            .send_lane(SessionLane::FileTransfer, oversized.clone())
            .await
            .is_err());
        assert!(client
            .send_lane(SessionLane::Audio, oversized)
            .await
            .is_err());

        // Subsequent valid reliable input must still deliver cleanly.
        let ok_msg = Bytes::from_static(b"after-oversized-still-ok");
        client
            .send_lane(SessionLane::InputControl, ok_msg.clone())
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), host.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_ref(), ok_msg.as_ref());

        // Directly verify flush_pending_sctp drops oversized entries instead of wedging.
        let mut cli_ep = SctpEndpoint::new(SctpConfig {
            is_client: true,
            ..Default::default()
        });
        let mut srv_ep = SctpEndpoint::new(SctpConfig {
            is_client: false,
            ..Default::default()
        });
        let mut c2s: VecDeque<Vec<u8>> = VecDeque::new();
        let mut s2c: VecDeque<Vec<u8>> = VecDeque::new();
        let mut push_c = |p: &[u8]| {
            c2s.push_back(p.to_vec());
            SctpSendResult::Sent(p.len())
        };
        cli_ep.start(0, &mut push_c);
        for step in 0..20u64 {
            let t = step * 5;
            while let Some(p) = c2s.pop_front() {
                let mut push_s = |o: &[u8]| {
                    s2c.push_back(o.to_vec());
                    SctpSendResult::Sent(o.len())
                };
                let _ = srv_ep.feed_packet(&p, t, &mut push_s);
            }
            while let Some(p) = s2c.pop_front() {
                let mut push_c2 = |o: &[u8]| {
                    c2s.push_back(o.to_vec());
                    SctpSendResult::Sent(o.len())
                };
                let _ = cli_ep.feed_packet(&p, t, &mut push_c2);
            }
            if cli_ep.is_established() && !cli_ep.is_dc_open() {
                let mut push_c3 = |o: &[u8]| {
                    c2s.push_back(o.to_vec());
                    SctpSendResult::Sent(o.len())
                };
                let _ = cli_ep.open_input_channel(INPUT_STREAM_ID, t, &mut push_c3);
            }
        }
        assert!(cli_ep.is_dc_open());

        let mut pending_in = VecDeque::new();
        let mut pending_mouse = VecDeque::new();
        pending_in.push_back(Bytes::from(vec![0x99u8; SCTP_MAX_MSG_SIZE + 8]));
        pending_in.push_back(Bytes::from_static(b"valid-after-drop"));
        let mut st = TailRtcStats::default();
        let mut out_pkts = 0usize;
        let mut send_fn = |p: &[u8]| {
            out_pkts += 1;
            SctpSendResult::Sent(p.len())
        };
        flush_pending_sctp(
            &mut cli_ep,
            &mut pending_in,
            &mut pending_mouse,
            200,
            &mut send_fn,
            &mut st,
        );
        assert!(pending_in.is_empty());
        assert_eq!(st.input_tx_msgs, 1);
        assert!(out_pkts >= 1);

        host.close();
        client.close();
    }

    #[test]
    fn test_lossy_backpressure_reserves_headroom_and_reliable_never_drops() {
        let (app_tx, mut app_rx) = mpsc::channel::<BytesMut>(128);
        let mut pending: VecDeque<BytesMut> = VecDeque::new();

        // Flood lossy media packets; must stop once only APP_TX_RELIABLE_RESERVE slots remain.
        for i in 0..500u32 {
            try_send_lossy(&app_tx, BytesMut::from(&i.to_be_bytes()[..]));
        }
        assert_eq!(app_tx.capacity(), APP_TX_RELIABLE_RESERVE);

        // Deliver 100 reliable SCTP messages: first 64 fit in reserved slots, 36 queue in pending.
        for i in 0..100u32 {
            let msg = format!("reliable-{i}");
            deliver_reliable(&app_tx, &mut pending, BytesMut::from(msg.as_bytes()));
        }
        assert_eq!(pending.len(), 100 - APP_TX_RELIABLE_RESERVE);

        // Drain channel interleaved with drain_pending_app_deliveries and verify all 100 reliable arrive intact.
        let mut reliable_seen = Vec::new();
        while let Ok(item) = app_rx.try_recv() {
            if let Ok(s) = std::str::from_utf8(&item) {
                if s.starts_with("reliable-") {
                    reliable_seen.push(s.to_string());
                }
            }
            drain_pending_app_deliveries(&app_tx, &mut pending);
        }
        assert!(pending.is_empty());
        assert_eq!(reliable_seen.len(), 100);
        for (i, s) in reliable_seen.iter().enumerate() {
            assert_eq!(s, &format!("reliable-{i}"));
        }
    }

    #[test]
    fn test_srtp_wouldblock_retry_preserves_auth_tag_length() {
        let keys_tx = SrtpKeyMaterial {
            local_key: [0x11u8; 30],
            remote_key: [0x33u8; 30],
        };
        let keys_rx = SrtpKeyMaterial {
            local_key: [0x33u8; 30],
            remote_key: [0x11u8; 30],
        };
        let mut srtp_tx = SrtpContext::new(&keys_tx).unwrap();
        let mut srtp_rx = SrtpContext::new(&keys_rx).unwrap();

        let mut video_sender = RtpSender::new(0x11223344, DEFAULT_GENERIC_PT, 1180);
        video_sender.set_playout_delay(5);
        video_sender.set_twcc(3);
        let mut tx_slab = VideoTxSlab::new();
        let payload = vec![0x5Au8; 200];
        let mut sink = SlabSink::new(&mut tx_slab, 100);
        video_sender
            .packetize_generic_frame(&payload, 90_000, true, 0, &mut sink)
            .unwrap();
        let raw_orig = {
            let (_, slot) = tx_slab.peek_slot().unwrap();
            slot.data[..slot.len as usize].to_vec()
        };

        let bwe = Bwe::new(DEFAULT_MIN_BITRATE_BPS, DEFAULT_MAX_BITRATE_BPS);
        let mut pacer = TokenBucketPacer::new();
        let mut protected_slot_idx: Option<u32> = None;
        let mut protected_slot_len: usize = 0;
        let mut attempt = 0u32;
        let mut wire_pkt: Option<Vec<u8>> = None;

        // Pass 1: protect in-place, then simulate EAGAIN/WouldBlock.
        let d1 = pacer.drain_slab(&mut tx_slab, &bwe, 5.0, 100_000, 100, |idx, buf, raw_len, _, _| {
            attempt += 1;
            let send_len = if protected_slot_idx == Some(idx) {
                protected_slot_len
            } else {
                let plen = srtp_tx.protect_rtp_in_place(buf, raw_len).unwrap();
                protected_slot_idx = Some(idx);
                protected_slot_len = plen;
                plen
            };
            assert_eq!(send_len, raw_len + SRTP_AUTH_TAG_LEN);
            SendOutcome::WouldBlock
        });
        assert_eq!(d1.backpressure, PacerBackpressure::WouldBlock);
        assert_eq!(attempt, 1);
        assert!(!tx_slab.is_empty());

        // Pass 2: retry same slot; must emit full `protected_slot_len` including 10-byte auth tag.
        let d2 = pacer.drain_slab(&mut tx_slab, &bwe, 5.0, 102_000, 102, |idx, buf, raw_len, _, _| {
            attempt += 1;
            let send_len = if protected_slot_idx == Some(idx) {
                protected_slot_len
            } else {
                panic!("slot should already be protected");
            };
            assert_eq!(send_len, raw_len + SRTP_AUTH_TAG_LEN);
            wire_pkt = Some(buf[..send_len].to_vec());
            protected_slot_idx = None;
            protected_slot_len = 0;
            SendOutcome::Sent(send_len)
        });
        assert_eq!(d2.sent_packets, 1);
        assert_eq!(attempt, 2);
        assert!(tx_slab.is_empty());

        let mut received = wire_pkt.unwrap();
        let rlen = received.len();
        let plain_len = srtp_rx.unprotect_rtp_in_place(&mut received, rlen).unwrap();
        assert_eq!(&received[..plain_len], raw_orig.as_slice());
    }

    #[tokio::test]
    async fn test_periodic_twcc_not_starved_under_continuous_media_and_rtt_nack_cooldown() {
        assert_eq!(nack_cooldown_for_rtt(1.0), 20);
        assert_eq!(nack_cooldown_for_rtt(40.0), 50);
        assert_eq!(nack_cooldown_for_rtt(100.0), 125);
        assert_eq!(nack_cooldown_for_rtt(200.0), 150);
        assert_eq!(nack_cooldown_for_rtt(0.0), 20);
        assert_eq!(nack_cooldown_for_rtt(f64::NAN), 20);

        let (mut host, mut client) = connect_pair(
            TailRtcConfig {
                role: SessionRole::Host,
                ..Default::default()
            },
            TailRtcConfig {
                role: SessionRole::Client,
                ..Default::default()
            },
        )
        .await;

        // Continuously saturate both host TX and client RX at 500 Hz (every 2 ms, well below
        // the 10 ms periodic tick interval) for ~300 ms and drain received frames on client.
        let recv_task = tokio::spawn(async move {
            let mut got = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(50), client.recv()).await {
                    Ok(Some(_)) => got += 1,
                    _ => break,
                }
            }
            (client, got)
        });

        let frame = Bytes::from(vec![0x77u8; 3200]);
        for _ in 0..150 {
            host.send_lane(SessionLane::Video, frame.clone())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // Allow final TWCC feedback packet to arrive and be processed by BWE.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let stats = host.stats();
        assert!(
            stats.acked_bitrate_bps > 0,
            "expected live TWCC feedback under continuous media traffic, stats={stats:?}"
        );

        host.close();
        let (mut client, got) = recv_task.await.unwrap();
        assert!(got > 0);
        client.close();
    }

    #[test]
    fn test_is_enobufs_platform_errno() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let enobufs_code = Some(105);
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
        ))]
        let enobufs_code = Some(55);
        #[cfg(windows)]
        let enobufs_code = Some(10055);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            windows,
        )))]
        let enobufs_code: Option<i32> = None;

        if let Some(code) = enobufs_code {
            assert!(is_enobufs(&std::io::Error::from_raw_os_error(code)));
            assert!(!is_enobufs(&std::io::Error::from_raw_os_error(code + 1)));
        }
        assert!(!is_enobufs(&std::io::Error::from_raw_os_error(1)));
        assert!(!is_enobufs(&std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "would block",
        )));
    }
}
