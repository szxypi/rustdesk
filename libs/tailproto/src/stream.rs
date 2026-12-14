//! High-level transport facade (`TailRtcStream`, `TrafficLane`, `TailRtcSignalingHandler`,
//! `dial_tailrtc`, `dial_tailhttp`) integrating `tailrtc` and `tailhttp` for RustDesk.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use crate::{
    tailhttp::{
        HttpResponse, HttpTransferPacer, OfferRequest, OfferResponse, StreamChannel,
        TailHttpClient, TailHttpClientConfig, TailHttpHandler, TailHttpStream,
    },
    tailrtc::{
        demux::is_tailscale_addr,
        session::{
            infer_local_ip_for_target, SessionLane, SessionRole, TailRtcConfig, TailRtcSession,
            TailRtcSessionControl, TailRtcStats, DEFAULT_MAX_BITRATE_BPS, DEFAULT_MIN_BITRATE_BPS,
        },
    },
};

/// Logical traffic classification used by RustDesk to route frames onto optimal TailRTC/TailHTTP lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficLane {
    /// Video frames: RTP/SRTP + Token-Bucket Pacer + TWCC BWE + RFC 4588 RTX.
    Video,
    /// Audio frames: priority Audio RTP/SRTP ring bypassing video pacer.
    Audio,
    /// Hover mouse moves: PR-SCTP unordered `maxRetransmits:0` `"mouse"` DataChannel (zero HoL).
    MouseUnreliable,
    /// Keyboard, mouse clicks, clipboard, and session control: reliable ordered `"input"` DataChannel.
    InputControl,
    /// Bulk file transfer: reliable ordered channel paced by shared `HttpTransferPacer` under congestion.
    FileTransfer,
}

impl TrafficLane {
    pub fn to_stream_channel(self) -> StreamChannel {
        match self {
            Self::Video => StreamChannel::Video,
            Self::Audio => StreamChannel::Audio,
            Self::MouseUnreliable => StreamChannel::Input,
            Self::InputControl => StreamChannel::Control,
            Self::FileTransfer => StreamChannel::File,
        }
    }

    fn to_session_lane(self) -> SessionLane {
        match self {
            Self::Video => SessionLane::Video,
            Self::Audio => SessionLane::Audio,
            Self::MouseUnreliable => SessionLane::MouseUnreliable,
            Self::InputControl => SessionLane::InputControl,
            Self::FileTransfer => SessionLane::FileTransfer,
        }
    }
}

/// High-level bidirectional TailRTC stream ready to plug into `hbb_common::Stream`.
pub struct TailRtcStream {
    session: TailRtcSession,
    http_pacer: Arc<HttpTransferPacer>,
    session_id: String,
    fallback_peer_addr: SocketAddr,
}

impl TailRtcStream {
    pub fn new(
        session: TailRtcSession,
        http_pacer: Arc<HttpTransferPacer>,
        session_id: String,
        fallback_peer_addr: SocketAddr,
    ) -> Self {
        Self {
            session,
            http_pacer,
            session_id,
            fallback_peer_addr,
        }
    }

    pub async fn send_lane(&mut self, lane: TrafficLane, payload: Bytes) -> Result<()> {
        self.session.send_lane(lane.to_session_lane(), payload).await
    }

    pub async fn send_bytes(&mut self, payload: Bytes) -> Result<()> {
        self.send_lane(TrafficLane::InputControl, payload).await
    }

    pub async fn next(&mut self) -> Option<Result<BytesMut>> {
        self.session.recv().await.map(Ok)
    }

    pub async fn wait_connected(&self, timeout: Duration) -> Result<()> {
        self.session.wait_connected(timeout).await
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.session.peer_addr().unwrap_or(self.fallback_peer_addr)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.session.local_addr()
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn stats(&self) -> TailRtcStats {
        self.session.stats()
    }

    pub fn target_bitrate_bps(&self) -> u64 {
        self.session.target_bitrate_bps()
    }

    pub fn take_keyframe_requested(&mut self) -> bool {
        self.session.take_keyframe_requested()
    }

    pub fn is_connected(&self) -> bool {
        self.session.is_connected()
    }

    pub fn is_disconnected(&self) -> bool {
        self.session.is_disconnected()
    }

    pub fn http_pacer(&self) -> &Arc<HttpTransferPacer> {
        &self.http_pacer
    }

    pub async fn request_keyframe(&self) -> Result<()> {
        self.session.request_keyframe().await
    }

    pub fn close(&mut self) {
        self.session.close();
    }
}

/// Configuration for [`TailRtcSignalingHandler`] on the RustDesk host/server side.
#[derive(Clone)]
pub struct TailRtcSignalingConfig {
    pub tailscale_only: bool,
    pub min_bitrate_bps: u32,
    pub max_bitrate_bps: u32,
    pub host_ips: Vec<String>,
    pub pacer: Arc<HttpTransferPacer>,
}

impl Default for TailRtcSignalingConfig {
    fn default() -> Self {
        Self {
            tailscale_only: false,
            min_bitrate_bps: DEFAULT_MIN_BITRATE_BPS,
            max_bitrate_bps: DEFAULT_MAX_BITRATE_BPS,
            host_ips: Vec::new(),
            pacer: Arc::new(HttpTransferPacer::new()),
        }
    }
}

struct SessionEntry {
    control: TailRtcSessionControl,
}

/// Implements [`TailHttpHandler`] for RustDesk hosts:
/// - `POST /api/offer`: spawns a host `TailRtcSession` and delivers `TailRtcStream` on `rtc_rx`.
/// - `GET /api/sessions/{id}/stats`: returns JSON `TailRtcStats`.
/// - `DELETE /api/sessions/{id}`: tears down the session.
/// - `POST /api/stream`: upgrades to direct `TailHttpStream` and delivers it on `http_rx`.
pub struct TailRtcSignalingHandler {
    config: TailRtcSignalingConfig,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<String, SessionEntry>>,
    rtc_tx: mpsc::Sender<TailRtcStream>,
    http_tx: mpsc::Sender<TailHttpStream>,
}

impl TailRtcSignalingHandler {
    pub fn new(
        config: TailRtcSignalingConfig,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<TailRtcStream>,
        mpsc::Receiver<TailHttpStream>,
    ) {
        let (rtc_tx, rtc_rx) = mpsc::channel(64);
        let (http_tx, http_rx) = mpsc::channel(64);
        let handler = Arc::new(Self {
            config,
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(HashMap::new()),
            rtc_tx,
            http_tx,
        });
        (handler, rtc_rx, http_rx)
    }

    pub fn pacer(&self) -> &Arc<HttpTransferPacer> {
        &self.config.pacer
    }
}

#[async_trait]
impl TailHttpHandler for TailRtcSignalingHandler {
    async fn on_offer(&self, req: OfferRequest) -> Result<OfferResponse, HttpResponse> {
        let max_bps = req
            .max_bitrate_bps
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v >= self.config.min_bitrate_bps)
            .unwrap_or(self.config.max_bitrate_bps);

        let rtc_cfg = TailRtcConfig {
            role: SessionRole::Host,
            tailscale_only: self.config.tailscale_only,
            min_bitrate_bps: self.config.min_bitrate_bps,
            max_bitrate_bps: max_bps,
            preferred_codec: req.codec.clone(),
            host_ips: self.config.host_ips.clone(),
            http_pacer: Some(Arc::clone(&self.config.pacer)),
            ..Default::default()
        };

        let mut session = TailRtcSession::new(rtc_cfg).map_err(|e| {
            HttpResponse::error(500, &format!("failed to create TailRTC session: {e}"), Some("RTC_INIT"))
        })?;

        let answer_sdp = session
            .handle_offer(&req.sdp, &self.config.host_ips)
            .map_err(|e| {
                HttpResponse::error(400, &format!("invalid SDP offer: {e}"), Some("BAD_SDP"))
            })?;

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("tailrtc-{seq}");
        let fallback_peer = session
            .peer_addr()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

        let control = session.control_handle();
        if let Ok(mut map) = self.sessions.lock() {
            map.retain(|_, e| !e.control.is_disconnected());
            map.insert(session_id.clone(), SessionEntry { control });
        }

        let stream = TailRtcStream::new(
            session,
            Arc::clone(&self.config.pacer),
            session_id.clone(),
            fallback_peer,
        );
        if self.rtc_tx.send(stream).await.is_err() {
            if let Ok(mut map) = self.sessions.lock() {
                map.remove(&session_id);
            }
            return Err(HttpResponse::error(
                503,
                "server accept queue closed",
                Some("UNAVAILABLE"),
            ));
        }

        Ok(OfferResponse {
            session_id,
            sdp: answer_sdp,
        })
    }

    async fn on_delete_session(&self, session_id: &str) -> HttpResponse {
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(session_id));
        match removed {
            Some(entry) => {
                entry.control.close();
                HttpResponse::no_content()
            }
            None => HttpResponse::error(404, "Session not found", Some("NOT_FOUND")),
        }
    }

    async fn on_session_stats(&self, session_id: &str) -> HttpResponse {
        let stats = self
            .sessions
            .lock()
            .ok()
            .and_then(|map| map.get(session_id).map(|e| e.control.stats()));
        match stats {
            Some(s) => HttpResponse::ok_json(&s),
            None => HttpResponse::error(404, "Session not found", Some("NOT_FOUND")),
        }
    }

    async fn on_stream(&self, stream: TailHttpStream) {
        if self.config.tailscale_only && !is_tailscale_addr(stream.peer_addr()) {
            return;
        }
        let _ = self.http_tx.send(stream).await;
    }
}

/// Client configuration for [`dial_tailrtc`].
#[derive(Clone)]
pub struct TailRtcClientConfig {
    pub auth_token: Option<String>,
    pub tailscale_only: bool,
    pub min_bitrate_bps: u32,
    pub max_bitrate_bps: u32,
    pub preferred_codec: Option<String>,
    pub host_ips: Vec<String>,
    pub connect_timeout: Duration,
    pub http_pacer: Option<Arc<HttpTransferPacer>>,
}

impl Default for TailRtcClientConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            tailscale_only: false,
            min_bitrate_bps: DEFAULT_MIN_BITRATE_BPS,
            max_bitrate_bps: DEFAULT_MAX_BITRATE_BPS,
            preferred_codec: None,
            host_ips: Vec::new(),
            connect_timeout: Duration::from_secs(10),
            http_pacer: None,
        }
    }
}

/// Connects to a TailHTTP signaling endpoint, exchanges SDP Offer/Answer, completes
/// ICE + DTLS 1.2 + SRTP + SCTP/DCEP, and returns a connected [`TailRtcStream`].
pub async fn dial_tailrtc(
    http_addr: SocketAddr,
    config: TailRtcClientConfig,
) -> Result<TailRtcStream> {
    if config.tailscale_only && !is_tailscale_addr(http_addr) {
        return Err(anyhow!(
            "target {http_addr} rejected by tailscale-only CIDR filter"
        ));
    }

    let pacer = config
        .http_pacer
        .clone()
        .unwrap_or_else(|| Arc::new(HttpTransferPacer::new()));

    let host_ips = if !config.host_ips.is_empty() {
        config.host_ips.clone()
    } else {
        vec![infer_local_ip_for_target(http_addr)]
    };

    let rtc_cfg = TailRtcConfig {
        role: SessionRole::Client,
        tailscale_only: config.tailscale_only,
        min_bitrate_bps: config.min_bitrate_bps,
        max_bitrate_bps: config.max_bitrate_bps,
        preferred_codec: config.preferred_codec.clone(),
        host_ips: host_ips.clone(),
        http_pacer: Some(Arc::clone(&pacer)),
        ..Default::default()
    };

    let mut session = TailRtcSession::new(rtc_cfg)?;
    let offer_sdp = session.create_offer(&host_ips)?;

    let http_cfg = TailHttpClientConfig {
        auth_token: config.auth_token,
        timeout: config.connect_timeout,
        pacer: Some(Arc::clone(&pacer)),
        ..Default::default()
    };
    let mut http = TailHttpClient::connect(http_addr, http_cfg).await?;
    let resp = http
        .post_offer(&OfferRequest {
            sdp: offer_sdp,
            codec: config.preferred_codec,
            max_bitrate_bps: Some(config.max_bitrate_bps as u64),
            audio: Some(true),
        })
        .await?;

    session.apply_answer(&resp.sdp)?;
    session.wait_connected(config.connect_timeout).await?;

    Ok(TailRtcStream::new(session, pacer, resp.session_id, http_addr))
}

/// Connects directly to a `TailHttpServer` via `POST /api/stream` HTTP/1.1 Upgrade.
pub async fn dial_tailhttp(
    http_addr: SocketAddr,
    token: Option<String>,
    pacer: Option<Arc<HttpTransferPacer>>,
) -> Result<TailHttpStream> {
    let cfg = TailHttpClientConfig {
        auth_token: token,
        pacer,
        ..Default::default()
    };
    TailHttpClient::open_stream(http_addr, &cfg)
        .await
        .map_err(|e| anyhow!("dial_tailhttp failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailhttp::{TailHttpConfig, TailHttpServer};

    #[tokio::test]
    async fn test_e2e_tailhttp_signaling_dial_tailrtc_and_stats() {
        let pacer = Arc::new(HttpTransferPacer::new());
        let (handler, mut rtc_rx, _http_rx) = TailRtcSignalingHandler::new(TailRtcSignalingConfig {
            pacer: Arc::clone(&pacer),
            host_ips: vec!["127.0.0.1".to_string()],
            ..Default::default()
        });

        let server = TailHttpServer::bind(
            TailHttpConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                pacer: Arc::clone(&pacer),
                ..Default::default()
            },
            handler,
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let srv_handle = server.spawn();

        let dial_task = tokio::spawn(async move {
            dial_tailrtc(
                addr,
                TailRtcClientConfig {
                    host_ips: vec!["127.0.0.1".to_string()],
                    connect_timeout: Duration::from_secs(5),
                    ..Default::default()
                },
            )
            .await
        });

        let mut host_stream = tokio::time::timeout(Duration::from_secs(5), rtc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut client_stream = dial_task.await.unwrap().unwrap();
        host_stream
            .wait_connected(Duration::from_secs(5))
            .await
            .unwrap();

        assert!(client_stream.is_connected());
        assert!(host_stream.is_connected());

        // Bidirectional exchange across Video, Audio, MouseUnreliable, InputControl
        let v_msg = Bytes::from(vec![0x5Au8; 3200]);
        let a_msg = Bytes::from_static(b"opus-audio-packet");
        let i_msg = Bytes::from_static(b"ctrl-key-press");
        let m_msg = Bytes::from_static(b"mouse-hover-xy");

        host_stream
            .send_lane(TrafficLane::Video, v_msg.clone())
            .await
            .unwrap();
        host_stream
            .send_lane(TrafficLane::Audio, a_msg.clone())
            .await
            .unwrap();
        client_stream
            .send_lane(TrafficLane::InputControl, i_msg.clone())
            .await
            .unwrap();
        client_stream
            .send_lane(TrafficLane::MouseUnreliable, m_msg.clone())
            .await
            .unwrap();

        let mut cli_got = Vec::new();
        for _ in 0..2 {
            let b = tokio::time::timeout(Duration::from_secs(3), client_stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            cli_got.push(b.freeze());
        }
        assert!(cli_got.contains(&v_msg));
        assert!(cli_got.contains(&a_msg));

        let mut host_got = Vec::new();
        for _ in 0..2 {
            let b = tokio::time::timeout(Duration::from_secs(3), host_stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            host_got.push(b.freeze());
        }
        assert!(host_got.contains(&i_msg));
        assert!(host_got.contains(&m_msg));

        // Verify /api/sessions/{id}/stats and DELETE /api/sessions/{id}
        let sid = client_stream.session_id().to_string();
        let mut http = TailHttpClient::connect(
            addr,
            TailHttpClientConfig {
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let st_json = http.get_session_stats(&sid).await.unwrap();
        assert!(st_json.get("target_bitrate_bps").is_some());
        http.delete_session(&sid).await.unwrap();

        client_stream.close();
        host_stream.close();
        srv_handle.shutdown().await;
    }

    #[tokio::test]
    async fn test_e2e_dial_tailhttp_bidirectional_stream() {
        let pacer = Arc::new(HttpTransferPacer::new());
        let (handler, _rtc_rx, mut http_rx) =
            TailRtcSignalingHandler::new(TailRtcSignalingConfig {
                pacer: Arc::clone(&pacer),
                ..Default::default()
            });

        let server = TailHttpServer::bind(
            TailHttpConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                pacer: Arc::clone(&pacer),
                ..Default::default()
            },
            handler,
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let srv_handle = server.spawn();

        let mut client = dial_tailhttp(addr, None, Some(Arc::clone(&pacer)))
            .await
            .unwrap();
        let mut host = tokio::time::timeout(Duration::from_secs(3), http_rx.recv())
            .await
            .unwrap()
            .unwrap();

        client
            .send_frame(TrafficLane::InputControl.to_stream_channel(), b"hello-host")
            .await
            .unwrap();
        let (ch, data) = host.recv_frame().await.unwrap().unwrap();
        assert_eq!(ch, StreamChannel::Control);
        assert_eq!(data.as_ref(), b"hello-host");

        host.send_frame(TrafficLane::Video.to_stream_channel(), b"video-chunk")
            .await
            .unwrap();
        let (ch2, data2) = client.recv_frame().await.unwrap().unwrap();
        assert_eq!(ch2, StreamChannel::Video);
        assert_eq!(data2.as_ref(), b"video-chunk");

        let _ = client.shutdown().await;
        let _ = host.shutdown().await;
        srv_handle.shutdown().await;
    }

    #[tokio::test]
    async fn test_signaling_handler_prunes_disconnected_sessions_on_next_offer() {
        let pacer = Arc::new(HttpTransferPacer::new());
        let (handler, mut rtc_rx, _http_rx) =
            TailRtcSignalingHandler::new(TailRtcSignalingConfig {
                host_ips: vec!["127.0.0.1".to_string()],
                pacer: Arc::clone(&pacer),
                ..Default::default()
            });

        let server = TailHttpServer::bind(
            TailHttpConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                pacer: Arc::clone(&pacer),
                ..Default::default()
            },
            handler,
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let srv_handle = server.spawn();

        // Connect session 1 and verify stats endpoint works.
        let dial1 = tokio::spawn(async move {
            dial_tailrtc(
                addr,
                TailRtcClientConfig {
                    host_ips: vec!["127.0.0.1".to_string()],
                    connect_timeout: Duration::from_secs(5),
                    ..Default::default()
                },
            )
            .await
        });
        let mut host1 = tokio::time::timeout(Duration::from_secs(5), rtc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut client1 = dial1.await.unwrap().unwrap();
        host1.wait_connected(Duration::from_secs(5)).await.unwrap();
        let sid1 = client1.session_id().to_string();

        let mut http = TailHttpClient::connect(
            addr,
            TailHttpClientConfig {
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(http.get_session_stats(&sid1).await.is_ok());

        // Close session 1 WITHOUT calling DELETE /api/sessions/{sid1}.
        host1.close();
        client1.close();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Connect session 2 via POST /api/offer, which must prune disconnected session 1.
        let dial2 = tokio::spawn(async move {
            dial_tailrtc(
                addr,
                TailRtcClientConfig {
                    host_ips: vec!["127.0.0.1".to_string()],
                    connect_timeout: Duration::from_secs(5),
                    ..Default::default()
                },
            )
            .await
        });
        let mut host2 = tokio::time::timeout(Duration::from_secs(5), rtc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut client2 = dial2.await.unwrap().unwrap();
        host2.wait_connected(Duration::from_secs(5)).await.unwrap();
        let sid2 = client2.session_id().to_string();

        assert!(
            http.get_session_stats(&sid1).await.is_err(),
            "disconnected session {sid1} should have been pruned on next offer"
        );
        assert!(http.get_session_stats(&sid2).await.is_ok());

        client2.close();
        host2.close();
        srv_handle.shutdown().await;
    }
}
