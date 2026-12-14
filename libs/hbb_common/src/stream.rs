use crate::{bail, tcp, websocket, ResultType};
#[cfg(feature = "webrtc")]
use crate::webrtc;
use bytes::{Bytes, BytesMut};
use sodiumoxide::crypto::secretbox::Key;
use std::{
    io::{Error, ErrorKind},
    net::SocketAddr,
};
use tailproto::{stream::{TailRtcStream, TrafficLane}, tailhttp::TailHttpStream};
use tokio::net::TcpStream;

/// Framed adapter around [`TailRtcStream`] exposing RustDesk's `Stream` contract.
pub struct TailRtcFramedStream {
    inner: TailRtcStream,
    send_timeout: u64,
    max_packet_length: usize,
}

impl TailRtcFramedStream {
    pub fn new(inner: TailRtcStream) -> Self {
        Self {
            inner,
            send_timeout: 0,
            max_packet_length: usize::MAX,
        }
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.send_timeout = ms;
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    pub async fn send_lane_bytes(&mut self, lane: TrafficLane, bytes: Bytes) -> ResultType<()> {
        if self.send_timeout > 0 {
            crate::timeout(self.send_timeout, self.inner.send_lane(lane, bytes)).await??;
        } else {
            self.inner.send_lane(lane, bytes).await?;
        }
        Ok(())
    }

    pub async fn send_lane(
        &mut self,
        lane: TrafficLane,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        let bytes = Bytes::from(msg.write_to_bytes()?);
        self.send_lane_bytes(lane, bytes).await
    }

    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        match self.inner.next().await {
            Some(Ok(bytes)) => {
                if bytes.len() > self.max_packet_length {
                    return Some(Err(Error::new(ErrorKind::InvalidData, "Too big packet")));
                }
                Some(Ok(bytes))
            }
            Some(Err(err)) => Some(Err(Error::new(ErrorKind::Other, err))),
            None => None,
        }
    }

    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = crate::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }

    pub fn is_disconnected(&self) -> bool {
        self.inner.is_disconnected()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }

    pub fn target_bitrate_bps(&self) -> u64 {
        self.inner.target_bitrate_bps()
    }

    pub fn take_keyframe_requested(&mut self) -> bool {
        self.inner.take_keyframe_requested()
    }

    pub fn close(&mut self) {
        self.inner.close();
    }
}

/// Framed adapter around [`TailHttpStream`] with optional RustDesk Sodium secretbox encryption.
pub struct TailHttpFramedStream {
    inner: TailHttpStream,
    encrypt: Option<tcp::Encrypt>,
    send_timeout: u64,
    max_packet_length: usize,
    raw: bool,
}

impl TailHttpFramedStream {
    pub fn new(inner: TailHttpStream) -> Self {
        Self {
            inner,
            encrypt: None,
            send_timeout: 0,
            max_packet_length: usize::MAX,
            raw: false,
        }
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.send_timeout = ms;
    }

    pub fn set_raw(&mut self) {
        self.raw = true;
        self.encrypt = None;
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    pub fn set_key(&mut self, key: Key) {
        self.encrypt = Some(tcp::Encrypt::new(key));
    }

    pub fn set_key_split(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &tcp::KxTranscript,
    ) -> ResultType<()> {
        self.encrypt = Some(tcp::Encrypt::new_split(key, is_initiator, t)?);
        Ok(())
    }

    pub fn is_secured(&self) -> bool {
        self.encrypt.is_some()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.peer_addr()
    }

    pub fn local_addr(&self) -> SocketAddr {
        crate::config::Config::get_any_listen_addr(self.inner.peer_addr().is_ipv4())
    }

    pub async fn send_lane_raw(&mut self, lane: TrafficLane, bytes: &[u8]) -> ResultType<()> {
        let ch = lane.to_stream_channel();
        let encrypted;
        let payload = if !self.raw {
            if let Some(enc) = self.encrypt.as_mut() {
                encrypted = enc.enc(bytes);
                encrypted.as_slice()
            } else {
                bytes
            }
        } else {
            bytes
        };
        if self.send_timeout > 0 {
            crate::timeout(self.send_timeout, self.inner.send_frame(ch, payload)).await??;
        } else {
            self.inner.send_frame(ch, payload).await?;
        }
        Ok(())
    }

    pub async fn send_lane(
        &mut self,
        lane: TrafficLane,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        let bytes = msg.write_to_bytes()?;
        self.send_lane_raw(lane, &bytes).await
    }

    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        match self.inner.recv_frame().await {
            Ok(Some((_ch, bytes))) => {
                if bytes.len() > self.max_packet_length {
                    return Some(Err(Error::new(ErrorKind::InvalidData, "Too big packet")));
                }
                let mut buf = BytesMut::from(bytes.as_ref());
                if !self.raw {
                    if let Some(enc) = self.encrypt.as_mut() {
                        if let Err(err) = enc.dec(&mut buf) {
                            return Some(Err(err));
                        }
                    }
                }
                Some(Ok(buf))
            }
            Ok(None) => None,
            Err(err) => Some(Err(Error::new(ErrorKind::Other, err))),
        }
    }

    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = crate::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }
}

// support Websocket, TCP, WebRTC, TailRTC, and TailHTTP.
pub enum Stream {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsFramedStream),
    Tcp(tcp::FramedStream),
    TailRtc(TailRtcFramedStream),
    TailHttp(TailHttpFramedStream),
}

impl Stream {
    #[inline]
    pub fn from_tailrtc(stream: TailRtcStream) -> Self {
        Self::TailRtc(TailRtcFramedStream::new(stream))
    }

    #[inline]
    pub fn from_tailhttp(stream: TailHttpStream) -> Self {
        Self::TailHttp(TailHttpFramedStream::new(stream))
    }

    #[inline]
    pub fn is_tailrtc(&self) -> bool {
        matches!(self, Self::TailRtc(_))
    }

    #[inline]
    pub fn is_tailhttp(&self) -> bool {
        matches!(self, Self::TailHttp(_))
    }

    #[inline]
    pub fn tailrtc_target_bitrate_bps(&self) -> Option<u64> {
        match self {
            Self::TailRtc(s) => Some(s.target_bitrate_bps()),
            _ => None,
        }
    }

    #[inline]
    pub fn take_tailrtc_keyframe_requested(&mut self) -> bool {
        match self {
            Self::TailRtc(s) => s.take_keyframe_requested(),
            _ => false,
        }
    }

    #[inline]
    pub async fn send_lane(
        &mut self,
        lane: TrafficLane,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::TailRtc(s) => s.send_lane(lane, msg).await,
            Self::TailHttp(s) => s.send_lane(lane, msg).await,
            _ => self.send(msg).await,
        }
    }

    #[inline]
    pub async fn feed_lane(
        &mut self,
        lane: TrafficLane,
        msg: &impl protobuf::Message,
    ) -> ResultType<()> {
        match self {
            Self::TailRtc(s) => s.send_lane(lane, msg).await,
            Self::TailHttp(s) => s.send_lane(lane, msg).await,
            _ => self.feed(msg).await,
        }
    }

    #[inline]
    pub fn set_send_timeout(&mut self, ms: u64) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_send_timeout(ms),
            Stream::WebSocket(s) => s.set_send_timeout(ms),
            Stream::Tcp(s) => s.set_send_timeout(ms),
            Stream::TailRtc(s) => s.set_send_timeout(ms),
            Stream::TailHttp(s) => s.set_send_timeout(ms),
        }
    }

    #[inline]
    pub fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_raw(),
            Stream::WebSocket(s) => s.set_raw(),
            Stream::Tcp(s) => s.set_raw(),
            Stream::TailRtc(_) => {}
            Stream::TailHttp(s) => s.set_raw(),
        }
    }

    /// The largest message the peer may send. Lowered before authorization, where nothing a peer
    /// legitimately sends is large, so an unauthenticated connection cannot make us hold more than
    /// that. Each transport clamps `n` to its own ceiling, so `usize::MAX` restores the default.
    ///
    /// Set it before the first read of untrusted data. Lowering it later is not a way to constrain
    /// a message already in progress: what that does to one is up to the transport.
    #[inline]
    pub fn set_max_packet_length(&mut self, n: usize) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_max_packet_length(n),
            Stream::WebSocket(s) => s.set_max_packet_length(n),
            Stream::Tcp(s) => s.codec_mut().set_max_packet_length(n),
            Stream::TailRtc(s) => s.set_max_packet_length(n),
            Stream::TailHttp(s) => s.set_max_packet_length(n),
        }
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_bytes(bytes).await,
            Stream::WebSocket(s) => s.send_bytes(bytes).await,
            Stream::Tcp(s) => s.send_bytes(bytes).await,
            Stream::TailRtc(s) => s.send_lane_bytes(TrafficLane::InputControl, bytes).await,
            Stream::TailHttp(s) => s.send_lane_raw(TrafficLane::InputControl, &bytes).await,
        }
    }

    #[inline]
    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_raw(bytes).await,
            Stream::WebSocket(s) => s.send_raw(bytes).await,
            Stream::Tcp(s) => s.send_raw(bytes).await,
            Stream::TailRtc(s) => {
                s.send_lane_bytes(TrafficLane::InputControl, Bytes::from(bytes))
                    .await
            }
            Stream::TailHttp(s) => s.send_lane_raw(TrafficLane::InputControl, &bytes).await,
        }
    }

    /// Enqueue raw bytes into the transport write buffer without immediately flushing.
    /// Call `flush()` after feeding a burst of messages.
    #[inline]
    pub async fn feed_raw(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_raw(bytes).await,
            Stream::WebSocket(s) => s.send_raw(bytes).await,
            Stream::Tcp(s) => s.feed_raw(bytes).await,
            Stream::TailRtc(s) => {
                s.send_lane_bytes(TrafficLane::InputControl, Bytes::from(bytes))
                    .await
            }
            Stream::TailHttp(s) => s.send_lane_raw(TrafficLane::InputControl, &bytes).await,
        }
    }

    /// Enqueue a protobuf message directly into the transport write buffer without flushing.
    /// Call `flush()` after feeding a burst of messages.
    #[inline]
    pub async fn feed(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send(msg).await,
            Stream::WebSocket(s) => s.send(msg).await,
            Stream::Tcp(s) => s.feed(msg).await,
            Stream::TailRtc(s) => s.send_lane(TrafficLane::InputControl, msg).await,
            Stream::TailHttp(s) => s.send_lane(TrafficLane::InputControl, msg).await,
        }
    }

    /// Flush any messages enqueued via `feed()` / `feed_raw()`.
    #[inline]
    pub async fn flush(&mut self) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(_) => Ok(()),
            Stream::WebSocket(_) => Ok(()),
            Stream::Tcp(s) => s.flush().await,
            Stream::TailRtc(_) => Ok(()),
            Stream::TailHttp(_) => Ok(()),
        }
    }

    #[inline]
    pub fn set_key(&mut self, key: Key) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_key(key),
            Stream::WebSocket(s) => s.set_key(key),
            Stream::Tcp(s) => s.set_key(key),
            Stream::TailRtc(_) => {}
            Stream::TailHttp(s) => s.set_key(key),
        }
    }

    /// The stream key for the key exchange version in `t.picked`: version 0 is `set_key`, and
    /// version 1 derives one key per direction from the transcript. Any other version is refused
    /// rather than run as one of these. `is_initiator` is the side that sent the sealed key.
    #[inline]
    pub fn set_negotiated_key(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &tcp::KxTranscript,
    ) -> ResultType<()> {
        match t.picked {
            0 => {
                self.set_key(key);
                Ok(())
            }
            1 => match self {
                #[cfg(feature = "webrtc")]
                Stream::WebRTC(_) => bail!("key exchange version 1 does not apply to WebRTC"),
                Stream::WebSocket(s) => s.set_key_split(key, is_initiator, t),
                Stream::Tcp(s) => s.set_key_split(key, is_initiator, t),
                Stream::TailRtc(_) => bail!("key exchange version 1 does not apply to TailRTC"),
                Stream::TailHttp(s) => s.set_key_split(key, is_initiator, t),
            },
            v => bail!("unsupported key exchange version {}", v),
        }
    }

    /// An opaque token that changes whenever bytes have arrived from the peer, a fragment of a
    /// message that is still incomplete included. Compare successive samples; the value itself
    /// means nothing. `None` where the transport reports no such thing.
    ///
    /// A message reaches the caller only once it is whole, so `next()` alone cannot distinguish a
    /// peer sending a large one — a clipboard image is the case that occurs — from one that died
    /// mid-message. Sampling this alongside the last received message tells them apart.
    ///
    /// TCP and WebSocket answer `None` on purpose: this change leaves their existing close, error
    /// and 30s-timeout behaviour exactly as it was, and giving them a value would alter it.
    #[inline]
    pub fn rx_progress(&self) -> Option<u64> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => Some(s.rx_progress()),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Whether ICE has stopped hearing from the peer on a WebRTC or TailRTC transport. Transient and
    /// recoverable — it says the peer is worth suspecting, never that the session is over — and
    /// always false for transports this change leaves alone.
    ///
    /// Maintained by ICE's own task, so unlike anything derived from the session's read loop it
    /// stays accurate while that loop is busy sending.
    #[inline]
    pub fn webrtc_disconnected(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_disconnected(),
            Stream::TailRtc(s) => s.is_disconnected(),
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    #[inline]
    pub fn is_secured(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured(),
            Stream::WebSocket(s) => s.is_secured(),
            Stream::Tcp(s) => s.is_secured(),
            Stream::TailRtc(_) => true,
            Stream::TailHttp(s) => s.is_secured(),
        }
    }

    /// Whether this is a WebRTC transport. Used to enforce the WebRTC-only DTLS fingerprint
    /// binding (fail closed) in the secure handshake.
    #[inline]
    pub fn is_webrtc(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(_) => true,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }

    /// Close the underlying WebRTC peer connection if this is a WebRTC stream; no-op otherwise.
    /// A WebRTC pc is kept alive by the global session cache and its cleanup handler only fires on
    /// a terminal ICE state, so it must be closed explicitly at session end. TCP/WebSocket streams
    /// release their resources on drop and need nothing here.
    ///
    /// Deliberately not `async`: most callers sit in a `select!` arm or a future the UI can
    /// abandon, and an awaited close that loses that race is unretryable — `close()` latches
    /// `is_closed` before its first await, so every later attempt early-returns while the state
    /// handler that would evict the session never runs. With no await point here there is
    /// nothing to cancel; the teardown runs to completion on the WebRTC I/O runtime
    /// (see `webrtc::WEBRTC_RT`) that owns the pc's sockets and pump tasks, so it reaches the
    /// wire even after a caller's own runtime dies on return.
    #[inline]
    pub fn close_webrtc(&self) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.close_detached(),
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }

    /// Whether an established WebRTC transport runs through a TURN relay (used for the UI's
    /// direct/relayed flag). `None` for non-WebRTC transports, and for a non-relay-policy pc
    /// before ICE selects a pair; a Relay-policy pc answers `Some(true)` straight away — see
    /// `WebRTCStream::is_relayed`.
    #[inline]
    pub async fn webrtc_relayed(&self) -> Option<bool> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_relayed().await,
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// Whether an established WebRTC transport reaches the peer over IPv6 (used to name the
    /// transport in the UI). `None` for non-WebRTC transports and before ICE selects a pair —
    /// every other transport already carries the family in the label it was raced under.
    #[inline]
    pub async fn webrtc_remote_ipv6(&self) -> Option<bool> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_remote_ipv6().await,
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// DTLS certificate fingerprint for a WebRTC stream (`local`=true for this endpoint's own
    /// cert, false for the peer's), used to bind the channel to the signed peer identity.
    /// Returns None for non-WebRTC transports, which authenticate via the secretbox key exchange.
    #[inline]
    #[cfg_attr(not(feature = "webrtc"), allow(unused_variables))]
    pub async fn dtls_fingerprint(&self, local: bool) -> Option<String> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => {
                if local {
                    s.local_dtls_fingerprint().await.ok()
                } else {
                    s.remote_dtls_fingerprint().await.ok()
                }
            }
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        timeout: u64,
    ) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.next_timeout(timeout).await,
            Stream::WebSocket(s) => s.next_timeout(timeout).await,
            Stream::Tcp(s) => s.next_timeout(timeout).await,
            Stream::TailRtc(s) => s.next_timeout(timeout).await,
            Stream::TailHttp(s) => s.next_timeout(timeout).await,
        }
    }

    /// send message
    #[inline]
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.send(msg).await,
            Self::WebSocket(ws) => ws.send(msg).await,
            Self::Tcp(tcp) => tcp.send(msg).await,
            Self::TailRtc(s) => s.send_lane(TrafficLane::InputControl, msg).await,
            Self::TailHttp(s) => s.send_lane(TrafficLane::InputControl, msg).await,
        }
    }

    /// receive message
    #[inline]
    pub async fn next(&mut self) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.next().await,
            Self::WebSocket(ws) => ws.next().await,
            Self::Tcp(tcp) => tcp.next().await,
            Self::TailRtc(s) => s.next().await,
            Self::TailHttp(s) => s.next().await,
        }
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.local_addr(),
            Self::WebSocket(ws) => ws.local_addr(),
            Self::Tcp(tcp) => tcp.local_addr(),
            Self::TailRtc(s) => s.local_addr(),
            Self::TailHttp(s) => s.local_addr(),
        }
    }

    #[inline]
    pub fn from(stream: TcpStream, stream_addr: SocketAddr) -> Self {
        Self::Tcp(tcp::FramedStream::from(stream, stream_addr))
    }
}

/// Owning the stream owns the transport, WebRTC and TailRTC included.
impl Drop for Stream {
    fn drop(&mut self) {
        self.close_webrtc();
        if let Self::TailRtc(s) = self {
            s.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_set_negotiated_key_refuses_unknown_versions() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut stream = Stream::from(TcpStream::connect(addr).await.unwrap(), addr);
        let t = |picked| tcp::KxTranscript {
            initiator_pk: &[1u8; 32],
            responder_pk: &[2u8; 32],
            advertised: 1,
            picked,
        };
        let mut set = |picked| stream.set_negotiated_key(Key([0u8; 32]), true, &t(picked));
        assert!(set(2).is_err());
        assert!(set(1).is_ok());
    }

    #[tokio::test]
    async fn test_stream_tailhttp_encrypted_lane_roundtrip() {
        use tailproto::{
            stream::{dial_tailhttp, TailRtcSignalingConfig, TailRtcSignalingHandler},
            tailhttp::{TailHttpConfig, TailHttpServer},
        };

        let (handler, _rtc_rx, mut http_rx) =
            TailRtcSignalingHandler::new(TailRtcSignalingConfig::default());
        let srv = TailHttpServer::bind(TailHttpConfig::default(), handler)
            .await
            .unwrap()
            .spawn();
        let addr = srv.local_addr();

        let c_raw = dial_tailhttp(addr, None, None).await.unwrap();
        let s_raw = crate::timeout(2000, http_rx.recv())
            .await
            .unwrap()
            .unwrap();

        let mut client = Stream::from_tailhttp(c_raw);
        let mut server = Stream::from_tailhttp(s_raw);
        assert!(client.is_tailhttp());
        assert!(!client.is_secured());

        let key = sodiumoxide::crypto::secretbox::gen_key();
        let t = tcp::KxTranscript {
            initiator_pk: &[1u8; 32],
            responder_pk: &[2u8; 32],
            advertised: 1,
            picked: 1,
        };
        client.set_negotiated_key(key.clone(), true, &t).unwrap();
        server.set_negotiated_key(key, false, &t).unwrap();
        assert!(client.is_secured());
        assert!(server.is_secured());

        let mut msg = crate::rendezvous_proto::RendezvousMessage::new();
        msg.set_peer_discovery(crate::rendezvous_proto::PeerDiscovery {
            cmd: "tailhttp-ping".to_owned(),
            ..Default::default()
        });
        client
            .send_lane(TrafficLane::FileTransfer, &msg)
            .await
            .unwrap();
        let got = server.next_timeout(2000).await.unwrap().unwrap();
        let parsed = <crate::rendezvous_proto::RendezvousMessage as protobuf::Message>::parse_from_bytes(&got).unwrap();
        assert_eq!(parsed.peer_discovery().cmd, "tailhttp-ping");

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn test_stream_tailrtc_lane_roundtrip() {
        use std::time::Duration;
        use tailproto::{
            stream::{
                dial_tailrtc, TailRtcClientConfig, TailRtcSignalingConfig, TailRtcSignalingHandler,
            },
            tailhttp::{TailHttpConfig, TailHttpServer},
        };

        let sig_cfg = TailRtcSignalingConfig {
            host_ips: vec!["127.0.0.1".to_owned()],
            ..Default::default()
        };
        let (handler, mut rtc_rx, _http_rx) = TailRtcSignalingHandler::new(sig_cfg);
        let srv = TailHttpServer::bind(TailHttpConfig::default(), handler)
            .await
            .unwrap()
            .spawn();
        let addr = srv.local_addr();

        let dial_cfg = TailRtcClientConfig {
            host_ips: vec!["127.0.0.1".to_owned()],
            connect_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let c_raw = dial_tailrtc(addr, dial_cfg).await.unwrap();
        let s_raw = crate::timeout(5000, rtc_rx.recv())
            .await
            .unwrap()
            .unwrap();
        s_raw.wait_connected(Duration::from_secs(5)).await.unwrap();

        let mut client = Stream::from_tailrtc(c_raw);
        let mut server = Stream::from_tailrtc(s_raw);
        assert!(client.is_tailrtc());
        assert!(client.is_secured());
        assert!(server.tailrtc_target_bitrate_bps().is_some());

        let mut msg = crate::rendezvous_proto::RendezvousMessage::new();
        msg.set_peer_discovery(crate::rendezvous_proto::PeerDiscovery {
            cmd: "tailrtc-hover".to_owned(),
            ..Default::default()
        });
        client
            .send_lane(TrafficLane::MouseUnreliable, &msg)
            .await
            .unwrap();
        let got = server.next_timeout(5000).await.unwrap().unwrap();
        let parsed = <crate::rendezvous_proto::RendezvousMessage as protobuf::Message>::parse_from_bytes(&got).unwrap();
        assert_eq!(parsed.peer_discovery().cmd, "tailrtc-hover");

        drop(client);
        drop(server);
        srv.shutdown().await;
    }
}
