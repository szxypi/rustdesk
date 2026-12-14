//! Reproducible head-to-head network protocol benchmark for RustDesk LAN/WAN transports.
//!
//! Compares 4 real protocol stacks over real loopback sockets with real crypto and framing
//! through an in-process UDP/TCP network impairment proxy:
//! 1. Traditional TCP (`hbb_common::tcp::FramedStream` + `BytesCodec` + Sodium `secretbox`)
//! 2. Traditional WebRTC (`webrtc-rs` single ordered reliable SCTP DataChannel `"bootstrap"`)
//! 3. TailRTC + TailHTTP (`tailproto::stream::TailRtcStream` + `TailHttpServer`/`TailHttpClient` + `HttpTransferPacer`)
//! 4. TailHTTP (`tailproto::tailhttp::TailHttpStream` RFC 9112 upgrade + `HttpTransferPacer`)
//!
//! Run in release mode:
//!   cargo run --release -p hbb_common --features webrtc --example protocol_bench

#[cfg(not(feature = "webrtc"))]
fn main() {
    eprintln!("Enable `--features webrtc` to run protocol_bench.");
}

#[cfg(feature = "webrtc")]
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> anyhow::Result<()> {
    bench::run_all().await
}

#[cfg(feature = "webrtc")]
mod bench {
    use anyhow::{anyhow, Result};
    use bytes::{BufMut, Bytes, BytesMut};
    use hbb_common::{sodiumoxide::crypto::secretbox, tcp::FramedStream};
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::{
        cmp::Reverse,
        collections::BinaryHeap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc, Mutex as StdMutex,
        },
        time::{Duration, Instant},
    };
    use tailproto::{
        stream::{
            dial_tailhttp, TailRtcSignalingConfig, TailRtcSignalingHandler, TailRtcStream,
            TrafficLane,
        },
        tailhttp::{
            HttpTransferPacer, OfferRequest, PacerSnapshot, StreamChannel, TailHttpClient,
            TailHttpClientConfig, TailHttpConfig, TailHttpServer, TailHttpStream,
        },
        tailrtc::session::{SessionRole, TailRtcConfig, TailRtcSession, TailRtcStats},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        sync::{mpsc, Notify},
        task::JoinHandle,
    };
    use webrtc::{
        api::{setting_engine::SettingEngine, APIBuilder},
        data::data_channel::DataChannel as DetachedDataChannel,
        ice::mdns::MulticastDnsMode,
        peer_connection::{
            configuration::RTCConfiguration, sdp::session_description::RTCSessionDescription,
            RTCPeerConnection,
        },
    };

    // =========================================================================
    // Payload wire format (identical across all 4 protocol stacks)
    // =========================================================================
    // [0]: kind (1=Video, 2=Audio, 3=Mouse, 4=Input, 5=File)
    // [1]: flags (bit0 = keyframe)
    // [2..10]: send_time_us (u64 BE, microseconds since scenario start)
    // [10..]: payload bytes

    const KIND_VIDEO: u8 = 1;
    const KIND_AUDIO: u8 = 2;
    const KIND_MOUSE: u8 = 3;
    const KIND_INPUT: u8 = 4;
    const KIND_FILE: u8 = 5;

    const HDR_LEN: usize = 10;
    const VIDEO_IFRAME_BYTES: usize = 45_000;
    const VIDEO_PFRAME_BYTES: usize = 12_000;
    const AUDIO_PKT_BYTES: usize = 160;
    const MOUSE_EVT_BYTES: usize = 10;
    const INPUT_EVT_BYTES: usize = 32;
    const TRAD_FILE_BLOCK_BYTES: usize = 512 * 1024;
    const TAILHTTP_FILE_CHUNK_BYTES: usize = 64 * 1024;

    const VIDEO_INTERVAL_US: u64 = 16_667; // 60 fps
    const AUDIO_INTERVAL_US: u64 = 20_000; // 50 pps
    const MOUSE_INTERVAL_US: u64 = 8_000; // 125 Hz
    const INPUT_INTERVAL_US: u64 = 100_000; // 10 Hz

    const WEBRTC_MAX_FRAG_PAYLOAD: usize = 60_000;
    const WEBRTC_FRAG_END: u8 = 0;
    const WEBRTC_FRAG_MORE: u8 = 1;

    fn now_us(epoch: Instant) -> u64 {
        epoch.elapsed().as_micros() as u64
    }

    fn build_payload(kind: u8, flags: u8, send_us: u64, total_len: usize, seq: u64) -> Bytes {
        let len = total_len.max(HDR_LEN);
        let mut buf = BytesMut::with_capacity(len);
        buf.put_u8(kind);
        buf.put_u8(flags);
        buf.put_u64(send_us);
        if len > HDR_LEN {
            let fill = ((seq & 0x7F) as u8) ^ 0x5A;
            buf.put_bytes(fill, len - HDR_LEN);
        }
        buf.freeze()
    }

    fn parse_header(data: &[u8]) -> Option<(u8, u8, u64)> {
        if data.len() < HDR_LEN {
            return None;
        }
        let kind = data[0];
        let flags = data[1];
        let send_us = u64::from_be_bytes([
            data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
        ]);
        Some((kind, flags, send_us))
    }

    // =========================================================================
    // Latency / Jitter / Delivery statistics
    // =========================================================================

    #[derive(Clone, Default)]
    struct StreamMetrics {
        video_sent: u64,
        video_lat_ms: Vec<(f64, f64)>, // (recv_sec, latency_ms)
        audio_sent: u64,
        audio_lat_ms: Vec<f64>,
        audio_jitter_ms: f64,
        audio_prev_transit_ms: Option<f64>,
        mouse_sent: u64,
        mouse_lat_ms: Vec<(f64, f64)>, // (recv_sec, latency_ms)
        input_sent: u64,
        input_lat_ms: Vec<f64>,
        app_rx_bytes: u64,
        file_rx_bytes: u64,
    }

    impl StreamMetrics {
        fn record_rx(&mut self, data: &[u8], epoch: Instant) {
            let Some((kind, _flags, send_us)) = parse_header(data) else {
                return;
            };
            let recv_us = now_us(epoch);
            let lat_ms = recv_us.saturating_sub(send_us) as f64 / 1000.0;
            let recv_sec = recv_us as f64 / 1_000_000.0;
            self.app_rx_bytes = self.app_rx_bytes.saturating_add(data.len() as u64);

            match kind {
                KIND_VIDEO => self.video_lat_ms.push((recv_sec, lat_ms)),
                KIND_AUDIO => {
                    self.audio_lat_ms.push(lat_ms);
                    // RFC 3550 interarrival jitter estimator
                    if let Some(prev) = self.audio_prev_transit_ms {
                        let d = (lat_ms - prev).abs();
                        self.audio_jitter_ms += (d - self.audio_jitter_ms) / 16.0;
                    }
                    self.audio_prev_transit_ms = Some(lat_ms);
                }
                KIND_MOUSE => self.mouse_lat_ms.push((recv_sec, lat_ms)),
                KIND_INPUT => self.input_lat_ms.push(lat_ms),
                KIND_FILE => {
                    self.file_rx_bytes = self.file_rx_bytes.saturating_add(data.len() as u64);
                }
                _ => {}
            }
        }
    }

    #[derive(Clone, Copy, Default)]
    struct PctSummary {
        count: usize,
        p50: f64,
        p95: f64,
        p99: f64,
        max: f64,
    }

    fn summarize(values: &[f64]) -> PctSummary {
        if values.is_empty() {
            return PctSummary::default();
        }
        let mut s = values.to_vec();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let idx = |q: f64| -> f64 {
            let pos = ((s.len() - 1) as f64 * q).round() as usize;
            s[pos.min(s.len() - 1)]
        };
        PctSummary {
            count: s.len(),
            p50: idx(0.50),
            p95: idx(0.95),
            p99: idx(0.99),
            max: *s.last().unwrap_or(&0.0),
        }
    }

    fn filter_window(samples: &[(f64, f64)], start_s: f64, end_s: f64) -> Vec<f64> {
        samples
            .iter()
            .filter(|(t, _)| *t >= start_s && *t <= end_s)
            .map(|(_, v)| *v)
            .collect()
    }

    fn all_values(samples: &[(f64, f64)]) -> Vec<f64> {
        samples.iter().map(|(_, v)| *v).collect()
    }

    // =========================================================================
    // Shared Token-Bucket / FIFO Bottleneck Link Pipe (UDP + TCP capable)
    // =========================================================================

    #[derive(Clone)]
    struct LinkSpec {
        one_way_delay_ms: f64,
        jitter_ms: f64,
        loss_rate: f64,
        burst_loss_prob: f64,
        burst_len: usize,
        bw_bps: Arc<AtomicU64>,
        udp_max_queue_ms: f64,
        tcp_backpressure_ms: f64,
        seed: u64,
    }

    struct SharedPipe {
        spec: LinkSpec,
        next_free: StdMutex<Instant>,
        rng: StdMutex<StdRng>,
        burst_remaining: StdMutex<usize>,
        // TCP SACK / Fast-Retransmit 1-RTT HoL stall release timestamp
        tcp_hol_release: StdMutex<Instant>,
        tcp_last_deliver: StdMutex<Instant>,
        pkts_in: AtomicU64,
        pkts_drop_loss: AtomicU64,
        pkts_drop_queue: AtomicU64,
        bytes_forwarded: AtomicU64,
    }

    impl SharedPipe {
        fn new(spec: LinkSpec) -> Arc<Self> {
            let now = Instant::now();
            let rng = StdRng::seed_from_u64(spec.seed);
            Arc::new(Self {
                spec,
                next_free: StdMutex::new(now),
                rng: StdMutex::new(rng),
                burst_remaining: StdMutex::new(0),
                tcp_hol_release: StdMutex::new(now),
                tcp_last_deliver: StdMutex::new(now),
                pkts_in: AtomicU64::new(0),
                pkts_drop_loss: AtomicU64::new(0),
                pkts_drop_queue: AtomicU64::new(0),
                bytes_forwarded: AtomicU64::new(0),
            })
        }

        fn should_drop_random(&self) -> bool {
            let mut rem = match self.burst_remaining.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if *rem > 0 {
                *rem -= 1;
                return true;
            }
            let mut rng = match self.rng.lock() {
                Ok(g) => g,
                Err(_) => return false,
            };
            if self.spec.burst_loss_prob > 0.0 && rng.gen::<f64>() < self.spec.burst_loss_prob {
                *rem = self.spec.burst_len.saturating_sub(1);
                return true;
            }
            self.spec.loss_rate > 0.0 && rng.gen::<f64>() < self.spec.loss_rate
        }

        fn sample_jitter_ms(&self) -> f64 {
            if self.spec.jitter_ms <= 0.0 {
                return 0.0;
            }
            let mut rng = match self.rng.lock() {
                Ok(g) => g,
                Err(_) => return 0.0,
            };
            rng.gen_range(-self.spec.jitter_ms..=self.spec.jitter_ms)
        }

        /// Admits a real UDP datagram: applies random/burst drop, shared FIFO link serialization,
        /// tail-drop queue bound, and propagation delay + jitter.
        fn admit_udp(&self, payload_len: usize) -> Option<Instant> {
            self.pkts_in.fetch_add(1, Ordering::Relaxed);
            if self.should_drop_random() {
                self.pkts_drop_loss.fetch_add(1, Ordering::Relaxed);
                return None;
            }

            let wire_bytes = (payload_len + 28) as u128; // IPv4 + UDP header
            let bw = self.spec.bw_bps.load(Ordering::Relaxed).max(100_000) as u128;
            let ser_us = ((wire_bytes * 8 * 1_000_000) / bw) as u64;
            let max_q_us = (self.spec.udp_max_queue_ms * 1000.0) as u64;

            let now = Instant::now();
            let depart = {
                let mut nf = match self.next_free.lock() {
                    Ok(g) => g,
                    Err(_) => return None,
                };
                let cur_q_us = if *nf > now {
                    (*nf - now).as_micros() as u64
                } else {
                    0
                };
                if cur_q_us.saturating_add(ser_us) > max_q_us {
                    self.pkts_drop_queue.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                let start = if *nf > now { *nf } else { now };
                let end = start + Duration::from_micros(ser_us);
                *nf = end;
                end
            };

            self.bytes_forwarded
                .fetch_add(payload_len as u64, Ordering::Relaxed);
            let prop_ms = (self.spec.one_way_delay_ms + self.sample_jitter_ms()).max(0.0);
            Some(depart + Duration::from_secs_f64(prop_ms / 1000.0))
        }

        /// Enforces TCP window backpressure against the shared bottleneck queue before admitting a segment.
        async fn wait_tcp_backpressure(&self, stop: &AtomicBool) {
            let cap_us = (self.spec.tcp_backpressure_ms * 1000.0) as u64;
            loop {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let wait_us = {
                    let nf = match self.next_free.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    let now = Instant::now();
                    if *nf > now {
                        let q_us = (*nf - now).as_micros() as u64;
                        q_us.saturating_sub(cap_us)
                    } else {
                        0
                    }
                };
                if wait_us < 500 {
                    return;
                }
                tokio::time::sleep(Duration::from_micros(wait_us.min(20_000))).await;
            }
        }

        /// Admits a TCP segment (<= 1460B) onto the same shared FIFO serialization clock,
        /// preserving strict in-order byte delivery and applying a 1-RTT Fast-Retransmit HoL stall
        /// model when `loss_rate > 0` (explicitly documented since loopback TCP has 0% kernel loss).
        fn admit_tcp_segment(&self, seg_len: usize) -> Instant {
            self.pkts_in.fetch_add(1, Ordering::Relaxed);
            let wire_bytes = (seg_len + 40) as u128; // IPv4 + TCP header
            let bw = self.spec.bw_bps.load(Ordering::Relaxed).max(100_000) as u128;
            let ser_us = ((wire_bytes * 8 * 1_000_000) / bw) as u64;

            let now = Instant::now();
            let depart = {
                let mut nf = match self.next_free.lock() {
                    Ok(g) => g,
                    Err(_) => return now,
                };
                let start = if *nf > now { *nf } else { now };
                let end = start + Duration::from_micros(ser_us);
                *nf = end;
                end
            };

            self.bytes_forwarded
                .fetch_add(seg_len as u64, Ordering::Relaxed);
            let prop_ms = (self.spec.one_way_delay_ms + self.sample_jitter_ms()).max(0.0);
            let mut deliver = depart + Duration::from_secs_f64(prop_ms / 1000.0);

            if self.spec.loss_rate > 0.0 || self.spec.burst_loss_prob > 0.0 {
                let rtt_ms = (self.spec.one_way_delay_ms * 2.0).max(2.0);
                let mut hol = match self.tcp_hol_release.lock() {
                    Ok(g) => g,
                    Err(_) => return deliver,
                };
                if deliver >= *hol && self.should_drop_random() {
                    self.pkts_drop_loss.fetch_add(1, Ordering::Relaxed);
                    // Model SACK Fast-Retransmit recovery (~1 RTT + dup-ACK detection delay).
                    let recovery_ms = rtt_ms + if seg_len < 200 { 24.0 } else { 4.0 };
                    *hol = deliver + Duration::from_secs_f64(recovery_ms / 1000.0);
                }
                if *hol > deliver {
                    deliver = *hol;
                }
            }

            if let Ok(mut last) = self.tcp_last_deliver.lock() {
                if *last > deliver {
                    deliver = *last;
                }
                *last = deliver;
            }
            deliver
        }
    }

    // =========================================================================
    // In-Process UDP Impairment Proxy (real UDP sockets, min-heap scheduler)
    // =========================================================================

    struct UdpImpairmentProxy {
        addr_for_a: SocketAddr, // Peer A sends here (thinks this is Peer B)
        addr_for_b: SocketAddr, // Peer B sends here (thinks this is Peer A)
        peer_a: Arc<StdMutex<Option<SocketAddr>>>,
        peer_b: Arc<StdMutex<Option<SocketAddr>>>,
        pipe_a_to_b: Arc<SharedPipe>,
        pipe_b_to_a: Arc<SharedPipe>,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
        tasks: Vec<JoinHandle<()>>,
    }

    impl UdpImpairmentProxy {
        async fn start(pipe_a_to_b: Arc<SharedPipe>, pipe_b_to_a: Arc<SharedPipe>) -> Result<Self> {
            let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            let addr_for_a = sock_a.local_addr()?;
            let addr_for_b = sock_b.local_addr()?;
            let peer_a: Arc<StdMutex<Option<SocketAddr>>> = Arc::new(StdMutex::new(None));
            let peer_b: Arc<StdMutex<Option<SocketAddr>>> = Arc::new(StdMutex::new(None));
            let stop = Arc::new(AtomicBool::new(false));
            let stop_notify = Arc::new(Notify::new());

            let (tx_ab, rx_ab) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
            let (tx_ba, rx_ba) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();

            let t1 = spawn_udp_rx_loop(
                Arc::clone(&sock_a),
                Arc::clone(&peer_a),
                Arc::clone(&pipe_a_to_b),
                tx_ab,
                Arc::clone(&stop),
                Arc::clone(&stop_notify),
            );
            let t2 = spawn_udp_tx_loop(
                Arc::clone(&sock_b),
                Arc::clone(&peer_b),
                rx_ab,
                Arc::clone(&stop),
                Arc::clone(&stop_notify),
            );
            let t3 = spawn_udp_rx_loop(
                Arc::clone(&sock_b),
                Arc::clone(&peer_b),
                Arc::clone(&pipe_b_to_a),
                tx_ba,
                Arc::clone(&stop),
                Arc::clone(&stop_notify),
            );
            let t4 = spawn_udp_tx_loop(
                Arc::clone(&sock_a),
                Arc::clone(&peer_a),
                rx_ba,
                Arc::clone(&stop),
                Arc::clone(&stop_notify),
            );

            Ok(Self {
                addr_for_a,
                addr_for_b,
                peer_a,
                peer_b,
                pipe_a_to_b,
                pipe_b_to_a,
                stop,
                stop_notify,
                tasks: vec![t1, t2, t3, t4],
            })
        }

        fn set_peer_a(&self, addr: SocketAddr) {
            if let Ok(mut g) = self.peer_a.lock() {
                *g = Some(addr);
            }
        }

        fn set_peer_b(&self, addr: SocketAddr) {
            if let Ok(mut g) = self.peer_b.lock() {
                *g = Some(addr);
            }
        }

        fn addr_for_a(&self) -> SocketAddr {
            self.addr_for_a
        }

        fn addr_for_b(&self) -> SocketAddr {
            self.addr_for_b
        }

        fn total_udp_drops(&self) -> (u64, u64) {
            let loss = self.pipe_a_to_b.pkts_drop_loss.load(Ordering::Relaxed)
                + self.pipe_b_to_a.pkts_drop_loss.load(Ordering::Relaxed);
            let queue = self.pipe_a_to_b.pkts_drop_queue.load(Ordering::Relaxed)
                + self.pipe_b_to_a.pkts_drop_queue.load(Ordering::Relaxed);
            (loss, queue)
        }

        async fn shutdown(self) {
            self.stop.store(true, Ordering::Release);
            self.stop_notify.notify_waiters();
            for t in self.tasks {
                t.abort();
                let _ = t.await;
            }
        }
    }

    fn spawn_udp_rx_loop(
        sock: Arc<UdpSocket>,
        learned_src: Arc<StdMutex<Option<SocketAddr>>>,
        pipe: Arc<SharedPipe>,
        tx: mpsc::UnboundedSender<(Instant, Vec<u8>)>,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let res = tokio::select! {
                    biased;
                    _ = stop_notify.notified() => break,
                    r = sock.recv_from(&mut buf) => r,
                };
                let Ok((n, from)) = res else {
                    break;
                };
                if n == 0 {
                    continue;
                }
                if let Ok(mut g) = learned_src.lock() {
                    *g = Some(from);
                }
                if let Some(deliver_at) = pipe.admit_udp(n) {
                    if tx.send((deliver_at, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        })
    }

    fn spawn_udp_tx_loop(
        sock: Arc<UdpSocket>,
        dst_holder: Arc<StdMutex<Option<SocketAddr>>>,
        mut rx: mpsc::UnboundedReceiver<(Instant, Vec<u8>)>,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut heap: BinaryHeap<Reverse<(Instant, u64, Vec<u8>)>> = BinaryHeap::new();
            let mut seq: u64 = 0;

            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let next_due = heap.peek().map(|Reverse((t, _, _))| *t);
                match next_due {
                    None => {
                        tokio::select! {
                            biased;
                            _ = stop_notify.notified() => break,
                            item = rx.recv() => match item {
                                Some((t, data)) => {
                                    seq = seq.wrapping_add(1);
                                    heap.push(Reverse((t, seq, data)));
                                }
                                None => break,
                            }
                        }
                    }
                    Some(due) => {
                        let now = Instant::now();
                        if due <= now {
                            if let Some(Reverse((_, _, pkt))) = heap.pop() {
                                let dst = dst_holder.lock().ok().and_then(|g| *g);
                                if let Some(addr) = dst {
                                    let _ = sock.send_to(&pkt, addr).await;
                                }
                            }
                        } else {
                            let sleep_dur = due.saturating_duration_since(now);
                            let sleep = tokio::time::sleep(sleep_dur);
                            tokio::pin!(sleep);
                            tokio::select! {
                                biased;
                                _ = stop_notify.notified() => break,
                                item = rx.recv() => match item {
                                    Some((t, data)) => {
                                        seq = seq.wrapping_add(1);
                                        heap.push(Reverse((t, seq, data)));
                                    }
                                    None => break,
                                },
                                _ = &mut sleep => {}
                            }
                        }
                    }
                }
            }
        })
    }

    // =========================================================================
    // In-Process TCP Impairment Proxy (multi-connection, shared SharedPipe)
    // =========================================================================

    struct TcpImpairmentProxy {
        listen_addr: SocketAddr,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
        accept_task: JoinHandle<()>,
    }

    impl TcpImpairmentProxy {
        /// Accepts connections from clients on `listen_addr` and forwards them to `target_addr` (host).
        /// `pipe_host_to_client` impairs host -> client bytes; `pipe_client_to_host` impairs client -> host bytes.
        async fn start(
            target_addr: SocketAddr,
            pipe_host_to_client: Arc<SharedPipe>,
            pipe_client_to_host: Arc<SharedPipe>,
        ) -> Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let listen_addr = listener.local_addr()?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_notify = Arc::new(Notify::new());

            let stop_c = Arc::clone(&stop);
            let notify_c = Arc::clone(&stop_notify);
            let accept_task = tokio::spawn(async move {
                let mut child_tasks: Vec<JoinHandle<()>> = Vec::new();
                loop {
                    if stop_c.load(Ordering::Acquire) {
                        break;
                    }
                    let accepted = tokio::select! {
                        biased;
                        _ = notify_c.notified() => break,
                        r = listener.accept() => r,
                    };
                    let Ok((client_stream, _)) = accepted else {
                        break;
                    };
                    let _ = client_stream.set_nodelay(true);
                    let Ok(host_stream) = TcpStream::connect(target_addr).await else {
                        continue;
                    };
                    let _ = host_stream.set_nodelay(true);

                    let (c_read, c_write) = client_stream.into_split();
                    let (h_read, h_write) = host_stream.into_split();

                    child_tasks.push(spawn_tcp_dir_forward(
                        h_read,
                        c_write,
                        Arc::clone(&pipe_host_to_client),
                        Arc::clone(&stop_c),
                        Arc::clone(&notify_c),
                    ));
                    child_tasks.push(spawn_tcp_dir_forward(
                        c_read,
                        h_write,
                        Arc::clone(&pipe_client_to_host),
                        Arc::clone(&stop_c),
                        Arc::clone(&notify_c),
                    ));
                }
                for h in child_tasks {
                    h.abort();
                    let _ = h.await;
                }
            });

            Ok(Self {
                listen_addr,
                stop,
                stop_notify,
                accept_task,
            })
        }

        fn listen_addr(&self) -> SocketAddr {
            self.listen_addr
        }

        async fn shutdown(self) {
            self.stop.store(true, Ordering::Release);
            self.stop_notify.notify_waiters();
            self.accept_task.abort();
            let _ = self.accept_task.await;
        }
    }

    fn spawn_tcp_dir_forward(
        mut reader: tokio::net::tcp::OwnedReadHalf,
        mut writer: tokio::net::tcp::OwnedWriteHalf,
        pipe: Arc<SharedPipe>,
        stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(512);
            let stop_w = Arc::clone(&stop);
            let notify_w = Arc::clone(&stop_notify);
            let w_task = tokio::spawn(async move {
                while !stop_w.load(Ordering::Acquire) {
                    let item = tokio::select! {
                        biased;
                        _ = notify_w.notified() => break,
                        v = rx.recv() => v,
                    };
                    let Some((deliver_at, data)) = item else {
                        break;
                    };
                    let now = Instant::now();
                    if deliver_at > now {
                        let dur = deliver_at.saturating_duration_since(now);
                        let sleep = tokio::time::sleep(dur);
                        tokio::pin!(sleep);
                        tokio::select! {
                            biased;
                            _ = notify_w.notified() => break,
                            _ = &mut sleep => {}
                        }
                    }
                    if writer.write_all(&data).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
            });

            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Acquire) {
                pipe.wait_tcp_backpressure(&stop).await;
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let n = tokio::select! {
                    biased;
                    _ = stop_notify.notified() => break,
                    r = reader.read(&mut buf) => match r {
                        Ok(n) => n,
                        Err(_) => break,
                    }
                };
                if n == 0 {
                    break;
                }
                // Split into 1460-byte TCP MSS segments for faithful pacing and HoL modeling.
                for chunk in buf[..n].chunks(1460) {
                    let deliver_at = pipe.admit_tcp_segment(chunk.len());
                    if tx.send((deliver_at, chunk.to_vec())).await.is_err() {
                        break;
                    }
                }
            }
            drop(tx);
            let _ = tokio::time::timeout(Duration::from_millis(300), w_task).await;
        })
    }

    // =========================================================================
    // SDP Candidate Rewriting Helpers (for routing UDP through UdpImpairmentProxy)
    // =========================================================================

    fn extract_ipv4_host_port(sdp: &str) -> Option<u16> {
        for line in sdp.lines() {
            let l = line.trim();
            if l.starts_with("a=candidate:") {
                let parts: Vec<&str> = l.split_whitespace().collect();
                // a=candidate:<found> <comp> <proto> <prio> <ip> <port> typ <type>
                if parts.len() >= 8 && parts[4] == "127.0.0.1" && parts[7] == "host" {
                    if let Ok(port) = parts[5].parse::<u16>() {
                        return Some(port);
                    }
                }
            }
        }
        None
    }

    fn rewrite_ipv4_host_port(sdp: &str, old_port: u16, new_port: u16) -> String {
        let mut out = String::with_capacity(sdp.len() + 32);
        let needle = format!(" 127.0.0.1 {} ", old_port);
        let replacement = format!(" 127.0.0.1 {} ", new_port);
        for line in sdp.split_inclusive('\n') {
            if line.starts_with("a=candidate:") && line.contains(&needle) {
                out.push_str(&line.replacen(&needle, &replacement, 1));
            } else {
                out.push_str(line);
            }
        }
        out
    }

    // =========================================================================
    // Protocol Stack Connection Helpers
    // =========================================================================

    /// 1. Traditional TCP: FramedStream + BytesCodec + Sodium secretbox (XSalsa20-Poly1305)
    async fn connect_traditional_tcp(
        pipe_h2c: Arc<SharedPipe>,
        pipe_c2h: Arc<SharedPipe>,
    ) -> Result<(FramedStream, FramedStream, TcpImpairmentProxy, f64)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let host_addr = listener.local_addr()?;
        let proxy = TcpImpairmentProxy::start(host_addr, pipe_h2c, pipe_c2h).await?;
        let proxy_addr = proxy.listen_addr();

        let t0 = Instant::now();
        let accept_fut = listener.accept();
        let connect_fut = TcpStream::connect(proxy_addr);
        let (acc_res, conn_res) = tokio::join!(accept_fut, connect_fut);
        let (host_tcp, _) = acc_res?;
        let client_tcp = conn_res?;
        let _ = host_tcp.set_nodelay(true);
        let _ = client_tcp.set_nodelay(true);

        let mut host_fs = FramedStream::from(host_tcp, host_addr);
        let mut client_fs = FramedStream::from(client_tcp, proxy_addr);

        // Perform a real 1-RTT key-exchange ping-pong + Sodium secretbox activation
        let key = secretbox::gen_key();
        client_fs.send_raw(key.0.to_vec()).await?;
        let k_bytes = tokio::time::timeout(Duration::from_secs(5), host_fs.next())
            .await
            .map_err(|_| anyhow!("TCP handshake recv timeout"))?
            .ok_or_else(|| anyhow!("TCP handshake EOF"))??;
        let host_key = secretbox::Key::from_slice(&k_bytes)
            .ok_or_else(|| anyhow!("invalid secretbox key length"))?;
        host_fs.set_key(host_key);
        client_fs.set_key(key);
        host_fs.send_raw(b"RD_KX_OK".to_vec()).await?;
        let ack = tokio::time::timeout(Duration::from_secs(5), client_fs.next())
            .await
            .map_err(|_| anyhow!("TCP KX ack timeout"))?
            .ok_or_else(|| anyhow!("TCP KX ack EOF"))??;
        if ack.as_ref() != b"RD_KX_OK" {
            return Err(anyhow!("TCP KX mismatch"));
        }

        let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok((host_fs, client_fs, proxy, handshake_ms))
    }

    /// 2. Traditional WebRTC: direct `webrtc-rs` single ordered reliable `"bootstrap"` SCTP DataChannel
    /// with 1-byte `FRAG_MORE`/`FRAG_END` 60000B framing matching `libs/hbb_common/src/webrtc.rs`.
    struct TraditionalWebRtcPair {
        pc_host: Arc<RTCPeerConnection>,
        pc_client: Arc<RTCPeerConnection>,
        dc_host: Arc<DetachedDataChannel>,
        dc_client: Arc<DetachedDataChannel>,
        proxy: UdpImpairmentProxy,
        handshake_ms: f64,
    }

    impl TraditionalWebRtcPair {
        async fn connect(
            pipe_h2c: Arc<SharedPipe>,
            pipe_c2h: Arc<SharedPipe>,
        ) -> Result<Self> {
            // Match RustDesk's default WebRTC SCTP setting in libs/hbb_common/src/webrtc.rs.
            webrtc::sctp::association::set_no_congestion_control(true);

            let proxy = UdpImpairmentProxy::start(pipe_h2c, pipe_c2h).await?;

            let make_pc = || async {
                let mut s = SettingEngine::default();
                s.detach_data_channels();
                s.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
                s.set_include_loopback_candidate(true);
                s.set_ip_filter(Box::new(|ip: IpAddr| ip == IpAddr::V4(Ipv4Addr::LOCALHOST)));
                let api = APIBuilder::new().with_setting_engine(s).build();
                let pc = api
                    .new_peer_connection(RTCConfiguration {
                        ice_servers: Vec::new(),
                        ..Default::default()
                    })
                    .await?;
                Ok::<Arc<RTCPeerConnection>, anyhow::Error>(Arc::new(pc))
            };

            let t0 = Instant::now();
            let pc_host = make_pc().await?;
            let pc_client = make_pc().await?;

            let (host_open_tx, host_open_rx) = tokio::sync::oneshot::channel::<()>();
            let host_open_tx = Arc::new(StdMutex::new(Some(host_open_tx)));
            let host_dc_raw = pc_host.create_data_channel("bootstrap", None).await?;
            {
                let tx = Arc::clone(&host_open_tx);
                host_dc_raw.on_open(Box::new(move || {
                    if let Ok(mut g) = tx.lock() {
                        if let Some(s) = g.take() {
                            let _ = s.send(());
                        }
                    }
                    Box::pin(async {})
                }));
            }

            let (client_dc_tx, client_dc_rx) =
                tokio::sync::oneshot::channel::<Arc<webrtc::data_channel::RTCDataChannel>>();
            let client_dc_tx = Arc::new(StdMutex::new(Some(client_dc_tx)));
            pc_client.on_data_channel(Box::new(move |dc| {
                let tx = Arc::clone(&client_dc_tx);
                Box::pin(async move {
                    let dc_c = Arc::clone(&dc);
                    dc.on_open(Box::new(move || {
                        let dc_inner = Arc::clone(&dc_c);
                        let tx_inner = Arc::clone(&tx);
                        Box::pin(async move {
                            if let Ok(mut g) = tx_inner.lock() {
                                if let Some(s) = g.take() {
                                    let _ = s.send(dc_inner);
                                }
                            }
                        })
                    }));
                })
            }));

            // Host gathers offer
            let offer = pc_host.create_offer(None).await?;
            let mut gather_h = pc_host.gathering_complete_promise().await;
            pc_host.set_local_description(offer).await?;
            let _ = tokio::time::timeout(Duration::from_secs(5), gather_h.recv()).await;
            let host_desc = pc_host
                .local_description()
                .await
                .ok_or_else(|| anyhow!("WebRTC host missing local_description"))?;

            let host_udp_port = extract_ipv4_host_port(&host_desc.sdp)
                .ok_or_else(|| anyhow!("WebRTC host SDP missing 127.0.0.1 candidate"))?;
            proxy.set_peer_a(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_udp_port,
            ));
            let offer_for_client = rewrite_ipv4_host_port(
                &host_desc.sdp,
                host_udp_port,
                proxy.addr_for_b().port(),
            );

            // Client applies rewritten offer & gathers answer
            pc_client
                .set_remote_description(RTCSessionDescription::offer(offer_for_client)?)
                .await?;
            let answer = pc_client.create_answer(None).await?;
            let mut gather_c = pc_client.gathering_complete_promise().await;
            pc_client.set_local_description(answer).await?;
            let _ = tokio::time::timeout(Duration::from_secs(5), gather_c.recv()).await;
            let client_desc = pc_client
                .local_description()
                .await
                .ok_or_else(|| anyhow!("WebRTC client missing local_description"))?;

            let client_udp_port = extract_ipv4_host_port(&client_desc.sdp)
                .ok_or_else(|| anyhow!("WebRTC client SDP missing 127.0.0.1 candidate"))?;
            proxy.set_peer_b(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                client_udp_port,
            ));
            let answer_for_host = rewrite_ipv4_host_port(
                &client_desc.sdp,
                client_udp_port,
                proxy.addr_for_a().port(),
            );
            pc_host
                .set_remote_description(RTCSessionDescription::answer(answer_for_host)?)
                .await?;

            let (r1, r2) = tokio::join!(
                tokio::time::timeout(Duration::from_secs(12), host_open_rx),
                tokio::time::timeout(Duration::from_secs(12), client_dc_rx),
            );
            r1.map_err(|_| anyhow!("WebRTC host DataChannel open timeout"))?
                .map_err(|_| anyhow!("WebRTC host DataChannel open dropped"))?;
            let client_dc_raw = r2
                .map_err(|_| anyhow!("WebRTC client DataChannel open timeout"))?
                .map_err(|_| anyhow!("WebRTC client DataChannel open dropped"))?;

            let dc_host = host_dc_raw.detach().await?;
            let dc_client = client_dc_raw.detach().await?;
            let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

            Ok(Self {
                pc_host,
                pc_client,
                dc_host,
                dc_client,
                proxy,
                handshake_ms,
            })
        }

        async fn shutdown(self) {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.pc_host.close()).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), self.pc_client.close()).await;
            self.proxy.shutdown().await;
        }
    }

    async fn webrtc_send_framed(dc: &DetachedDataChannel, data: &[u8]) -> Result<()> {
        let mut offset = 0usize;
        loop {
            let end = (offset + WEBRTC_MAX_FRAG_PAYLOAD).min(data.len());
            let is_last = end >= data.len();
            let chunk = &data[offset..end];
            let mut framed = BytesMut::with_capacity(1 + chunk.len());
            framed.put_u8(if is_last {
                WEBRTC_FRAG_END
            } else {
                WEBRTC_FRAG_MORE
            });
            framed.put_slice(chunk);
            dc.write(&framed.freeze()).await?;
            offset = end;
            if is_last {
                break;
            }
        }
        Ok(())
    }

    async fn webrtc_recv_framed(
        dc: &DetachedDataChannel,
        scratch: &mut [u8],
        acc: &mut BytesMut,
    ) -> Result<Option<Bytes>> {
        acc.clear();
        loop {
            let n = dc.read(scratch).await?;
            if n == 0 {
                return Ok(None);
            }
            let hdr = scratch[0];
            acc.extend_from_slice(&scratch[1..n]);
            if hdr == WEBRTC_FRAG_END {
                return Ok(Some(acc.split().freeze()));
            }
        }
    }

    /// 3. TailRTC + TailHTTP Signaling Server (with shared HttpTransferPacer)
    struct TailRtcPair {
        host: TailRtcStream,
        client: TailRtcStream,
        pacer: Arc<HttpTransferPacer>,
        http_server: tailproto::tailhttp::TailHttpServerHandle,
        http_direct_addr: SocketAddr,
        udp_proxy: UdpImpairmentProxy,
        handshake_ms: f64,
    }

    impl TailRtcPair {
        async fn connect(
            pipe_h2c: Arc<SharedPipe>,
            pipe_c2h: Arc<SharedPipe>,
            download_dir: Option<PathBuf>,
            max_bitrate_bps: u32,
        ) -> Result<Self> {
            let pacer = Arc::new(HttpTransferPacer::new());
            let (handler, mut rtc_rx, _http_rx) =
                TailRtcSignalingHandler::new(TailRtcSignalingConfig {
                    tailscale_only: false,
                    min_bitrate_bps: 300_000,
                    max_bitrate_bps,
                    host_ips: vec!["127.0.0.1".to_string()],
                    pacer: Arc::clone(&pacer),
                });

            let server = TailHttpServer::bind(
                TailHttpConfig {
                    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    download_dir,
                    pacer: Arc::clone(&pacer),
                    ..Default::default()
                },
                handler,
            )
            .await?;
            let http_direct_addr = server.local_addr();
            let http_server = server.spawn();

            // Proxy Peer A = Host UDP, Peer B = Client UDP
            let udp_proxy = UdpImpairmentProxy::start(pipe_h2c, pipe_c2h).await?;

            let t0 = Instant::now();
            let client_cfg = TailRtcConfig {
                role: SessionRole::Client,
                min_bitrate_bps: 300_000,
                max_bitrate_bps,
                host_ips: vec!["127.0.0.1".to_string()],
                http_pacer: Some(Arc::clone(&pacer)),
                ..Default::default()
            };
            let mut client_session = TailRtcSession::new(client_cfg)?;
            let client_udp_port = client_session.local_port();
            udp_proxy.set_peer_b(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                client_udp_port,
            ));

            let raw_offer = client_session.create_offer(&["127.0.0.1".to_string()])?;
            // Host will send UDP packets to `udp_proxy.addr_for_a()` -> delivered to Client
            let offer_for_host = rewrite_ipv4_host_port(
                &raw_offer,
                client_udp_port,
                udp_proxy.addr_for_a().port(),
            );

            // Real HTTP/1.1 POST /api/offer signaling through TailHttpClient -> TailHttpServer
            let mut http_client = TailHttpClient::connect(
                http_direct_addr,
                TailHttpClientConfig {
                    timeout: Duration::from_secs(10),
                    pacer: Some(Arc::clone(&pacer)),
                    ..Default::default()
                },
            )
            .await?;
            let resp = http_client
                .post_offer(&OfferRequest {
                    sdp: offer_for_host,
                    codec: Some("h264".to_string()),
                    max_bitrate_bps: Some(max_bitrate_bps as u64),
                    audio: Some(true),
                })
                .await?;

            let host_udp_port = extract_ipv4_host_port(&resp.sdp)
                .ok_or_else(|| anyhow!("TailRTC host answer SDP missing 127.0.0.1 candidate"))?;
            udp_proxy.set_peer_a(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_udp_port,
            ));
            // Client will send UDP packets to `udp_proxy.addr_for_b()` -> delivered to Host
            let answer_for_client = rewrite_ipv4_host_port(
                &resp.sdp,
                host_udp_port,
                udp_proxy.addr_for_b().port(),
            );

            client_session.apply_answer(&answer_for_client)?;
            let host = tokio::time::timeout(Duration::from_secs(10), rtc_rx.recv())
                .await
                .map_err(|_| anyhow!("TailRTC host accept timeout"))?
                .ok_or_else(|| anyhow!("TailRTC accept channel closed"))?;

            let client = TailRtcStream::new(
                client_session,
                Arc::clone(&pacer),
                resp.session_id,
                http_direct_addr,
            );

            tokio::try_join!(
                host.wait_connected(Duration::from_secs(12)),
                client.wait_connected(Duration::from_secs(12)),
            )?;
            let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

            Ok(Self {
                host,
                client,
                pacer,
                http_server,
                http_direct_addr,
                udp_proxy,
                handshake_ms,
            })
        }
    }

    /// 4. TailHTTP direct stream (`POST /api/stream` RFC 9112 Upgrade + `HttpTransferPacer`)
    struct TailHttpPair {
        host: TailHttpStream,
        client: TailHttpStream,
        pacer: Arc<HttpTransferPacer>,
        http_server: tailproto::tailhttp::TailHttpServerHandle,
        tcp_proxy: TcpImpairmentProxy,
        handshake_ms: f64,
    }

    impl TailHttpPair {
        async fn connect(pipe_h2c: Arc<SharedPipe>, pipe_c2h: Arc<SharedPipe>) -> Result<Self> {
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
            .await?;
            let host_addr = server.local_addr();
            let http_server = server.spawn();

            let tcp_proxy = TcpImpairmentProxy::start(host_addr, pipe_h2c, pipe_c2h).await?;

            let t0 = Instant::now();
            let client =
                dial_tailhttp(tcp_proxy.listen_addr(), None, Some(Arc::clone(&pacer))).await?;
            let host = tokio::time::timeout(Duration::from_secs(5), http_rx.recv())
                .await
                .map_err(|_| anyhow!("TailHTTP server accept timeout"))?
                .ok_or_else(|| anyhow!("TailHTTP accept channel closed"))?;
            let handshake_ms = t0.elapsed().as_secs_f64() * 1000.0;

            Ok(Self {
                host,
                client,
                pacer,
                http_server,
                tcp_proxy,
                handshake_ms,
            })
        }
    }

    // =========================================================================
    // Unified Workload Runner across all 4 stacks
    // =========================================================================

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum StackKind {
        TraditionalTcp,
        TraditionalWebRtc,
        TailRtc,
        TailHttp,
    }

    impl StackKind {
        fn label(self) -> &'static str {
            match self {
                Self::TraditionalTcp => "Traditional TCP",
                Self::TraditionalWebRtc => "Traditional WebRTC",
                Self::TailRtc => "TailRTC + TailHTTP",
                Self::TailHttp => "TailHTTP",
            }
        }
    }

    struct ScenarioConfig {
        name: &'static str,
        duration: Duration,
        one_way_delay_ms: f64,
        jitter_ms: f64,
        loss_rate: f64,
        initial_bw_bps: u64,
        bw_steps: Vec<(Duration, u64)>, // (elapsed_offset, new_bw_bps)
        concurrent_file_transfer: bool,
        udp_max_queue_ms: f64,
        tcp_backpressure_ms: f64,
    }

    struct RunResult {
        stack: StackKind,
        handshake_ms: f64,
        metrics: StreamMetrics,
        duration_sec: f64,
        tailrtc_stats: Option<TailRtcStats>,
        bwe_trace_mbps: Vec<(f64, f64)>,
        pacer_snapshot: Option<PacerSnapshot>,
        pacer_min_cap_bps: Option<u64>,
        udp_drops_loss: u64,
        udp_drops_queue: u64,
        file_bytes_transferred: u64,
        file_elapsed_sec: f64,
    }

    async fn run_stack_scenario(stack: StackKind, cfg: &ScenarioConfig) -> Result<RunResult> {
        let bw_h2c = Arc::new(AtomicU64::new(cfg.initial_bw_bps));
        let bw_c2h = Arc::new(AtomicU64::new(cfg.initial_bw_bps));

        let pipe_h2c = SharedPipe::new(LinkSpec {
            one_way_delay_ms: cfg.one_way_delay_ms,
            jitter_ms: cfg.jitter_ms,
            loss_rate: cfg.loss_rate,
            burst_loss_prob: 0.0,
            burst_len: 1,
            bw_bps: Arc::clone(&bw_h2c),
            udp_max_queue_ms: cfg.udp_max_queue_ms,
            tcp_backpressure_ms: cfg.tcp_backpressure_ms,
            seed: 0x5441_494C_0001,
        });
        let pipe_c2h = SharedPipe::new(LinkSpec {
            one_way_delay_ms: cfg.one_way_delay_ms,
            jitter_ms: cfg.jitter_ms,
            loss_rate: cfg.loss_rate,
            burst_loss_prob: 0.0,
            burst_len: 1,
            bw_bps: Arc::clone(&bw_c2h),
            udp_max_queue_ms: cfg.udp_max_queue_ms,
            tcp_backpressure_ms: cfg.tcp_backpressure_ms,
            seed: 0x5441_494C_0002,
        });

        // Bandwidth step controller (Scenario 3)
        let stop_steps = Arc::new(AtomicBool::new(false));
        let step_task = if !cfg.bw_steps.is_empty() {
            let steps = cfg.bw_steps.clone();
            let bw1 = Arc::clone(&bw_h2c);
            let bw2 = Arc::clone(&bw_c2h);
            let st = Arc::clone(&stop_steps);
            Some(tokio::spawn(async move {
                let start = Instant::now();
                for (offset, new_bps) in steps {
                    let target = start + offset;
                    let now = Instant::now();
                    if target > now {
                        tokio::time::sleep(target - now).await;
                    }
                    if st.load(Ordering::Acquire) {
                        break;
                    }
                    bw1.store(new_bps, Ordering::Release);
                    bw2.store(new_bps, Ordering::Release);
                }
            }))
        } else {
            None
        };

        let res = match stack {
            StackKind::TraditionalTcp => {
                run_traditional_tcp(cfg, Arc::clone(&pipe_h2c), Arc::clone(&pipe_c2h)).await
            }
            StackKind::TraditionalWebRtc => {
                run_traditional_webrtc(cfg, Arc::clone(&pipe_h2c), Arc::clone(&pipe_c2h)).await
            }
            StackKind::TailRtc => {
                run_tailrtc(cfg, Arc::clone(&pipe_h2c), Arc::clone(&pipe_c2h)).await
            }
            StackKind::TailHttp => {
                run_tailhttp(cfg, Arc::clone(&pipe_h2c), Arc::clone(&pipe_c2h)).await
            }
        };

        stop_steps.store(true, Ordering::Release);
        if let Some(t) = step_task {
            t.abort();
            let _ = t.await;
        }
        res
    }

    // -------------------------------------------------------------------------
    // Runner 1: Traditional TCP (FramedStream + Sodium secretbox)
    // -------------------------------------------------------------------------
    async fn run_traditional_tcp(
        cfg: &ScenarioConfig,
        pipe_h2c: Arc<SharedPipe>,
        pipe_c2h: Arc<SharedPipe>,
    ) -> Result<RunResult> {
        let (mut host, mut client, proxy, handshake_ms) =
            connect_traditional_tcp(pipe_h2c, pipe_c2h).await?;

        let epoch = Instant::now();
        let stop_at = tokio::time::Instant::now() + cfg.duration;
        let drain_at = stop_at + Duration::from_millis(400);
        let concurrent_file = cfg.concurrent_file_transfer;

        let host_task = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut video_tick = tokio::time::interval(Duration::from_micros(VIDEO_INTERVAL_US));
            let mut audio_tick = tokio::time::interval(Duration::from_micros(AUDIO_INTERVAL_US));
            let mut file_tick = tokio::time::interval(Duration::from_millis(80));
            video_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            file_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut v_seq = 0u64;
            let mut a_seq = 0u64;
            let mut f_seq = 0u64;
            let mut sending = true;

            loop {
                let now = tokio::time::Instant::now();
                if now >= drain_at {
                    break;
                }
                if sending && now >= stop_at {
                    sending = false;
                }

                if sending {
                    tokio::select! {
                        biased;
                        msg = host.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = video_tick.tick() => {
                            let is_kf = (v_seq % 60) == 0;
                            let sz = if is_kf { VIDEO_IFRAME_BYTES } else { VIDEO_PFRAME_BYTES };
                            let p = build_payload(KIND_VIDEO, if is_kf { 1 } else { 0 }, now_us(epoch), sz, v_seq);
                            v_seq += 1;
                            m.video_sent += 1;
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(stop_at) => { sending = false; }
                                r = host.send_raw(p.to_vec()) => { if r.is_err() { break; } }
                            }
                        }
                        _ = audio_tick.tick() => {
                            let p = build_payload(KIND_AUDIO, 0, now_us(epoch), AUDIO_PKT_BYTES, a_seq);
                            a_seq += 1;
                            m.audio_sent += 1;
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(stop_at) => { sending = false; }
                                r = host.send_raw(p.to_vec()) => { if r.is_err() { break; } }
                            }
                        }
                        _ = file_tick.tick(), if concurrent_file => {
                            let p = build_payload(KIND_FILE, 0, now_us(epoch), TRAD_FILE_BLOCK_BYTES, f_seq);
                            f_seq += 1;
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(stop_at) => { sending = false; }
                                r = host.send_raw(p.to_vec()) => { if r.is_err() { break; } }
                            }
                        }
                        _ = tokio::time::sleep_until(stop_at) => {
                            sending = false;
                        }
                    }
                } else {
                    tokio::select! {
                        msg = host.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = tokio::time::sleep_until(drain_at) => break,
                    }
                }
            }
            m
        });

        let client_task = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut mouse_tick = tokio::time::interval(Duration::from_micros(MOUSE_INTERVAL_US));
            let mut input_tick = tokio::time::interval(Duration::from_micros(INPUT_INTERVAL_US));
            mouse_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            input_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut mo_seq = 0u64;
            let mut in_seq = 0u64;
            let mut sending = true;

            loop {
                let now = tokio::time::Instant::now();
                if now >= drain_at {
                    break;
                }
                if sending && now >= stop_at {
                    sending = false;
                }

                if sending {
                    tokio::select! {
                        biased;
                        msg = client.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = mouse_tick.tick() => {
                            let p = build_payload(KIND_MOUSE, 0, now_us(epoch), MOUSE_EVT_BYTES, mo_seq);
                            mo_seq += 1;
                            m.mouse_sent += 1;
                            let _ = tokio::time::timeout(Duration::from_millis(200), client.send_raw(p.to_vec())).await;
                        }
                        _ = input_tick.tick() => {
                            let p = build_payload(KIND_INPUT, 0, now_us(epoch), INPUT_EVT_BYTES, in_seq);
                            in_seq += 1;
                            m.input_sent += 1;
                            let _ = tokio::time::timeout(Duration::from_millis(200), client.send_raw(p.to_vec())).await;
                        }
                        _ = tokio::time::sleep_until(stop_at) => {
                            sending = false;
                        }
                    }
                } else {
                    tokio::select! {
                        msg = client.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = tokio::time::sleep_until(drain_at) => break,
                    }
                }
            }
            m
        });

        let (hm, cm) = tokio::join!(host_task, client_task);
        let hm = hm?;
        let cm = cm?;
        proxy.shutdown().await;

        let merged = merge_metrics(hm, cm);
        let file_bytes = merged.file_rx_bytes;
        Ok(RunResult {
            stack: StackKind::TraditionalTcp,
            handshake_ms,
            metrics: merged,
            duration_sec: cfg.duration.as_secs_f64(),
            tailrtc_stats: None,
            bwe_trace_mbps: Vec::new(),
            pacer_snapshot: None,
            pacer_min_cap_bps: None,
            udp_drops_loss: 0,
            udp_drops_queue: 0,
            file_bytes_transferred: file_bytes,
            file_elapsed_sec: cfg.duration.as_secs_f64(),
        })
    }

    // -------------------------------------------------------------------------
    // Runner 2: Traditional WebRTC (single ordered reliable "bootstrap" SCTP DC)
    // -------------------------------------------------------------------------
    async fn run_traditional_webrtc(
        cfg: &ScenarioConfig,
        pipe_h2c: Arc<SharedPipe>,
        pipe_c2h: Arc<SharedPipe>,
    ) -> Result<RunResult> {
        let pair = TraditionalWebRtcPair::connect(pipe_h2c, pipe_c2h).await?;
        let handshake_ms = pair.handshake_ms;
        let epoch = Instant::now();
        let stop_at = tokio::time::Instant::now() + cfg.duration;
        let drain_at = stop_at + Duration::from_millis(450);
        let concurrent_file = cfg.concurrent_file_transfer;

        let dc_h_tx = Arc::clone(&pair.dc_host);
        let dc_h_rx = Arc::clone(&pair.dc_host);
        let dc_c_tx = Arc::clone(&pair.dc_client);
        let dc_c_rx = Arc::clone(&pair.dc_client);

        let host_tx = tokio::spawn(async move {
            let mut video_sent = 0u64;
            let mut audio_sent = 0u64;
            let mut f_seq = 0u64;
            let mut video_tick = tokio::time::interval(Duration::from_micros(VIDEO_INTERVAL_US));
            let mut audio_tick = tokio::time::interval(Duration::from_micros(AUDIO_INTERVAL_US));
            let mut file_tick = tokio::time::interval(Duration::from_millis(80));
            video_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            file_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(stop_at) => break,
                    _ = video_tick.tick() => {
                        let is_kf = (video_sent % 60) == 0;
                        let sz = if is_kf { VIDEO_IFRAME_BYTES } else { VIDEO_PFRAME_BYTES };
                        let p = build_payload(KIND_VIDEO, if is_kf { 1 } else { 0 }, now_us(epoch), sz, video_sent);
                        video_sent += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = webrtc_send_framed(&dc_h_tx, &p) => { if r.is_err() { break; } }
                        }
                    }
                    _ = audio_tick.tick() => {
                        let p = build_payload(KIND_AUDIO, 0, now_us(epoch), AUDIO_PKT_BYTES, audio_sent);
                        audio_sent += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = webrtc_send_framed(&dc_h_tx, &p) => { if r.is_err() { break; } }
                        }
                    }
                    _ = file_tick.tick(), if concurrent_file => {
                        let p = build_payload(KIND_FILE, 0, now_us(epoch), TRAD_FILE_BLOCK_BYTES, f_seq);
                        f_seq += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = webrtc_send_framed(&dc_h_tx, &p) => { if r.is_err() { break; } }
                        }
                    }
                }
            }
            (video_sent, audio_sent)
        });

        let client_tx = tokio::spawn(async move {
            let mut mouse_sent = 0u64;
            let mut input_sent = 0u64;
            let mut mouse_tick = tokio::time::interval(Duration::from_micros(MOUSE_INTERVAL_US));
            let mut input_tick = tokio::time::interval(Duration::from_micros(INPUT_INTERVAL_US));
            mouse_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            input_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(stop_at) => break,
                    _ = mouse_tick.tick() => {
                        let p = build_payload(KIND_MOUSE, 0, now_us(epoch), MOUSE_EVT_BYTES, mouse_sent);
                        mouse_sent += 1;
                        let _ = tokio::time::timeout(Duration::from_millis(200), webrtc_send_framed(&dc_c_tx, &p)).await;
                    }
                    _ = input_tick.tick() => {
                        let p = build_payload(KIND_INPUT, 0, now_us(epoch), INPUT_EVT_BYTES, input_sent);
                        input_sent += 1;
                        let _ = tokio::time::timeout(Duration::from_millis(200), webrtc_send_framed(&dc_c_tx, &p)).await;
                    }
                }
            }
            (mouse_sent, input_sent)
        });

        let host_rx = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut scratch = vec![0u8; 64 * 1024];
            let mut acc = BytesMut::new();
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(drain_at) => break,
                    res = webrtc_recv_framed(&dc_h_rx, &mut scratch, &mut acc) => {
                        match res {
                            Ok(Some(msg)) => m.record_rx(&msg, epoch),
                            _ => break,
                        }
                    }
                }
            }
            m
        });

        let client_rx = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut scratch = vec![0u8; 64 * 1024];
            let mut acc = BytesMut::new();
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(drain_at) => break,
                    res = webrtc_recv_framed(&dc_c_rx, &mut scratch, &mut acc) => {
                        match res {
                            Ok(Some(msg)) => m.record_rx(&msg, epoch),
                            _ => break,
                        }
                    }
                }
            }
            m
        });

        let (htx, ctx, hm, cm) =
            tokio::join!(host_tx, client_tx, host_rx, client_rx);
        let (v_sent, a_sent) = htx?;
        let (mo_sent, in_sent) = ctx?;
        let mut hm = hm?;
        let mut cm = cm?;
        hm.video_sent = v_sent;
        hm.audio_sent = a_sent;
        cm.mouse_sent = mo_sent;
        cm.input_sent = in_sent;

        let (udp_drops_loss, udp_drops_queue) = pair.proxy.total_udp_drops();
        pair.shutdown().await;

        let merged = merge_metrics(hm, cm);
        let file_bytes = merged.file_rx_bytes;
        Ok(RunResult {
            stack: StackKind::TraditionalWebRtc,
            handshake_ms,
            metrics: merged,
            duration_sec: cfg.duration.as_secs_f64(),
            tailrtc_stats: None,
            bwe_trace_mbps: Vec::new(),
            pacer_snapshot: None,
            pacer_min_cap_bps: None,
            udp_drops_loss,
            udp_drops_queue,
            file_bytes_transferred: file_bytes,
            file_elapsed_sec: cfg.duration.as_secs_f64(),
        })
    }

    // -------------------------------------------------------------------------
    // Runner 3: TailRTC + TailHTTP (DTLS/SRTP/RTP+RTX+TWCC BWE + PR-SCTP + HttpTransferPacer)
    // -------------------------------------------------------------------------
    async fn run_tailrtc(
        cfg: &ScenarioConfig,
        pipe_h2c: Arc<SharedPipe>,
        pipe_c2h: Arc<SharedPipe>,
    ) -> Result<RunResult> {
        // For Scenario 4, create a real 32 MiB temp file served by TailHttpServer over the
        // EXACT SAME shared 20 Mbps Host->Client bottleneck pipe + shared HttpTransferPacer!
        let mut temp_dir_cleanup: Option<PathBuf> = None;
        let download_dir = if cfg.concurrent_file_transfer {
            let dir = std::env::temp_dir().join(format!(
                "tailproto-bench-{}",
                std::process::id()
            ));
            let _ = std::fs::create_dir_all(&dir);
            let src_file = dir.join("bench_bulk.bin");
            let data = vec![0x5Au8; 32 * 1024 * 1024];
            std::fs::write(&src_file, &data)?;
            temp_dir_cleanup = Some(dir.clone());
            Some(dir)
        } else {
            None
        };

        let pair = TailRtcPair::connect(
            Arc::clone(&pipe_h2c),
            Arc::clone(&pipe_c2h),
            download_dir.clone(),
            25_000_000,
        )
        .await?;
        let handshake_ms = pair.handshake_ms;

        // If Scenario 4, also wrap TailHttpServer behind TcpImpairmentProxy sharing the
        // EXACT SAME pipe_h2c / pipe_c2h as TailRTC's UDP proxy!
        let file_tcp_proxy = if cfg.concurrent_file_transfer {
            Some(
                TcpImpairmentProxy::start(
                    pair.http_direct_addr,
                    Arc::clone(&pipe_h2c),
                    Arc::clone(&pipe_c2h),
                )
                .await?,
            )
        } else {
            None
        };

        let epoch = Instant::now();
        let stop_at = tokio::time::Instant::now() + cfg.duration;
        let drain_at = stop_at + Duration::from_millis(450);

        let pacer = Arc::clone(&pair.pacer);
        let cancel_file = Arc::new(AtomicBool::new(false));

        // Concurrent TailHTTP bulk file download (Scenario 4) sharing the SAME bottleneck pipe + pacer
        let file_task = if let (Some(ref proxy), Some(ref dir)) = (&file_tcp_proxy, &download_dir) {
            let addr = proxy.listen_addr();
            let dst_dir = dir.clone();
            let cancel_c = Arc::clone(&cancel_file);
            let pacer_c = Arc::clone(&pacer);
            Some(tokio::spawn(async move {
                let start = Instant::now();
                let mut total_bytes = 0u64;
                let mut iter = 0u64;
                let mut min_cap: Option<u64> = None;

                let pacer_mon = Arc::clone(&pacer_c);
                let cancel_mon = Arc::clone(&cancel_c);
                let cap_mon = tokio::spawn(async move {
                    let mut lowest: Option<u64> = None;
                    while !cancel_mon.load(Ordering::Acquire) {
                        let c = pacer_mon.current_cap_bps();
                        if c > 0 {
                            lowest = Some(match lowest {
                                Some(prev) => prev.min(c),
                                None => c,
                            });
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    lowest
                });

                // Start file transfer 400ms after video starts so BWE establishes baseline first.
                tokio::time::sleep(Duration::from_millis(400)).await;
                let xfer_start = Instant::now();
                while !cancel_c.load(Ordering::Acquire) && Instant::now() < start + Duration::from_secs(6) {
                    iter += 1;
                    let dst = dst_dir.join(format!("dl_{iter}.bin"));
                    let Ok(mut http) = TailHttpClient::connect(
                        addr,
                        TailHttpClientConfig {
                            timeout: Duration::from_secs(8),
                            pacer: None, // Server side paces via shared `pacer`!
                            cancel: Arc::clone(&cancel_c),
                            ..Default::default()
                        },
                    )
                    .await
                    else {
                        break;
                    };
                    let rem = (start + Duration::from_secs(6))
                        .saturating_duration_since(Instant::now());
                    if rem < Duration::from_millis(100) {
                        break;
                    }
                    match tokio::time::timeout(rem, http.download_file("file=bench_bulk.bin", &dst))
                        .await
                    {
                        Ok(Ok(n)) => {
                            total_bytes = total_bytes.saturating_add(n);
                            let _ = tokio::fs::remove_file(&dst).await;
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {
                            // Count bytes already written to the partial download file if timed out cleanly
                            if let Ok(entries) = std::fs::read_dir(&dst_dir) {
                                for e in entries.flatten() {
                                    let name = e.file_name().to_string_lossy().into_owned();
                                    if name.contains(".tailhttp-dl-") {
                                        if let Ok(meta) = e.metadata() {
                                            total_bytes = total_bytes.saturating_add(meta.len());
                                        }
                                        let _ = std::fs::remove_file(e.path());
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
                cancel_c.store(true, Ordering::Release);
                if let Ok(low) = cap_mon.await {
                    min_cap = low;
                }
                (total_bytes, xfer_start.elapsed().as_secs_f64().max(0.1), min_cap)
            }))
        } else {
            None
        };

        let mut host = pair.host;
        let mut client = pair.client;

        let host_task = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut bwe_trace: Vec<(f64, f64)> = Vec::new();
            let mut video_tick = tokio::time::interval(Duration::from_micros(VIDEO_INTERVAL_US));
            let mut audio_tick = tokio::time::interval(Duration::from_micros(AUDIO_INTERVAL_US));
            let mut sample_tick = tokio::time::interval(Duration::from_millis(500));
            video_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            sample_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut v_seq = 0u64;
            let mut a_seq = 0u64;
            let mut sending = true;

            loop {
                let now = tokio::time::Instant::now();
                if now >= drain_at {
                    break;
                }
                if sending && now >= stop_at {
                    sending = false;
                }

                if sending {
                    tokio::select! {
                        biased;
                        msg = host.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = sample_tick.tick() => {
                            let bps = host.target_bitrate_bps();
                            bwe_trace.push((epoch.elapsed().as_secs_f64(), bps as f64 / 1_000_000.0));
                        }
                        _ = video_tick.tick() => {
                            let is_kf = (v_seq % 60) == 0;
                            let sz = if is_kf { VIDEO_IFRAME_BYTES } else { VIDEO_PFRAME_BYTES };
                            let p = build_payload(KIND_VIDEO, if is_kf { 1 } else { 0 }, now_us(epoch), sz, v_seq);
                            v_seq += 1;
                            m.video_sent += 1;
                            let _ = host.send_lane(TrafficLane::Video, p).await;
                        }
                        _ = audio_tick.tick() => {
                            let p = build_payload(KIND_AUDIO, 0, now_us(epoch), AUDIO_PKT_BYTES, a_seq);
                            a_seq += 1;
                            m.audio_sent += 1;
                            let _ = host.send_lane(TrafficLane::Audio, p).await;
                        }
                        _ = tokio::time::sleep_until(stop_at) => {
                            sending = false;
                        }
                    }
                } else {
                    tokio::select! {
                        msg = host.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = tokio::time::sleep_until(drain_at) => break,
                    }
                }
            }
            let final_stats = host.stats();
            host.close();
            (m, final_stats, bwe_trace)
        });

        let client_task = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            let mut mouse_tick = tokio::time::interval(Duration::from_micros(MOUSE_INTERVAL_US));
            let mut input_tick = tokio::time::interval(Duration::from_micros(INPUT_INTERVAL_US));
            mouse_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            input_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut mo_seq = 0u64;
            let mut in_seq = 0u64;
            let mut sending = true;

            loop {
                let now = tokio::time::Instant::now();
                if now >= drain_at {
                    break;
                }
                if sending && now >= stop_at {
                    sending = false;
                }

                if sending {
                    tokio::select! {
                        biased;
                        msg = client.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = mouse_tick.tick() => {
                            let p = build_payload(KIND_MOUSE, 0, now_us(epoch), MOUSE_EVT_BYTES, mo_seq);
                            mo_seq += 1;
                            m.mouse_sent += 1;
                            let _ = client.send_lane(TrafficLane::MouseUnreliable, p).await;
                        }
                        _ = input_tick.tick() => {
                            let p = build_payload(KIND_INPUT, 0, now_us(epoch), INPUT_EVT_BYTES, in_seq);
                            in_seq += 1;
                            m.input_sent += 1;
                            let _ = client.send_lane(TrafficLane::InputControl, p).await;
                        }
                        _ = tokio::time::sleep_until(stop_at) => {
                            sending = false;
                        }
                    }
                } else {
                    tokio::select! {
                        msg = client.next() => {
                            match msg {
                                Some(Ok(data)) => m.record_rx(&data, epoch),
                                _ => break,
                            }
                        }
                        _ = tokio::time::sleep_until(drain_at) => break,
                    }
                }
            }
            client.close();
            m
        });

        let (h_res, c_res) = tokio::join!(host_task, client_task);
        cancel_file.store(true, Ordering::Release);
        let (hm, final_stats, bwe_trace) = h_res?;
        let cm = c_res?;

        let (file_bytes, file_elapsed, pacer_min_cap) = if let Some(ft) = file_task {
            ft.await.unwrap_or((0, cfg.duration.as_secs_f64(), None))
        } else {
            (0, cfg.duration.as_secs_f64(), None)
        };

        let pacer_snap = pacer.snapshot();
        let (udp_drops_loss, udp_drops_queue) = pair.udp_proxy.total_udp_drops();

        if let Some(tp) = file_tcp_proxy {
            tp.shutdown().await;
        }
        pair.http_server.shutdown().await;
        pair.udp_proxy.shutdown().await;
        if let Some(dir) = temp_dir_cleanup {
            let _ = std::fs::remove_dir_all(dir);
        }

        let merged = merge_metrics(hm, cm);
        Ok(RunResult {
            stack: StackKind::TailRtc,
            handshake_ms,
            metrics: merged,
            duration_sec: cfg.duration.as_secs_f64(),
            tailrtc_stats: Some(final_stats),
            bwe_trace_mbps: bwe_trace,
            pacer_snapshot: Some(pacer_snap),
            pacer_min_cap_bps: pacer_min_cap,
            udp_drops_loss,
            udp_drops_queue,
            file_bytes_transferred: file_bytes,
            file_elapsed_sec: file_elapsed,
        })
    }

    // -------------------------------------------------------------------------
    // Runner 4: TailHTTP (direct RFC 9112 upgraded TailHttpStream + StreamChannel)
    // -------------------------------------------------------------------------
    async fn run_tailhttp(
        cfg: &ScenarioConfig,
        pipe_h2c: Arc<SharedPipe>,
        pipe_c2h: Arc<SharedPipe>,
    ) -> Result<RunResult> {
        let pair = TailHttpPair::connect(pipe_h2c, pipe_c2h).await?;
        let handshake_ms = pair.handshake_ms;
        let pacer = Arc::clone(&pair.pacer);
        let epoch = Instant::now();
        let stop_at = tokio::time::Instant::now() + cfg.duration;
        let drain_at = stop_at + Duration::from_millis(400);
        let concurrent_file = cfg.concurrent_file_transfer;

        let (mut h_read, mut h_write) = pair.host.into_split();
        let (mut c_read, mut c_write) = pair.client.into_split();

        let host_tx = tokio::spawn(async move {
            let mut v_sent = 0u64;
            let mut a_sent = 0u64;
            let mut f_seq = 0u64;
            let mut video_tick = tokio::time::interval(Duration::from_micros(VIDEO_INTERVAL_US));
            let mut audio_tick = tokio::time::interval(Duration::from_micros(AUDIO_INTERVAL_US));
            let mut file_tick = tokio::time::interval(Duration::from_millis(25));
            video_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            file_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(stop_at) => break,
                    _ = video_tick.tick() => {
                        let is_kf = (v_sent % 60) == 0;
                        let sz = if is_kf { VIDEO_IFRAME_BYTES } else { VIDEO_PFRAME_BYTES };
                        let p = build_payload(KIND_VIDEO, if is_kf { 1 } else { 0 }, now_us(epoch), sz, v_sent);
                        v_sent += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = h_write.send_frame(StreamChannel::Video, &p) => { if r.is_err() { break; } }
                        }
                    }
                    _ = audio_tick.tick() => {
                        let p = build_payload(KIND_AUDIO, 0, now_us(epoch), AUDIO_PKT_BYTES, a_sent);
                        a_sent += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = h_write.send_frame(StreamChannel::Audio, &p) => { if r.is_err() { break; } }
                        }
                    }
                    _ = file_tick.tick(), if concurrent_file => {
                        let p = build_payload(KIND_FILE, 0, now_us(epoch), TAILHTTP_FILE_CHUNK_BYTES, f_seq);
                        f_seq += 1;
                        tokio::select! {
                            biased;
                            _ = tokio::time::sleep_until(stop_at) => break,
                            r = h_write.send_frame(StreamChannel::File, &p) => { if r.is_err() { break; } }
                        }
                    }
                }
            }
            let _ = h_write.shutdown().await;
            (v_sent, a_sent)
        });

        let client_tx = tokio::spawn(async move {
            let mut mo_sent = 0u64;
            let mut in_sent = 0u64;
            let mut mouse_tick = tokio::time::interval(Duration::from_micros(MOUSE_INTERVAL_US));
            let mut input_tick = tokio::time::interval(Duration::from_micros(INPUT_INTERVAL_US));
            mouse_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            input_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(stop_at) => break,
                    _ = mouse_tick.tick() => {
                        let p = build_payload(KIND_MOUSE, 0, now_us(epoch), MOUSE_EVT_BYTES, mo_seq_next(&mut mo_sent));
                        let _ = tokio::time::timeout(Duration::from_millis(200), c_write.send_frame(StreamChannel::Input, &p)).await;
                    }
                    _ = input_tick.tick() => {
                        let p = build_payload(KIND_INPUT, 0, now_us(epoch), INPUT_EVT_BYTES, mo_seq_next(&mut in_sent));
                        let _ = tokio::time::timeout(Duration::from_millis(200), c_write.send_frame(StreamChannel::Control, &p)).await;
                    }
                }
            }
            let _ = c_write.shutdown().await;
            (mo_sent, in_sent)
        });

        let host_rx = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(drain_at) => break,
                    res = h_read.recv_frame() => match res {
                        Ok(Some((_ch, data))) => m.record_rx(&data, epoch),
                        _ => break,
                    }
                }
            }
            m
        });

        let client_rx = tokio::spawn(async move {
            let mut m = StreamMetrics::default();
            loop {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(drain_at) => break,
                    res = c_read.recv_frame() => match res {
                        Ok(Some((_ch, data))) => m.record_rx(&data, epoch),
                        _ => break,
                    }
                }
            }
            m
        });

        let (htx, ctx, hrx, crx) = tokio::join!(host_tx, client_tx, host_rx, client_rx);
        let (v_sent, a_sent) = htx?;
        let (mo_sent, in_sent) = ctx?;
        let mut hm = hrx?;
        let mut cm = crx?;
        hm.video_sent = v_sent;
        hm.audio_sent = a_sent;
        cm.mouse_sent = mo_sent;
        cm.input_sent = in_sent;

        let pacer_snap = pacer.snapshot();
        pair.http_server.shutdown().await;
        pair.tcp_proxy.shutdown().await;

        let merged = merge_metrics(hm, cm);
        let file_bytes = merged.file_rx_bytes;
        Ok(RunResult {
            stack: StackKind::TailHttp,
            handshake_ms,
            metrics: merged,
            duration_sec: cfg.duration.as_secs_f64(),
            tailrtc_stats: None,
            bwe_trace_mbps: Vec::new(),
            pacer_snapshot: Some(pacer_snap),
            pacer_min_cap_bps: None,
            udp_drops_loss: 0,
            udp_drops_queue: 0,
            file_bytes_transferred: file_bytes,
            file_elapsed_sec: cfg.duration.as_secs_f64(),
        })
    }

    fn mo_seq_next(counter: &mut u64) -> u64 {
        let cur = *counter;
        *counter += 1;
        cur
    }

    fn merge_metrics(hm: StreamMetrics, cm: StreamMetrics) -> StreamMetrics {
        StreamMetrics {
            video_sent: hm.video_sent,
            video_lat_ms: cm.video_lat_ms,
            audio_sent: hm.audio_sent,
            audio_lat_ms: cm.audio_lat_ms,
            audio_jitter_ms: cm.audio_jitter_ms,
            audio_prev_transit_ms: cm.audio_prev_transit_ms,
            mouse_sent: cm.mouse_sent,
            mouse_lat_ms: hm.mouse_lat_ms,
            input_sent: cm.input_sent,
            input_lat_ms: hm.input_lat_ms,
            app_rx_bytes: hm.app_rx_bytes.saturating_add(cm.app_rx_bytes),
            file_rx_bytes: cm.file_rx_bytes,
        }
    }

    // =========================================================================
    // Reporting & Orchestration
    // =========================================================================

    pub async fn run_all() -> Result<()> {
        let total_start = Instant::now();
        println!("==========================================================================================");
        println!(" RustDesk Protocol Benchmark (Real Sockets + Real Crypto + Real Framing)");
        println!(" Stacks: Traditional TCP | Traditional WebRTC | TailRTC + TailHTTP | TailHTTP");
        println!(" Workload: 60fps video (45KiB I / 12KiB P ~6.0Mbps), 50pps 160B audio, 125Hz 10B mouse, 10Hz input");
        println!("==========================================================================================\n");

        let stacks = [
            StackKind::TraditionalTcp,
            StackKind::TraditionalWebRtc,
            StackKind::TailRtc,
            StackKind::TailHttp,
        ];

        // Scenario 1: Clean LAN
        let s1 = ScenarioConfig {
            name: "Scenario 1 — Clean LAN (0.5 ms OWD, 0% loss, 200 Mbps, 4s)",
            duration: Duration::from_secs(4),
            one_way_delay_ms: 0.5,
            jitter_ms: 0.0,
            loss_rate: 0.0,
            initial_bw_bps: 200_000_000,
            bw_steps: Vec::new(),
            concurrent_file_transfer: false,
            udp_max_queue_ms: 150.0,
            tcp_backpressure_ms: 150.0,
        };
        println!(">>> Running {} ...", s1.name);
        let mut s1_res = Vec::new();
        for &st in &stacks {
            let r = run_stack_scenario(st, &s1).await?;
            s1_res.push(r);
        }
        print_s1_table(&s1_res);

        // Scenario 2: Lossy WAN / Wi-Fi (HoL Blocking Test)
        let s2 = ScenarioConfig {
            name: "Scenario 2 — Lossy WAN / Wi-Fi (20 ms OWD / 40 ms RTT, 3 ms jitter, 3% loss, 20 Mbps, 5s)",
            duration: Duration::from_secs(5),
            one_way_delay_ms: 20.0,
            jitter_ms: 3.0,
            loss_rate: 0.03,
            initial_bw_bps: 20_000_000,
            bw_steps: Vec::new(),
            concurrent_file_transfer: false,
            udp_max_queue_ms: 150.0,
            tcp_backpressure_ms: 150.0,
        };
        println!("\n>>> Running {} ...", s2.name);
        let mut s2_res = Vec::new();
        for &st in &stacks {
            let r = run_stack_scenario(st, &s2).await?;
            s2_res.push(r);
        }
        print_s2_table(&s2_res);

        // Scenario 3: Bandwidth Step / Congestion Control
        let s3 = ScenarioConfig {
            name: "Scenario 3 — Bandwidth Step (15 ms OWD / 30 ms RTT, 0.5% loss, 20 -> 4 -> 15 Mbps, 10s)",
            duration: Duration::from_secs(10),
            one_way_delay_ms: 15.0,
            jitter_ms: 1.0,
            loss_rate: 0.005,
            initial_bw_bps: 20_000_000,
            bw_steps: vec![
                (Duration::from_secs(3), 4_000_000),
                (Duration::from_secs(7), 15_000_000),
            ],
            concurrent_file_transfer: false,
            udp_max_queue_ms: 150.0,
            tcp_backpressure_ms: 150.0,
        };
        println!("\n>>> Running {} ...", s3.name);
        let mut s3_res = Vec::new();
        for &st in &stacks {
            let r = run_stack_scenario(st, &s3).await?;
            s3_res.push(r);
        }
        print_s3_table(&s3_res);

        // Scenario 4: Concurrent Bulk File Transfer + Live Video/Mouse
        let s4 = ScenarioConfig {
            name: "Scenario 4 — Concurrent Bulk File Transfer (15 ms OWD / 30 ms RTT, 20 Mbps shared link, 6s)",
            duration: Duration::from_secs(6),
            one_way_delay_ms: 15.0,
            jitter_ms: 1.0,
            loss_rate: 0.0,
            initial_bw_bps: 20_000_000,
            bw_steps: Vec::new(),
            concurrent_file_transfer: true,
            udp_max_queue_ms: 150.0,
            tcp_backpressure_ms: 80.0,
        };
        println!("\n>>> Running {} ...", s4.name);
        let mut s4_res = Vec::new();
        for &st in &stacks {
            let r = run_stack_scenario(st, &s4).await?;
            s4_res.push(r);
        }
        print_s4_table(&s4_res);

        println!(
            "\nBenchmark completed cleanly in {:.2}s.",
            total_start.elapsed().as_secs_f64()
        );
        Ok(())
    }

    fn delivery_pct(rx: usize, tx: u64) -> f64 {
        if tx == 0 {
            0.0
        } else {
            ((rx as f64 / tx as f64) * 100.0).min(100.0)
        }
    }

    fn print_s1_table(results: &[RunResult]) {
        println!("\n| Stack | Handshake (ms) | Video p50/p95/p99 (ms) | Mouse p50/p95/p99 (ms) | Audio p95/p99 (ms) | Eff. Throughput (Mbps) | Video Delivery |");
        println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
        for r in results {
            let v = summarize(&all_values(&r.metrics.video_lat_ms));
            let mo = summarize(&all_values(&r.metrics.mouse_lat_ms));
            let a = summarize(&r.metrics.audio_lat_ms);
            let mbps = (r.metrics.app_rx_bytes as f64 * 8.0) / (r.duration_sec * 1_000_000.0);
            let del = delivery_pct(v.count, r.metrics.video_sent);
            println!(
                "| {} | {:.2} | {:.2} / {:.2} / {:.2} | {:.2} / {:.2} / {:.2} | {:.2} / {:.2} | {:.2} | {:.1}% ({}/{}) |",
                r.stack.label(),
                r.handshake_ms,
                v.p50, v.p95, v.p99,
                mo.p50, mo.p95, mo.p99,
                a.p95, a.p99,
                mbps,
                del, v.count, r.metrics.video_sent
            );
        }
    }

    fn print_s2_table(results: &[RunResult]) {
        println!("\n| Stack | Mouse p50/p95/p99/max (ms) | Mouse Stalls (>100ms) | Audio Jitter / p99 (ms) | Video p50/p95/p99 (ms) | Video Delivery | RTX / UDP Drops |");
        println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
        for r in results {
            let mo_vals = all_values(&r.metrics.mouse_lat_ms);
            let mo = summarize(&mo_vals);
            let stalls = mo_vals.iter().filter(|&&x| x > 100.0).count();
            let stall_pct = if mo_vals.is_empty() {
                0.0
            } else {
                (stalls as f64 / mo_vals.len() as f64) * 100.0
            };
            let a = summarize(&r.metrics.audio_lat_ms);
            let v = summarize(&all_values(&r.metrics.video_lat_ms));
            let del = delivery_pct(v.count, r.metrics.video_sent);
            let extra = match &r.tailrtc_stats {
                Some(st) => format!(
                    "RTX={} (loss_drop={}, q_drop={})",
                    st.rtx_sent, r.udp_drops_loss, r.udp_drops_queue
                ),
                None if r.stack == StackKind::TraditionalWebRtc => {
                    format!("N/A (loss_drop={}, q_drop={})", r.udp_drops_loss, r.udp_drops_queue)
                }
                None => "TCP 1-RTT HoL model".to_string(),
            };
            println!(
                "| {} | {:.1} / {:.1} / {:.1} / {:.1} | {} ({:.1}%) | {:.2} / {:.1} | {:.1} / {:.1} / {:.1} | {:.1}% ({}/{}) | {} |",
                r.stack.label(),
                mo.p50, mo.p95, mo.p99, mo.max,
                stalls, stall_pct,
                r.metrics.audio_jitter_ms, a.p99,
                v.p50, v.p95, v.p99,
                del, v.count, r.metrics.video_sent,
                extra
            );
        }
    }

    fn print_s3_table(results: &[RunResult]) {
        println!("\n| Stack | Bottleneck (3-7s) Video p95/p99 (ms) | Post-Recovery (7-10s) Video p95 (ms) | Bottleneck Mouse p99 (ms) | Video Delivery | Stale/Pacer Drops | BWE Adaptation |");
        println!("| --- | ---: | ---: | ---: | ---: | ---: | --- |");
        for r in results {
            let vb = summarize(&filter_window(&r.metrics.video_lat_ms, 3.2, 7.0));
            let vr = summarize(&filter_window(&r.metrics.video_lat_ms, 7.5, 10.2));
            let mb = summarize(&filter_window(&r.metrics.mouse_lat_ms, 3.2, 7.0));
            let del = delivery_pct(r.metrics.video_lat_ms.len(), r.metrics.video_sent);
            let drops = r
                .tailrtc_stats
                .as_ref()
                .map(|s| format!("{} pkts (q_drop={})", s.pacer_drops, r.udp_drops_queue))
                .unwrap_or_else(|| {
                    if r.stack == StackKind::TraditionalWebRtc {
                        format!("0 (q_drop={})", r.udp_drops_queue)
                    } else {
                        "0 (TCP bufferbloat)".to_string()
                    }
                });
            let bwe_summary = if !r.bwe_trace_mbps.is_empty() {
                let init = r
                    .bwe_trace_mbps
                    .iter()
                    .filter(|(t, _)| *t >= 1.5 && *t <= 3.0)
                    .map(|(_, b)| *b)
                    .fold(0.0f64, f64::max);
                let min_bn = r
                    .bwe_trace_mbps
                    .iter()
                    .filter(|(t, _)| *t >= 3.5 && *t <= 7.2)
                    .map(|(_, b)| *b)
                    .fold(f64::MAX, f64::min);
                let rec = r
                    .bwe_trace_mbps
                    .iter()
                    .filter(|(t, _)| *t >= 8.5)
                    .map(|(_, b)| *b)
                    .fold(0.0f64, f64::max);
                format!(
                    "{:.2} -> {:.2} -> {:.2} Mbps",
                    init,
                    if min_bn == f64::MAX { 0.0 } else { min_bn },
                    rec
                )
            } else {
                "N/A".to_string()
            };
            println!(
                "| {} | {:.1} / {:.1} | {:.1} | {:.1} | {:.1}% ({}/{}) | {} | {} |",
                r.stack.label(),
                vb.p95, vb.p99,
                vr.p95,
                mb.p99,
                del, r.metrics.video_lat_ms.len(), r.metrics.video_sent,
                drops,
                bwe_summary
            );
        }
        for r in results {
            if !r.bwe_trace_mbps.is_empty() {
                let trace_str: Vec<String> = r
                    .bwe_trace_mbps
                    .iter()
                    .map(|(t, mbps)| format!("t={:.1}s:{:.2}M", t, mbps))
                    .collect();
                println!("TailRTC BWE Trace: {}", trace_str.join(" | "));
            }
        }
    }

    fn print_s4_table(results: &[RunResult]) {
        println!("\n| Stack | Video p50/p95/p99 (ms) | Mouse p50/p95/p99 (ms) | Audio p99 (ms) | File Throughput (MB/s) | File Total (MiB) | HttpTransferPacer Yield |");
        println!("| --- | ---: | ---: | ---: | ---: | ---: | --- |");
        for r in results {
            let v = summarize(&all_values(&r.metrics.video_lat_ms));
            let mo = summarize(&all_values(&r.metrics.mouse_lat_ms));
            let a = summarize(&r.metrics.audio_lat_ms);
            let file_mib = r.file_bytes_transferred as f64 / (1024.0 * 1024.0);
            let file_mbs = file_mib / r.file_elapsed_sec.max(0.1);
            let pacer_str = match r.pacer_snapshot {
                Some(snap) => {
                    let cap_str = match r.pacer_min_cap_bps.or_else(|| {
                        if snap.current_cap_bps > 0 {
                            Some(snap.current_cap_bps)
                        } else {
                            None
                        }
                    }) {
                        Some(bps) => format!("{:.2} MiB/s", bps as f64 / (1024.0 * 1024.0)),
                        None => "unlimited".to_string(),
                    };
                    format!(
                        "events={}, min_cap={}, paced={:.2} MiB, wait={} ms",
                        snap.congestion_events,
                        cap_str,
                        snap.total_paced_bytes as f64 / (1024.0 * 1024.0),
                        snap.total_wait_ms
                    )
                }
                None => "N/A".to_string(),
            };
            println!(
                "| {} | {:.1} / {:.1} / {:.1} | {:.1} / {:.1} / {:.1} | {:.1} | {:.2} | {:.2} | {} |",
                r.stack.label(),
                v.p50, v.p95, v.p99,
                mo.p50, mo.p95, mo.p99,
                a.p99,
                file_mbs,
                file_mib,
                pacer_str
            );
        }
    }
}
