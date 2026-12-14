pub mod client;
pub mod pacer;
pub mod parser;
pub mod server;

pub use client::{
    TailHttpClient, TailHttpClientConfig, TailHttpStream, TailHttpStreamReadHalf,
    TailHttpStreamWriteHalf, MAX_STREAM_FRAME_BYTES, STREAM_UPGRADE_TOKEN,
};
pub use pacer::{
    HttpTransferPacer, PacerSnapshot, ABORT_SLICE_NS, DECREASE_COOLDOWN_NS,
    DOWNLOAD_PACE_THRESHOLD_BYTES, INITIAL_YIELD_CAP_BPS, MAX_BURST_NS, MAX_SINGLE_WAIT_NS,
    MAX_YIELD_CAP_BPS, MIN_YIELD_CAP_BPS, RECOVERY_DELAY_NS, RECOVERY_STEP_INTERVAL_NS,
};
pub use parser::{
    const_time_eq, safe_resolve_path, safe_upload_filename, BodyReader, ConnBuffer,
    HttpRequestHead, HttpResponseHead, HttpVersion, ParseError, PathError,
    DEFAULT_MAX_BUFFERED_BODY, MAX_HEADERS, MAX_HEADER_BYTES, STREAM_CHUNK_SIZE,
};
pub use server::{
    DefaultTailHttpHandler, HttpResponse, ResponseBody, TailHttpConfig, TailHttpHandler,
    TailHttpServer, TailHttpServerHandle,
};

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfferRequest {
    pub sdp: String,
    #[serde(default)]
    pub codec: Option<String>,
    #[serde(default)]
    pub max_bitrate_bps: Option<u64>,
    #[serde(default)]
    pub audio: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfferResponse {
    pub session_id: String,
    pub sdp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadResponse {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamChannel {
    Control = 0,
    Video = 1,
    Audio = 2,
    Input = 3,
    File = 4,
    Raw = 5,
}

impl StreamChannel {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Control),
            1 => Some(Self::Video),
            2 => Some(Self::Audio),
            3 => Some(Self::Input),
            4 => Some(Self::File),
            5 => Some(Self::Raw),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum TailHttpError {
    Io(std::io::Error),
    Parse(ParseError),
    HttpStatus(u16, String),
    Json(String),
    Protocol(&'static str),
    Cancelled,
}

impl fmt::Display for TailHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "tailhttp I/O error: {err}"),
            Self::Parse(err) => write!(f, "tailhttp parse error: {err}"),
            Self::HttpStatus(code, msg) => write!(f, "tailhttp HTTP {code}: {msg}"),
            Self::Json(err) => write!(f, "tailhttp JSON error: {err}"),
            Self::Protocol(msg) => write!(f, "tailhttp protocol error: {msg}"),
            Self::Cancelled => write!(f, "tailhttp operation cancelled"),
        }
    }
}

impl std::error::Error for TailHttpError {}

impl From<std::io::Error> for TailHttpError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ParseError> for TailHttpError {
    fn from(err: ParseError) -> Self {
        Self::Parse(err)
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use std::{
        collections::HashMap,
        net::SocketAddr,
        path::PathBuf,
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::mpsc,
    };

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tailhttp-contract-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct ContractHandler {
        sessions: Mutex<HashMap<String, String>>,
        stream_tx: mpsc::Sender<TailHttpStream>,
    }

    impl ContractHandler {
        fn new() -> (Arc<Self>, mpsc::Receiver<TailHttpStream>) {
            let (tx, rx) = mpsc::channel(16);
            (
                Arc::new(Self {
                    sessions: Mutex::new(HashMap::new()),
                    stream_tx: tx,
                }),
                rx,
            )
        }
    }

    #[async_trait]
    impl TailHttpHandler for ContractHandler {
        async fn on_offer(&self, req: OfferRequest) -> Result<OfferResponse, HttpResponse> {
            let id = "sess-42".to_string();
            let answer = format!("v=0\r\na=answer-for:{}\r\n", req.sdp);
            self.sessions
                .lock()
                .unwrap()
                .insert(id.clone(), answer.clone());
            Ok(OfferResponse {
                session_id: id,
                sdp: answer,
            })
        }

        async fn on_delete_session(&self, session_id: &str) -> HttpResponse {
            if self.sessions.lock().unwrap().remove(session_id).is_some() {
                HttpResponse::no_content()
            } else {
                HttpResponse::error(404, "Session not found", Some("NOT_FOUND"))
            }
        }

        async fn on_session_stats(&self, session_id: &str) -> HttpResponse {
            if self.sessions.lock().unwrap().contains_key(session_id) {
                HttpResponse::ok_json(&serde_json::json!({
                    "session_id": session_id,
                    "bitrate_bps": 12_000_000u64,
                }))
            } else {
                HttpResponse::error(404, "Session not found", Some("NOT_FOUND"))
            }
        }

        async fn on_stream(&self, stream: TailHttpStream) {
            let _ = self.stream_tx.send(stream).await;
        }

        async fn on_custom_request(
            &self,
            head: &HttpRequestHead,
            body: Bytes,
        ) -> Option<HttpResponse> {
            if head.path == "/api/echo" && head.method == "POST" {
                let len = body.len().to_string();
                return Some(
                    HttpResponse::bytes(200, "application/octet-stream", body)
                        .with_header("X-Body-Len", len),
                );
            }
            None
        }
    }

    fn make_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + i / 251) & 0xff) as u8).collect()
    }

    async fn read_raw_response(
        stream: &mut TcpStream,
        buf: &mut ConnBuffer,
        is_head: bool,
    ) -> (HttpResponseHead, Bytes) {
        let head = buf
            .parse_response_head(stream, Duration::from_secs(5))
            .await
            .unwrap();
        let mut reader = BodyReader::for_response(&head, is_head);
        let body = reader
            .read_all_bounded(
                buf,
                stream,
                16 * 1024 * 1024,
                Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            )
            .await
            .unwrap();
        (head, body)
    }

    async fn send_raw(addr: SocketAddr, raw: &[u8]) -> (HttpResponseHead, Bytes) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(raw).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = ConnBuffer::new();
        read_raw_response(&mut s, &mut buf, false).await
    }

    #[tokio::test]
    async fn anti_smuggling_oversized_and_expect_417_raw_tcp() {
        let dir = TestDir::new("smuggling");
        let uploads = dir.path.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();

        let mut cfg = TailHttpConfig::default();
        cfg.upload_dir = Some(uploads.clone());
        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        // Anti-smuggling cases must all return 400 + Connection: close.
        let bad_requests: &[&[u8]] = &[
            b"POST /api/files/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Filename: smuggle.bin\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            b"GET /api/status HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 3\r\nContent-Length: 9\r\n\r\nabc",
            b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"GET /api/status HTTP/1.1\nHost: 127.0.0.1\r\n\r\n",
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ctl: a\x01b\r\n\r\n",
            b"GET /api/status HTTP/1.1\r\nHost: bad/host\r\n\r\n",
        ];

        for raw in bad_requests {
            let (head, _) = send_raw(addr, raw).await;
            assert_eq!(head.status, 400);
            assert!(head.wants_close);
            assert_eq!(head.header("x-content-type-options"), Some("nosniff"));
            assert_eq!(head.header("x-frame-options"), Some("DENY"));
            assert_eq!(head.header("cache-control"), Some("no-store"));
        }
        assert!(!uploads.join("smuggle.bin").exists());

        // Oversized header -> 431.
        let huge = format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Huge: {}\r\n\r\n",
            "A".repeat(70_000)
        );
        let (head_431, _) = send_raw(addr, huge.as_bytes()).await;
        assert_eq!(head_431.status, 431);
        assert!(head_431.wants_close);

        // Unsupported Expect -> 417.
        let (head_417, _) = send_raw(
            addr,
            b"POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 3\r\nExpect: 999-unknown\r\n\r\n",
        )
        .await;
        assert_eq!(head_417.status, 417);
        assert!(head_417.wants_close);

        // Oversized non-streaming Content-Length -> 413 immediately.
        let (head_413, _) = send_raw(
            addr,
            format!(
                "POST /api/echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
                DEFAULT_MAX_BUFFERED_BODY + 1
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(head_413.status, 413);

        // Server remains healthy afterwards.
        let (ok, _) = send_raw(addr, b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert_eq!(ok.status, 200);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn expect_100_continue_keepalive_and_head() {
        let dir = TestDir::new("expect-ka");
        let uploads = dir.path.join("uploads");
        let downloads = dir.path.join("downloads");
        std::fs::create_dir_all(&uploads).unwrap();
        std::fs::create_dir_all(&downloads).unwrap();
        let dl_payload = make_payload(12_345);
        std::fs::write(downloads.join("sample.bin"), &dl_payload).unwrap();

        let mut cfg = TailHttpConfig::default();
        cfg.upload_dir = Some(uploads.clone());
        cfg.download_dir = Some(downloads);
        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        // Lazy Expect: 100-continue on upload.
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = make_payload(80_000);
        let hdr = format!(
            "POST /api/files/upload HTTP/1.1\r\nHost: {addr}\r\nX-Filename: exp.bin\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
            payload.len()
        );
        s.write_all(hdr.as_bytes()).await.unwrap();
        s.flush().await.unwrap();

        let mut buf = ConnBuffer::new();
        let cont = buf
            .parse_response_head(&mut s, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(cont.status, 100);

        s.write_all(&payload).await.unwrap();
        s.flush().await.unwrap();
        let (resp1, body1) = read_raw_response(&mut s, &mut buf, false).await;
        assert_eq!(resp1.status, 200);
        let info: UploadResponse = serde_json::from_slice(&body1).unwrap();
        assert_eq!(info.size, payload.len() as u64);
        assert_eq!(std::fs::read(uploads.join("exp.bin")).unwrap(), payload);

        // Reuse same keep-alive socket for HEAD + GET download.
        s.write_all(
            format!("HEAD /api/files/download?file=sample.bin HTTP/1.1\r\nHost: {addr}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        s.flush().await.unwrap();
        let (head_resp, head_body) = read_raw_response(&mut s, &mut buf, true).await;
        assert_eq!(head_resp.status, 200);
        assert_eq!(head_resp.content_length, Some(dl_payload.len() as u64));
        assert!(head_body.is_empty());

        s.write_all(
            format!(
                "GET /api/files/download?file=sample.bin HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s.flush().await.unwrap();
        let (get_resp, get_body) = read_raw_response(&mut s, &mut buf, false).await;
        assert_eq!(get_resp.status, 200);
        assert_eq!(get_body.as_ref(), dl_payload.as_slice());

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn slowloris_timeout_and_partial_upload_cleanup_on_rst_and_fin() {
        let dir = TestDir::new("slowloris-cleanup");
        let uploads = dir.path.join("uploads");
        std::fs::create_dir_all(&uploads).unwrap();

        let mut cfg = TailHttpConfig::default();
        cfg.upload_dir = Some(uploads.clone());
        cfg.header_timeout = Duration::from_millis(250);
        cfg.body_timeout = Duration::from_millis(400);
        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        // Slowloris trickle exceeds 250ms header deadline and closes connection.
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
            .await
            .unwrap();
        let mut tmp = [0u8; 64];
        let start = Instant::now();
        let read_res = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut tmp))
            .await
            .unwrap();
        assert!(matches!(read_res, Ok(0) | Err(_)));
        assert!(start.elapsed() >= Duration::from_millis(200));

        // Abrupt FIN and malformed chunk during upload must leave zero partial files.
        {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                format!(
                    "POST /api/files/upload HTTP/1.1\r\nHost: {addr}\r\nX-Filename: fin.bin\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.write_all(&make_payload(8192)).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(s);
        }

        // Abrupt TCP RST during upload must also leave zero partial files.
        {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .unwrap();
            sock.connect(&addr.into()).unwrap();
            sock.set_linger(Some(Duration::ZERO)).unwrap();
            sock.set_nonblocking(true).unwrap();
            let std_stream: std::net::TcpStream = sock.into();
            let mut s = TcpStream::from_std(std_stream).unwrap();
            s.write_all(
                format!(
                    "POST /api/files/upload HTTP/1.1\r\nHost: {addr}\r\nX-Filename: rst.bin\r\nContent-Length: 1048576\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.write_all(&make_payload(16_384)).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(s);
        }

        let (bad_chunk_resp, _) = send_raw(
            addr,
            format!(
                "POST /api/files/upload HTTP/1.1\r\nHost: {addr}\r\nX-Filename: badchunk.bin\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\nzzzz\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(bad_chunk_resp.status, 400);

        tokio::time::sleep(Duration::from_millis(120)).await;
        let leftovers: Vec<_> = std::fs::read_dir(&uploads).unwrap().collect();
        assert!(
            leftovers.is_empty(),
            "upload dir must contain no partial files, found {leftovers:?}"
        );

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn fragmented_crlf_and_split_bare_cr_rejected() {
        let dir = TestDir::new("frag-cr");
        let cfg = TailHttpConfig::default();
        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        // Split `\r` and `\n` across TCP writes must succeed.
        let mut s = TcpStream::connect(addr).await.unwrap();
        for part in [
            &b"GET /api/status HTTP/1.1\r"[..],
            &b"\nHost: 127.0.0.1\r"[..],
            &b"\n\r"[..],
            &b"\n"[..],
        ] {
            s.write_all(part).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut buf = ConnBuffer::new();
        let (ok, _) = read_raw_response(&mut s, &mut buf, false).await;
        assert_eq!(ok.status, 200);

        // Split bare `\r` followed by non-`\n` across writes must return 400.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /api/status HTTP/1.1\r").await.unwrap();
        s2.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        s2.write_all(b"X\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
        s2.flush().await.unwrap();
        let mut buf2 = ConnBuffer::new();
        let (bad, _) = read_raw_response(&mut s2, &mut buf2, false).await;
        assert_eq!(bad.status, 400);

        drop(dir);
        srv.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_rejects_fifo_without_blocking() {
        let dir = TestDir::new("fifo");
        let fifo_path = dir.path.join("pipe.bin");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());

        let mut cfg = TailHttpConfig::default();
        cfg.download_dir = Some(dir.path.clone());
        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        let (resp, _) = tokio::time::timeout(
            Duration::from_secs(2),
            send_raw(
                addr,
                b"GET /api/files/download?file=pipe.bin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            ),
        )
        .await
        .expect("download must reject FIFO without blocking");
        assert_eq!(resp.status, 404);

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn path_traversal_symlink_escape_and_auth_origin() {
        let dir = TestDir::new("security");
        let web = dir.path.join("web");
        std::fs::create_dir_all(&web).unwrap();
        std::fs::write(web.join("index.html"), b"<h1>ok</h1>").unwrap();
        let secret_file = dir.path.join("secret.txt");
        std::fs::write(&secret_file, b"TOP_SECRET").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret_file, web.join("escape.txt")).unwrap();

        let mut cfg = TailHttpConfig::default();
        cfg.static_dir = Some(web.clone());
        cfg.download_dir = Some(web);
        cfg.auth_token = Some("s3cr3t-token".to_string());
        cfg.allowed_origins = vec!["http://allowed.local".to_string()];

        let (handler, _rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        // Unauthenticated request -> 401.
        let (unauth, _) =
            send_raw(addr, b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert_eq!(unauth.status, 401);

        // Wrong Origin on POST -> 403.
        let (bad_orig, _) = send_raw(
            addr,
            b"POST /api/offer HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\nOrigin: http://evil.test\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert_eq!(bad_orig.status, 403);

        // Path traversal & symlink escape rejected.
        for path in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/..\\secret.txt",
            "/escape.txt",
            "/api/files/download?file=../secret.txt",
            "/api/files/download?file=escape.txt",
        ] {
            let raw = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer s3cr3t-token\r\n\r\n"
            );
            let (head, body) = send_raw(addr, raw.as_bytes()).await;
            assert!(
                matches!(head.status, 400 | 403 | 404),
                "unexpected status {} for {path}",
                head.status
            );
            assert!(!body.windows(10).any(|w| w == b"TOP_SECRET"));
        }

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn client_signaling_paced_transfer_and_direct_stream_mode() {
        let dir = TestDir::new("client-e2e");
        let uploads = dir.path.join("uploads");
        let downloads = dir.path.join("downloads");
        std::fs::create_dir_all(&uploads).unwrap();
        std::fs::create_dir_all(&downloads).unwrap();

        let pacer = Arc::new(HttpTransferPacer::new());
        let mut cfg = TailHttpConfig::default();
        cfg.upload_dir = Some(uploads.clone());
        cfg.download_dir = Some(downloads.clone());
        cfg.auth_token = Some("tok-123".to_string());
        cfg.allowed_origins = vec!["http://client.local".to_string()];
        cfg.pacer = Arc::clone(&pacer);

        let (handler, mut stream_rx) = ContractHandler::new();
        let srv = TailHttpServer::bind(cfg, handler).await.unwrap().spawn();
        let addr = srv.local_addr();

        let client_cfg = TailHttpClientConfig {
            auth_token: Some("tok-123".to_string()),
            origin: Some("http://client.local".to_string()),
            ..Default::default()
        };
        let mut client = TailHttpClient::connect(addr, client_cfg.clone())
            .await
            .unwrap();

        // Status + Offer + Stats + Delete over keep-alive.
        let st = client.get_status().await.unwrap();
        assert_eq!(st["ok"], true);

        let ans = client
            .post_offer(&OfferRequest {
                sdp: "v=0-offer".to_string(),
                codec: Some("h264".to_string()),
                max_bitrate_bps: Some(15_000_000),
                audio: Some(true),
            })
            .await
            .unwrap();
        assert_eq!(ans.session_id, "sess-42");
        assert!(ans.sdp.contains("v=0-offer"));

        let stats = client.get_session_stats("sess-42").await.unwrap();
        assert_eq!(stats["bitrate_bps"], 12_000_000);
        client.delete_session("sess-42").await.unwrap();

        // Chunked upload, file-based streaming upload, and file download with congestion pacing (2 MiB/s).
        let src_data = make_payload(512 * 1024);
        let src_file = dir.path.join("upload-source.bin");
        std::fs::write(&src_file, &src_data).unwrap();
        std::fs::write(downloads.join("big.bin"), &src_data).unwrap();

        let up_file = client.upload_file("from-disk.bin", &src_file).await.unwrap();
        assert_eq!(up_file.size, src_data.len() as u64);
        assert_eq!(std::fs::read(uploads.join("from-disk.bin")).unwrap(), src_data);

        pacer.session_started();
        pacer.note_congestion();
        assert_eq!(pacer.current_cap_bps(), INITIAL_YIELD_CAP_BPS);

        let t0 = Instant::now();
        let up = client
            .upload_bytes_chunked("chunked.bin", &src_data, 65_536)
            .await
            .unwrap();
        assert_eq!(up.size, src_data.len() as u64);
        assert_eq!(std::fs::read(uploads.join("chunked.bin")).unwrap(), src_data);

        let dest = dir.path.join("downloaded.bin");
        let dl_size = client.download_file("file=big.bin", &dest).await.unwrap();
        assert_eq!(dl_size, src_data.len() as u64);
        assert_eq!(std::fs::read(&dest).unwrap(), src_data);
        // 512 KiB upload + 512 KiB download = 1 MiB at 2 MiB/s -> ~0.5s.
        assert!(
            t0.elapsed() >= Duration::from_millis(350),
            "paced 1 MiB transfer at 2 MiB/s should yield, elapsed {:?}",
            t0.elapsed()
        );
        pacer.session_ended();
        assert_eq!(pacer.current_cap_bps(), 0);

        // Direct TailHTTP bidirectional stream upgrade mode (`POST /api/stream`) with full-duplex split.
        let client_stream = TailHttpClient::open_stream(addr, &client_cfg)
            .await
            .unwrap();
        let server_stream = tokio::time::timeout(Duration::from_secs(2), stream_rx.recv())
            .await
            .unwrap()
            .unwrap();

        let (mut c_rx, mut c_tx) = client_stream.into_split();
        let (mut s_rx, mut s_tx) = server_stream.into_split();

        c_tx.send_frame(StreamChannel::Video, b"keyframe-nal-data")
            .await
            .unwrap();
        let (ch, data) = s_rx.recv_frame().await.unwrap().unwrap();
        assert_eq!(ch, StreamChannel::Video);
        assert_eq!(data.as_ref(), b"keyframe-nal-data");

        s_tx.send_frame(StreamChannel::Input, b"mouse-move-xy")
            .await
            .unwrap();
        let (ch2, data2) = c_rx.recv_frame().await.unwrap().unwrap();
        assert_eq!(ch2, StreamChannel::Input);
        assert_eq!(data2.as_ref(), b"mouse-move-xy");

        c_tx.shutdown().await.unwrap();
        assert!(s_rx.recv_frame().await.unwrap().is_none());

        srv.shutdown().await;
    }

    #[tokio::test]
    async fn tailscale_only_rejects_non_tailscale_peers_and_unspecified_binds_dual_stack() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // 1. tailscale_only=true immediately drops non-Tailscale loopback peers (127.0.0.1).
        let mut ts_cfg = TailHttpConfig::default();
        ts_cfg.tailscale_only = true;
        let (handler, _rx) = ContractHandler::new();
        let ts_srv = TailHttpServer::bind(ts_cfg, handler).await.unwrap().spawn();
        let ts_addr = ts_srv.local_addr();

        let mut s = TcpStream::connect(ts_addr).await.unwrap();
        let _ = s
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await;
        let mut tmp = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp))
            .await
            .unwrap();
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "tailscale_only must drop non-Tailscale peer without responding, got {read_res:?}"
        );
        ts_srv.shutdown().await;

        // 2. Unspecified bind (0.0.0.0:0) upgrades to dual-stack accepting IPv4 and IPv6 (when available).
        let mut ds_cfg = TailHttpConfig::default();
        ds_cfg.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let (handler2, _rx2) = ContractHandler::new();
        let ds_srv = TailHttpServer::bind(ds_cfg, handler2)
            .await
            .unwrap()
            .spawn();
        let port = ds_srv.local_addr().port();

        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let (v4_resp, _) = send_raw(
            v4_addr,
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await;
        assert_eq!(v4_resp.status, 200);

        if ds_srv.local_addr().is_ipv6() {
            let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
            let (v6_resp, _) = send_raw(
                v6_addr,
                b"GET /api/status HTTP/1.1\r\nHost: [::1]\r\n\r\n",
            )
            .await;
            assert_eq!(v6_resp.status, 200);
        }

        ds_srv.shutdown().await;
    }
}
