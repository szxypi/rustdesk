use super::{
    client::{TailHttpStream, STREAM_UPGRADE_TOKEN},
    pacer::{HttpTransferPacer, DOWNLOAD_PACE_THRESHOLD_BYTES},
    parser::{
        const_time_eq, header_has_token, mime_for_path, safe_resolve_path, safe_upload_filename,
        BodyReader, ConnBuffer, HttpRequestHead, ParseError, DEFAULT_MAX_BUFFERED_BODY,
        STREAM_CHUNK_SIZE,
    },
    OfferRequest, OfferResponse, TailHttpError, UploadResponse,
};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use serde::Serialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Notify, Semaphore},
    task::JoinHandle,
    time::Instant,
};

pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct TailHttpConfig {
    pub bind_addr: SocketAddr,
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub keepalive_idle_timeout: Duration,
    pub linger_timeout: Duration,
    pub max_buffered_body: usize,
    pub auth_token: Option<String>,
    pub allowed_origins: Vec<String>,
    pub tailscale_only: bool,
    pub upload_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub static_dir: Option<PathBuf>,
    pub pacer: Arc<HttpTransferPacer>,
}

impl Default for TailHttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            body_timeout: DEFAULT_BODY_TIMEOUT,
            keepalive_idle_timeout: DEFAULT_KEEPALIVE_IDLE_TIMEOUT,
            linger_timeout: DEFAULT_LINGER_TIMEOUT,
            max_buffered_body: DEFAULT_MAX_BUFFERED_BODY,
            auth_token: None,
            allowed_origins: Vec::new(),
            tailscale_only: false,
            upload_dir: None,
            download_dir: None,
            static_dir: None,
            pacer: Arc::new(HttpTransferPacer::new()),
        }
    }
}

pub enum ResponseBody {
    Bytes(Bytes),
    File {
        path: PathBuf,
        size: u64,
        pace: bool,
    },
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: ResponseBody,
}

impl HttpResponse {
    pub fn bytes(status: u16, content_type: &str, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: ResponseBody::Bytes(body.into()),
        }
    }

    pub fn json<T: Serialize>(status: u16, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(data) => Self::bytes(status, "application/json; charset=utf-8", data),
            Err(_) => Self::error(500, "Failed to serialize response", Some("JSON_ERROR")),
        }
    }

    pub fn ok_json<T: Serialize>(value: &T) -> Self {
        Self::json(200, value)
    }

    pub fn no_content() -> Self {
        Self {
            status: 204,
            headers: Vec::new(),
            body: ResponseBody::Bytes(Bytes::new()),
        }
    }

    pub fn error(status: u16, message: &str, code: Option<&str>) -> Self {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "error".to_string(),
            serde_json::Value::String(message.to_string()),
        );
        if let Some(c) = code {
            obj.insert("code".to_string(), serde_json::Value::String(c.to_string()));
        }
        Self::json(status, &serde_json::Value::Object(obj))
    }

    pub fn unauthorized(message: &str) -> Self {
        Self::json(
            401,
            &serde_json::json!({
                "error": message,
                "authRequired": true,
            }),
        )
    }

    pub fn file(path: PathBuf, size: u64, content_type: &str, pace: bool) -> Self {
        Self {
            status: 200,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: ResponseBody::File { path, size, pace },
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    fn has_header(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
}

#[async_trait]
pub trait TailHttpHandler: Send + Sync + 'static {
    async fn on_status(&self, pacer: &HttpTransferPacer) -> HttpResponse {
        HttpResponse::ok_json(&serde_json::json!({
            "ok": true,
            "protocol": "tailhttp",
            "version": "1.1",
            "pacer": pacer.snapshot(),
        }))
    }

    async fn on_offer(&self, _req: OfferRequest) -> Result<OfferResponse, HttpResponse> {
        Err(HttpResponse::error(
            501,
            "SDP offer signaling handler not configured",
            Some("NOT_IMPLEMENTED"),
        ))
    }

    async fn on_delete_session(&self, _session_id: &str) -> HttpResponse {
        HttpResponse::error(404, "Session not found", Some("NOT_FOUND"))
    }

    async fn on_session_stats(&self, _session_id: &str) -> HttpResponse {
        HttpResponse::error(404, "Session not found", Some("NOT_FOUND"))
    }

    async fn resolve_download(&self, _head: &HttpRequestHead) -> Option<PathBuf> {
        None
    }

    async fn on_stream(&self, _stream: TailHttpStream) {}

    async fn on_custom_request(
        &self,
        _head: &HttpRequestHead,
        _body: Bytes,
    ) -> Option<HttpResponse> {
        None
    }
}

/// Ready-to-use default handler that optionally forwards upgraded `/api/stream` connections.
pub struct DefaultTailHttpHandler {
    stream_tx: Option<mpsc::Sender<TailHttpStream>>,
}

impl Default for DefaultTailHttpHandler {
    fn default() -> Self {
        Self { stream_tx: None }
    }
}

impl DefaultTailHttpHandler {
    pub fn with_stream_channel(buffer: usize) -> (Self, mpsc::Receiver<TailHttpStream>) {
        let (tx, rx) = mpsc::channel(buffer);
        (Self { stream_tx: Some(tx) }, rx)
    }
}

#[async_trait]
impl TailHttpHandler for DefaultTailHttpHandler {
    async fn on_stream(&self, stream: TailHttpStream) {
        if let Some(ref tx) = self.stream_tx {
            let _ = tx.send(stream).await;
        }
    }
}

struct PartialFileGuard {
    path: Option<PathBuf>,
}

impl PartialFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PartialFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct ServerState {
    config: TailHttpConfig,
    handler: Arc<dyn TailHttpHandler>,
    stopping: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    conn_semaphore: Arc<Semaphore>,
}

pub struct TailHttpServerHandle {
    local_addr: SocketAddr,
    stopping: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    join: JoinHandle<()>,
}

impl TailHttpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop_signal(&self) {
        self.stopping.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
    }

    pub async fn shutdown(self) {
        self.stop_signal();
        let _ = self.join.await;
    }
}

pub struct TailHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<ServerState>,
}

impl TailHttpServer {
    pub async fn bind<H: TailHttpHandler>(
        config: TailHttpConfig,
        handler: Arc<H>,
    ) -> Result<Self, TailHttpError> {
        let listener = bind_tcp_listener(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let max_conns = config.max_connections.max(1);
        let state = Arc::new(ServerState {
            config,
            handler,
            stopping: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
            conn_semaphore: Arc::new(Semaphore::new(max_conns)),
        });
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn spawn(self) -> TailHttpServerHandle {
        let local_addr = self.local_addr;
        let stopping = Arc::clone(&self.state.stopping);
        let shutdown_notify = Arc::clone(&self.state.shutdown_notify);
        let join = tokio::spawn(async move {
            self.run().await;
        });
        TailHttpServerHandle {
            local_addr,
            stopping,
            shutdown_notify,
            join,
        }
    }

    pub async fn run(self) {
        loop {
            let accept_res = tokio::select! {
                _ = self.state.shutdown_notify.notified() => {
                    if self.state.stopping.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                res = self.listener.accept() => res,
            };

            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    log::trace!("tailhttp accept error: {err}");
                    if self.state.stopping.load(Ordering::Acquire) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };

            if self.state.stopping.load(Ordering::Acquire) {
                drop(stream);
                break;
            }

            if self.state.config.tailscale_only
                && !crate::tailrtc::demux::is_tailscale_addr(peer_addr)
            {
                log::trace!("tailhttp rejected non-Tailscale peer {peer_addr}");
                drop(stream);
                continue;
            }

            let permit = match Arc::clone(&self.state.conn_semaphore).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    drop(stream);
                    continue;
                }
            };

            let _ = stream.set_nodelay(true);
            let st = Arc::clone(&self.state);
            tokio::spawn(async move {
                let _permit = permit;
                serve_connection(stream, peer_addr, st).await;
            });
        }
    }
}

/// Binds a dual-stack IPv6 (`IPV6_V6ONLY=0`) TCP listener with IPv4 fallback when `bind_addr`
/// is unspecified (`0.0.0.0` or `[::]`), or binds directly to the requested address otherwise.
async fn bind_tcp_listener(bind_addr: SocketAddr) -> Result<TcpListener, std::io::Error> {
    if !bind_addr.ip().is_unspecified() {
        return TcpListener::bind(bind_addr).await;
    }

    let port = bind_addr.port();
    let v6_attempt = (|| -> Result<std::net::TcpListener, std::io::Error> {
        let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        sock.set_only_v6(false)?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
        sock.bind(&SockAddr::from(addr))?;
        sock.listen(128)?;
        Ok(sock.into())
    })();

    match v6_attempt {
        Ok(std_listener) => TcpListener::from_std(std_listener),
        Err(_) => {
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await
        }
    }
}

async fn serve_connection(mut stream: TcpStream, peer_addr: SocketAddr, state: Arc<ServerState>) {
    let mut conn_buf = ConnBuffer::new();

    loop {
        if state.stopping.load(Ordering::Acquire) {
            break;
        }

        let head = match conn_buf
            .parse_request_head(
                &mut stream,
                state.config.keepalive_idle_timeout,
                state.config.header_timeout,
            )
            .await
        {
            Ok(h) => h,
            Err(ParseError::Eof | ParseError::Io(_)) => break,
            Err(ParseError::Timeout) => break,
            Err(err) => {
                if let Some(status) = err.status_code() {
                    let resp = HttpResponse::error(status, &err.to_string(), None);
                    let _ = send_response(
                        &mut stream,
                        &resp,
                        false,
                        true,
                        &state.config.pacer,
                        &state.stopping,
                        state.config.body_timeout,
                    )
                    .await;
                    linger_close(&mut stream, state.config.linger_timeout).await;
                }
                break;
            }
        };

        let is_head = head.method.eq_ignore_ascii_case("HEAD");
        let mut close = head.wants_close;

        if head.expect_invalid {
            let resp = HttpResponse::error(417, "Expectation Failed", Some("EXPECTATION_FAILED"));
            let _ = send_response(
                &mut stream,
                &resp,
                is_head,
                true,
                &state.config.pacer,
                &state.stopping,
                state.config.body_timeout,
            )
            .await;
            linger_close(&mut stream, state.config.linger_timeout).await;
            break;
        }

        if let Some(auth_err) = check_auth_and_origin(&head, &state.config) {
            let _ = send_response(
                &mut stream,
                &auth_err,
                is_head,
                true,
                &state.config.pacer,
                &state.stopping,
                state.config.body_timeout,
            )
            .await;
            linger_close(&mut stream, state.config.linger_timeout).await;
            break;
        }

        // Bidirectional stream upgrade endpoint for direct TailHTTP transport mode.
        if head.method == "POST" && head.path == "/api/stream" {
            let wants_upgrade = head
                .header("upgrade")
                .map(|v| v.eq_ignore_ascii_case(STREAM_UPGRADE_TOKEN))
                .unwrap_or(false)
                && head
                    .header("connection")
                    .map(|v| header_has_token(v, "upgrade"))
                    .unwrap_or(false);

            if !wants_upgrade {
                let resp = HttpResponse::error(
                    426,
                    "Upgrade Required: Upgrade: tailhttp-stream",
                    Some("UPGRADE_REQUIRED"),
                )
                .with_header("Upgrade", STREAM_UPGRADE_TOKEN)
                .with_header("Connection", "Upgrade");
                let _ = send_response(
                    &mut stream,
                    &resp,
                    false,
                    true,
                    &state.config.pacer,
                    &state.stopping,
                    state.config.body_timeout,
                )
                .await;
                linger_close(&mut stream, state.config.linger_timeout).await;
                break;
            }

            let upgrade_resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: {STREAM_UPGRADE_TOKEN}\r\n\
                 Connection: Upgrade\r\n\
                 X-Content-Type-Options: nosniff\r\n\r\n"
            );
            if stream.write_all(upgrade_resp.as_bytes()).await.is_err()
                || stream.flush().await.is_err()
            {
                break;
            }
            let upgraded = TailHttpStream::new(
                stream,
                conn_buf.into_bytes(),
                peer_addr,
                Some(Arc::clone(&state.config.pacer)),
                Arc::clone(&state.stopping),
            );
            state.handler.on_stream(upgraded).await;
            return;
        }

        let mut body_reader = BodyReader::for_request(&head);

        // Streaming upload endpoint writes 64 KiB chunks directly to disk without full-file buffering.
        if head.method == "POST" && head.path == "/api/files/upload" {
            let resp = handle_streaming_upload(
                &head,
                &mut body_reader,
                &mut conn_buf,
                &mut stream,
                &state,
            )
            .await;
            let body_done = body_reader.is_complete() && !body_reader.has_failed();
            close |= !body_done;
            let sent = send_response(
                &mut stream,
                &resp,
                is_head,
                close,
                &state.config.pacer,
                &state.stopping,
                state.config.body_timeout,
            )
            .await
            .is_ok();
            if close || !sent {
                if sent && !body_done {
                    linger_close(&mut stream, state.config.linger_timeout).await;
                }
                break;
            }
            continue;
        }

        // Non-streaming routes buffer up to `max_buffered_body` with a total body deadline.
        let body = if head.has_body() {
            let deadline = Some(Instant::now() + state.config.body_timeout);
            match body_reader
                .read_all_bounded(
                    &mut conn_buf,
                    &mut stream,
                    state.config.max_buffered_body,
                    deadline,
                )
                .await
            {
                Ok(b) => b,
                Err(err) => {
                    let status = err.status_code().unwrap_or(400);
                    let resp = HttpResponse::error(status, &err.to_string(), None);
                    let sent = send_response(
                        &mut stream,
                        &resp,
                        is_head,
                        true,
                        &state.config.pacer,
                        &state.stopping,
                        state.config.body_timeout,
                    )
                    .await
                    .is_ok();
                    if sent {
                        linger_close(&mut stream, state.config.linger_timeout).await;
                    }
                    break;
                }
            }
        } else {
            Bytes::new()
        };

        let resp = dispatch_route(&head, body, &state).await;
        let body_done = body_reader.is_complete() && !body_reader.has_failed();
        close |= !body_done;

        let sent = send_response(
            &mut stream,
            &resp,
            is_head,
            close,
            &state.config.pacer,
            &state.stopping,
            state.config.body_timeout,
        )
        .await
        .is_ok();

        if close || !sent {
            if sent && !body_done {
                linger_close(&mut stream, state.config.linger_timeout).await;
            }
            break;
        }
    }
}

fn check_auth_and_origin(head: &HttpRequestHead, config: &TailHttpConfig) -> Option<HttpResponse> {
    if let Some(ref expected) = config.auth_token {
        let provided = extract_auth_token(head);
        let ok = provided
            .as_deref()
            .map(|tok| const_time_eq(tok.as_bytes(), expected.as_bytes()))
            .unwrap_or(false);
        if !ok {
            return Some(HttpResponse::unauthorized("Authentication required"));
        }
    }

    if !config.allowed_origins.is_empty()
        && matches!(head.method.as_str(), "POST" | "DELETE" | "PUT" | "PATCH")
    {
        let matched = head
            .header("origin")
            .map(|orig| {
                config
                    .allowed_origins
                    .iter()
                    .any(|allowed| orig.eq_ignore_ascii_case(allowed))
            })
            .unwrap_or(false);
        if !matched {
            return Some(HttpResponse::error(
                403,
                "Origin not allowed",
                Some("FORBIDDEN_ORIGIN"),
            ));
        }
    }

    None
}

fn extract_auth_token(head: &HttpRequestHead) -> Option<String> {
    if let Some(auth) = head.header("authorization") {
        if let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(tok) = head.header("x-tailhttp-token") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    head.cookie("tr_direct")
}

async fn handle_streaming_upload(
    head: &HttpRequestHead,
    body_reader: &mut BodyReader,
    conn_buf: &mut ConnBuffer,
    stream: &mut TcpStream,
    state: &ServerState,
) -> HttpResponse {
    let upload_dir = match state.config.upload_dir.as_ref() {
        Some(dir) => dir,
        None => {
            return HttpResponse::error(
                503,
                "Upload directory not configured",
                Some("UPLOAD_DISABLED"),
            );
        }
    };

    let raw_name = head
        .header("x-filename")
        .or_else(|| head.query_param("filename"))
        .unwrap_or("");
    let filename = match safe_upload_filename(raw_name) {
        Ok(name) => name,
        Err(_) => {
            return HttpResponse::error(400, "Invalid or missing X-Filename", Some("BAD_FILENAME"));
        }
    };

    static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = upload_dir.join(format!(".tailhttp-upload-{seq}.part"));
    let final_path = upload_dir.join(&filename);

    let mut file = match File::create(&tmp_path).await {
        Ok(f) => f,
        Err(_) => {
            return HttpResponse::error(500, "Failed to create upload file", Some("IO_ERROR"));
        }
    };
    let mut guard = PartialFileGuard::new(tmp_path.clone());
    let mut total_bytes = 0u64;

    loop {
        if state.stopping.load(Ordering::Acquire) {
            return HttpResponse::error(503, "Server stopping", Some("STOPPING"));
        }
        let deadline = Some(Instant::now() + state.config.body_timeout);
        match body_reader.next_chunk(conn_buf, stream, deadline).await {
            Ok(Some(chunk)) => {
                state
                    .config
                    .pacer
                    .pace(chunk.len(), &state.stopping)
                    .await;
                if state.stopping.load(Ordering::Acquire) {
                    return HttpResponse::error(503, "Server stopping", Some("STOPPING"));
                }
                if file.write_all(&chunk).await.is_err() {
                    return HttpResponse::error(500, "Failed to write upload", Some("IO_ERROR"));
                }
                total_bytes += chunk.len() as u64;
            }
            Ok(None) => break,
            Err(err) => {
                let status = err.status_code().unwrap_or(400);
                return HttpResponse::error(status, &err.to_string(), Some("UPLOAD_ABORTED"));
            }
        }
    }

    if file.flush().await.is_err() {
        return HttpResponse::error(500, "Failed to flush upload", Some("IO_ERROR"));
    }
    drop(file);

    if tokio::fs::rename(&tmp_path, &final_path).await.is_err() {
        return HttpResponse::error(500, "Failed to finalize upload", Some("IO_ERROR"));
    }
    guard.disarm();

    HttpResponse::ok_json(&UploadResponse {
        name: filename,
        size: total_bytes,
    })
}

async fn dispatch_route(head: &HttpRequestHead, body: Bytes, state: &ServerState) -> HttpResponse {
    let eff_method = if head.method == "HEAD" {
        "GET"
    } else {
        head.method.as_str()
    };

    if eff_method == "GET" && head.path == "/api/status" {
        return state.handler.on_status(&state.config.pacer).await;
    }

    if eff_method == "POST" && head.path == "/api/offer" {
        let offer: OfferRequest = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::error(400, "Invalid offer JSON", Some("INVALID_JSON"));
            }
        };
        return match state.handler.on_offer(offer).await {
            Ok(ans) => HttpResponse::ok_json(&ans),
            Err(resp) => resp,
        };
    }

    if let Some(rest) = head.path.strip_prefix("/api/sessions/") {
        if eff_method == "DELETE" && !rest.is_empty() && !rest.contains('/') {
            return state.handler.on_delete_session(rest).await;
        }
        if eff_method == "GET" {
            if let Some(id) = rest.strip_suffix("/stats") {
                if !id.is_empty() && !id.contains('/') {
                    return state.handler.on_session_stats(id).await;
                }
            }
        }
    }

    if eff_method == "GET" && head.path == "/api/files/download" {
        return handle_file_download(head, state).await;
    }

    if let Some(custom) = state.handler.on_custom_request(head, body).await {
        return custom;
    }

    if eff_method == "GET" {
        if let Some(ref static_dir) = state.config.static_dir {
            return serve_static_file(static_dir, &head.path);
        }
    }

    HttpResponse::error(404, "Not found", Some("NOT_FOUND"))
}

async fn handle_file_download(head: &HttpRequestHead, state: &ServerState) -> HttpResponse {
    let resolved = if let Some(path) = state.handler.resolve_download(head).await {
        match std::fs::metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => path,
            _ => return HttpResponse::error(404, "File not found", Some("NOT_FOUND")),
        }
    } else if let Some(ref download_dir) = state.config.download_dir {
        let req_file = match head.query_param("file") {
            Some(f) if !f.is_empty() => f,
            _ => return HttpResponse::error(404, "File not found", Some("NOT_FOUND")),
        };
        match safe_resolve_path(download_dir, req_file, false) {
            Ok(p) => p,
            Err(err) => {
                return HttpResponse::error(err.status_code(), &err.to_string(), None);
            }
        }
    } else {
        return HttpResponse::error(404, "Download not configured", Some("NOT_FOUND"));
    };

    let size = match std::fs::metadata(&resolved) {
        Ok(m) if m.file_type().is_file() => m.len(),
        _ => return HttpResponse::error(404, "File not found", Some("NOT_FOUND")),
    };
    let pace = size >= DOWNLOAD_PACE_THRESHOLD_BYTES;
    HttpResponse::file(resolved, size, "application/octet-stream", pace)
}

fn serve_static_file(static_dir: &Path, req_path: &str) -> HttpResponse {
    match safe_resolve_path(static_dir, req_path, true) {
        Ok(resolved) => match std::fs::metadata(&resolved) {
            Ok(meta) if meta.file_type().is_file() => {
                let size = meta.len();
                let mime = mime_for_path(&resolved);
                let pace = size >= DOWNLOAD_PACE_THRESHOLD_BYTES;
                HttpResponse::file(resolved, size, mime, pace)
                    .with_header("Cache-Control", "no-cache")
            }
            _ => HttpResponse::error(404, "Not found", Some("NOT_FOUND")),
        },
        Err(err) => HttpResponse::error(err.status_code(), &err.to_string(), None),
    }
}

async fn send_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    is_head: bool,
    close: bool,
    pacer: &HttpTransferPacer,
    stopping: &AtomicBool,
    io_timeout: Duration,
) -> Result<(), std::io::Error> {
    let content_len = match &resp.body {
        ResponseBody::Bytes(b) => b.len() as u64,
        ResponseBody::File { size, .. } => *size,
    };

    let mut hdr = BytesMut::with_capacity(512);
    hdr.put_slice(b"HTTP/1.1 ");
    hdr.put_slice(resp.status.to_string().as_bytes());
    hdr.put_slice(b" ");
    hdr.put_slice(status_reason(resp.status).as_bytes());
    hdr.put_slice(b"\r\n");

    if resp.status != 204 && resp.status != 304 {
        hdr.put_slice(b"Content-Length: ");
        hdr.put_slice(content_len.to_string().as_bytes());
        hdr.put_slice(b"\r\n");
    }
    if !resp.has_header("x-content-type-options") {
        hdr.put_slice(b"X-Content-Type-Options: nosniff\r\n");
    }
    if !resp.has_header("x-frame-options") {
        hdr.put_slice(b"X-Frame-Options: DENY\r\n");
    }
    if !resp.has_header("cache-control") {
        hdr.put_slice(b"Cache-Control: no-store\r\n");
    }
    if close {
        hdr.put_slice(b"Connection: close\r\n");
    }

    for (k, v) in &resp.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" || (close && lower == "connection") {
            continue;
        }
        append_sanitized(&mut hdr, k);
        hdr.put_slice(b": ");
        append_sanitized(&mut hdr, v);
        hdr.put_slice(b"\r\n");
    }
    hdr.put_slice(b"\r\n");

    write_timeout(stream, &hdr, io_timeout).await?;

    if !is_head && resp.status != 204 && resp.status != 304 {
        match &resp.body {
            ResponseBody::Bytes(b) => {
                if !b.is_empty() {
                    write_timeout(stream, b, io_timeout).await?;
                }
            }
            ResponseBody::File { path, size, pace } => {
                let mut file = File::open(path).await?;
                let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
                let mut remaining = *size;
                while remaining > 0 {
                    if stopping.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "server stopping",
                        ));
                    }
                    let want = usize::try_from(remaining)
                        .unwrap_or(STREAM_CHUNK_SIZE)
                        .min(buf.len());
                    let n = file.read(&mut buf[..want]).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "file truncated while streaming",
                        ));
                    }
                    if *pace {
                        pacer.pace(n, stopping).await;
                        if stopping.load(Ordering::Acquire) {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "server stopping",
                            ));
                        }
                    }
                    write_timeout(stream, &buf[..n], io_timeout).await?;
                    remaining -= n as u64;
                }
            }
        }
    }

    match tokio::time::timeout(io_timeout, stream.flush()).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "write flush timeout",
        )),
    }
}

async fn write_timeout(
    stream: &mut TcpStream,
    data: &[u8],
    timeout: Duration,
) -> Result<(), std::io::Error> {
    match tokio::time::timeout(timeout, stream.write_all(data)).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "write timeout",
        )),
    }
}

/// RFC 9112 §9.6 linger-close: send TCP FIN and briefly drain unread client bytes
/// so clients reliably receive error responses instead of TCP RST.
async fn linger_close(stream: &mut TcpStream, timeout: Duration) {
    let _ = stream.shutdown().await;
    let mut drain = [0u8; 8192];
    let mut total = 0usize;
    let max_drain = 64 * 1024;
    let _ = tokio::time::timeout(timeout, async {
        while total < max_drain {
            match stream.read(&mut drain).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
}

fn append_sanitized(out: &mut BytesMut, s: &str) {
    for b in s.bytes() {
        if b != b'\r' && b != b'\n' && b != 0 {
            out.put_u8(b);
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        417 => "Expectation Failed",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "OK",
    }
}
