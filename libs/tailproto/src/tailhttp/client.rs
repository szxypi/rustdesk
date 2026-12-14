use super::{
    pacer::{HttpTransferPacer, DOWNLOAD_PACE_THRESHOLD_BYTES},
    parser::{
        ConnBuffer, HttpResponseHead, ParseError, BodyReader, STREAM_CHUNK_SIZE,
    },
    OfferRequest, OfferResponse, StreamChannel, TailHttpError, UploadResponse,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpStream,
    },
    time::Instant,
};

pub const MAX_STREAM_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const STREAM_UPGRADE_TOKEN: &str = "tailhttp-stream";

#[derive(Clone)]
pub struct TailHttpClientConfig {
    pub host_header: Option<String>,
    pub auth_token: Option<String>,
    pub origin: Option<String>,
    pub timeout: Duration,
    pub pacer: Option<Arc<HttpTransferPacer>>,
    pub cancel: Arc<AtomicBool>,
}

impl Default for TailHttpClientConfig {
    fn default() -> Self {
        Self {
            host_header: None,
            auth_token: None,
            origin: None,
            timeout: Duration::from_secs(30),
            pacer: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// Bidirectional framed stream established via `POST /api/stream` HTTP/1.1 Upgrade.
/// Wire frame layout: `[payload_len: u32 BE][channel: u8][payload: payload_len bytes]`.
pub struct TailHttpStream {
    stream: TcpStream,
    read_buf: BytesMut,
    peer_addr: SocketAddr,
    pacer: Option<Arc<HttpTransferPacer>>,
    cancel: Arc<AtomicBool>,
}

pub struct TailHttpStreamReadHalf {
    reader: OwnedReadHalf,
    read_buf: BytesMut,
    peer_addr: SocketAddr,
}

pub struct TailHttpStreamWriteHalf {
    writer: OwnedWriteHalf,
    pacer: Option<Arc<HttpTransferPacer>>,
    cancel: Arc<AtomicBool>,
}

impl TailHttpStream {
    pub(crate) fn new(
        stream: TcpStream,
        read_buf: BytesMut,
        peer_addr: SocketAddr,
        pacer: Option<Arc<HttpTransferPacer>>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            stream,
            read_buf,
            peer_addr,
            pacer,
            cancel,
        }
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub async fn send_frame(
        &mut self,
        channel: StreamChannel,
        payload: &[u8],
    ) -> Result<(), TailHttpError> {
        write_stream_frame(
            &mut self.stream,
            channel,
            payload,
            self.pacer.as_deref(),
            &self.cancel,
        )
        .await
    }

    pub async fn recv_frame(&mut self) -> Result<Option<(StreamChannel, Bytes)>, TailHttpError> {
        read_stream_frame(&mut self.stream, &mut self.read_buf).await
    }

    pub fn into_split(self) -> (TailHttpStreamReadHalf, TailHttpStreamWriteHalf) {
        let (reader, writer) = self.stream.into_split();
        (
            TailHttpStreamReadHalf {
                reader,
                read_buf: self.read_buf,
                peer_addr: self.peer_addr,
            },
            TailHttpStreamWriteHalf {
                writer,
                pacer: self.pacer,
                cancel: self.cancel,
            },
        )
    }

    pub async fn shutdown(&mut self) -> Result<(), TailHttpError> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

impl TailHttpStreamReadHalf {
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub async fn recv_frame(&mut self) -> Result<Option<(StreamChannel, Bytes)>, TailHttpError> {
        read_stream_frame(&mut self.reader, &mut self.read_buf).await
    }
}

impl TailHttpStreamWriteHalf {
    pub async fn send_frame(
        &mut self,
        channel: StreamChannel,
        payload: &[u8],
    ) -> Result<(), TailHttpError> {
        write_stream_frame(
            &mut self.writer,
            channel,
            payload,
            self.pacer.as_deref(),
            &self.cancel,
        )
        .await
    }

    pub async fn shutdown(&mut self) -> Result<(), TailHttpError> {
        self.writer.shutdown().await?;
        Ok(())
    }
}

async fn write_stream_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    channel: StreamChannel,
    payload: &[u8],
    pacer: Option<&HttpTransferPacer>,
    cancel: &AtomicBool,
) -> Result<(), TailHttpError> {
    if payload.len() > MAX_STREAM_FRAME_BYTES {
        return Err(TailHttpError::Protocol("stream frame exceeds 16 MiB limit"));
    }
    if channel == StreamChannel::File {
        if let Some(p) = pacer {
            p.pace(payload.len(), cancel).await;
        }
    }
    let mut hdr = [0u8; 5];
    let len_u32 = payload.len() as u32;
    hdr[..4].copy_from_slice(&len_u32.to_be_bytes());
    hdr[4] = channel.as_u8();
    writer.write_all(&hdr).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_stream_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_buf: &mut BytesMut,
) -> Result<Option<(StreamChannel, Bytes)>, TailHttpError> {
    if !read_exact_into_buf(reader, read_buf, 5, true).await? {
        return Ok(None);
    }
    let hdr = read_buf.split_to(5);
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if len > MAX_STREAM_FRAME_BYTES {
        return Err(TailHttpError::Protocol(
            "inbound stream frame exceeds 16 MiB limit",
        ));
    }
    let channel = StreamChannel::from_u8(hdr[4])
        .ok_or(TailHttpError::Protocol("invalid stream channel tag"))?;
    if len == 0 {
        return Ok(Some((channel, Bytes::new())));
    }
    if !read_exact_into_buf(reader, read_buf, len, false).await? {
        return Err(TailHttpError::Parse(ParseError::Eof));
    }
    let payload = read_buf.split_to(len).freeze();
    Ok(Some((channel, payload)))
}

async fn read_exact_into_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    needed: usize,
    allow_clean_eof: bool,
) -> Result<bool, TailHttpError> {
    let mut tmp = [0u8; 16 * 1024];
    while buf.len() < needed {
        let want = (needed - buf.len()).min(tmp.len()).max(4096).min(tmp.len());
        let n = reader.read(&mut tmp[..want]).await?;
        if n == 0 {
            if allow_clean_eof && buf.is_empty() {
                return Ok(false);
            }
            return Err(TailHttpError::Parse(ParseError::Eof));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(true)
}

/// Async RFC 9112 HTTP/1.1 client with keep-alive, streaming file I/O, and direct stream upgrade.
pub struct TailHttpClient {
    addr: SocketAddr,
    config: TailHttpClientConfig,
    stream: Option<TcpStream>,
    buf: ConnBuffer,
}

impl TailHttpClient {
    pub async fn connect(
        addr: SocketAddr,
        config: TailHttpClientConfig,
    ) -> Result<Self, TailHttpError> {
        let stream = connect_tcp(addr, config.timeout).await?;
        Ok(Self {
            addr,
            config,
            stream: Some(stream),
            buf: ConnBuffer::new(),
        })
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    async fn ensure_connected(&mut self) -> Result<&mut TcpStream, TailHttpError> {
        if self.stream.is_none() {
            self.buf = ConnBuffer::new();
            let s = connect_tcp(self.addr, self.config.timeout).await?;
            self.stream = Some(s);
        }
        self.stream
            .as_mut()
            .ok_or(TailHttpError::Protocol("connection unavailable"))
    }

    fn host_value(&self) -> String {
        self.config
            .host_header
            .clone()
            .unwrap_or_else(|| self.addr.to_string())
    }

    fn build_request_head(
        &self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        content_length: Option<u64>,
        chunked: bool,
    ) -> BytesMut {
        let mut out = BytesMut::with_capacity(512);
        out.put_slice(method.as_bytes());
        out.put_slice(b" ");
        out.put_slice(path.as_bytes());
        out.put_slice(b" HTTP/1.1\r\nHost: ");
        out.put_slice(self.host_value().as_bytes());
        out.put_slice(b"\r\n");

        if let Some(ref token) = self.config.auth_token {
            out.put_slice(b"Authorization: Bearer ");
            out.put_slice(token.as_bytes());
            out.put_slice(b"\r\n");
        }
        if let Some(ref origin) = self.config.origin {
            out.put_slice(b"Origin: ");
            out.put_slice(origin.as_bytes());
            out.put_slice(b"\r\n");
        }
        if chunked {
            out.put_slice(b"Transfer-Encoding: chunked\r\n");
        } else if let Some(cl) = content_length {
            out.put_slice(b"Content-Length: ");
            out.put_slice(cl.to_string().as_bytes());
            out.put_slice(b"\r\n");
        }
        for (k, v) in extra_headers {
            out.put_slice(k.as_bytes());
            out.put_slice(b": ");
            out.put_slice(v.as_bytes());
            out.put_slice(b"\r\n");
        }
        out.put_slice(b"\r\n");
        out
    }

    async fn read_final_response_head(&mut self) -> Result<HttpResponseHead, TailHttpError> {
        let timeout = self.config.timeout;
        let stream = self
            .stream
            .as_mut()
            .ok_or(TailHttpError::Protocol("not connected"))?;
        loop {
            let head = self.buf.parse_response_head(stream, timeout).await?;
            if head.status == 100 {
                continue;
            }
            return Ok(head);
        }
    }

    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(HttpResponseHead, Bytes), TailHttpError> {
        let cl = if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            Some(body.len() as u64)
        } else {
            None
        };
        let req_bytes = self.build_request_head(method, path, extra_headers, cl, false);
        let timeout = self.config.timeout;

        let res = async {
            let stream = self.ensure_connected().await?;
            write_all_timeout(stream, &req_bytes, timeout).await?;
            if !body.is_empty() {
                write_all_timeout(stream, body, timeout).await?;
            }
            stream.flush().await?;

            let resp_head = self.read_final_response_head().await?;
            let is_head = method.eq_ignore_ascii_case("HEAD");
            let mut reader = BodyReader::for_response(&resp_head, is_head);
            let deadline = Some(Instant::now() + timeout);
            let stream = self
                .stream
                .as_mut()
                .ok_or(TailHttpError::Protocol("not connected"))?;
            let resp_body = reader
                .read_all_bounded(&mut self.buf, stream, 64 * 1024 * 1024, deadline)
                .await?;
            if resp_head.wants_close {
                self.stream = None;
            }
            Ok((resp_head, resp_body))
        }
        .await;

        if res.is_err() {
            self.stream = None;
        }
        res
    }

    pub async fn get_status(&mut self) -> Result<serde_json::Value, TailHttpError> {
        let (head, body) = self.request("GET", "/api/status", &[], &[]).await?;
        if head.status != 200 {
            return Err(TailHttpError::HttpStatus(
                head.status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| TailHttpError::Json(e.to_string()))
    }

    pub async fn post_offer(
        &mut self,
        offer: &OfferRequest,
    ) -> Result<OfferResponse, TailHttpError> {
        let payload =
            serde_json::to_vec(offer).map_err(|e| TailHttpError::Json(e.to_string()))?;
        let (head, body) = self
            .request(
                "POST",
                "/api/offer",
                &[("Content-Type", "application/json")],
                &payload,
            )
            .await?;
        if head.status != 200 {
            return Err(TailHttpError::HttpStatus(
                head.status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| TailHttpError::Json(e.to_string()))
    }

    pub async fn delete_session(&mut self, session_id: &str) -> Result<(), TailHttpError> {
        let path = format!("/api/sessions/{session_id}");
        let (head, body) = self.request("DELETE", &path, &[], &[]).await?;
        if head.status == 200 || head.status == 204 {
            Ok(())
        } else {
            Err(TailHttpError::HttpStatus(
                head.status,
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
    }

    pub async fn get_session_stats(
        &mut self,
        session_id: &str,
    ) -> Result<serde_json::Value, TailHttpError> {
        let path = format!("/api/sessions/{session_id}/stats");
        let (head, body) = self.request("GET", &path, &[], &[]).await?;
        if head.status != 200 {
            return Err(TailHttpError::HttpStatus(
                head.status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body).map_err(|e| TailHttpError::Json(e.to_string()))
    }

    /// Streams a file to `POST /api/files/upload` in 64 KiB chunks, honoring optional `HttpTransferPacer`.
    pub async fn upload_file(
        &mut self,
        filename: &str,
        source_path: &Path,
    ) -> Result<UploadResponse, TailHttpError> {
        let mut file = File::open(source_path).await?;
        let size = file.metadata().await?.len();
        let req_bytes = self.build_request_head(
            "POST",
            "/api/files/upload",
            &[
                ("X-Filename", filename),
                ("Content-Type", "application/octet-stream"),
            ],
            Some(size),
            false,
        );
        let timeout = self.config.timeout;
        let pacer = self.config.pacer.clone();
        let cancel = Arc::clone(&self.config.cancel);

        let res = async {
            let stream = self.ensure_connected().await?;
            write_all_timeout(stream, &req_bytes, timeout).await?;
            let mut chunk = vec![0u8; STREAM_CHUNK_SIZE];
            let mut remaining = size;
            while remaining > 0 {
                let want = usize::try_from(remaining)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(chunk.len());
                let n = file.read(&mut chunk[..want]).await?;
                if n == 0 {
                    return Err(TailHttpError::Protocol("source file truncated during upload"));
                }
                if let Some(ref p) = pacer {
                    p.pace(n, &cancel).await;
                    if cancel.load(Ordering::Relaxed) {
                        return Err(TailHttpError::Cancelled);
                    }
                }
                write_all_timeout(stream, &chunk[..n], timeout).await?;
                remaining -= n as u64;
            }
            stream.flush().await?;

            let resp_head = self.read_final_response_head().await?;
            let mut reader = BodyReader::for_response(&resp_head, false);
            let deadline = Some(Instant::now() + timeout);
            let stream = self
                .stream
                .as_mut()
                .ok_or(TailHttpError::Protocol("not connected"))?;
            let resp_body = reader
                .read_all_bounded(&mut self.buf, stream, 1024 * 1024, deadline)
                .await?;
            if resp_head.wants_close {
                self.stream = None;
            }
            if resp_head.status != 200 {
                return Err(TailHttpError::HttpStatus(
                    resp_head.status,
                    String::from_utf8_lossy(&resp_body).into_owned(),
                ));
            }
            serde_json::from_slice(&resp_body).map_err(|e| TailHttpError::Json(e.to_string()))
        }
        .await;

        if res.is_err() {
            self.stream = None;
        }
        res
    }

    /// Streams raw bytes using `Transfer-Encoding: chunked` to `POST /api/files/upload`.
    pub async fn upload_bytes_chunked(
        &mut self,
        filename: &str,
        data: &[u8],
        chunk_size: usize,
    ) -> Result<UploadResponse, TailHttpError> {
        let step = chunk_size.max(1);
        let req_bytes = self.build_request_head(
            "POST",
            "/api/files/upload",
            &[
                ("X-Filename", filename),
                ("Content-Type", "application/octet-stream"),
            ],
            None,
            true,
        );
        let timeout = self.config.timeout;
        let pacer = self.config.pacer.clone();
        let cancel = Arc::clone(&self.config.cancel);

        let res = async {
            let stream = self.ensure_connected().await?;
            write_all_timeout(stream, &req_bytes, timeout).await?;
            for part in data.chunks(step) {
                if let Some(ref p) = pacer {
                    p.pace(part.len(), &cancel).await;
                    if cancel.load(Ordering::Relaxed) {
                        return Err(TailHttpError::Cancelled);
                    }
                }
                let size_line = format!("{:x}\r\n", part.len());
                write_all_timeout(stream, size_line.as_bytes(), timeout).await?;
                write_all_timeout(stream, part, timeout).await?;
                write_all_timeout(stream, b"\r\n", timeout).await?;
            }
            write_all_timeout(stream, b"0\r\n\r\n", timeout).await?;
            stream.flush().await?;

            let resp_head = self.read_final_response_head().await?;
            let mut reader = BodyReader::for_response(&resp_head, false);
            let deadline = Some(Instant::now() + timeout);
            let stream = self
                .stream
                .as_mut()
                .ok_or(TailHttpError::Protocol("not connected"))?;
            let resp_body = reader
                .read_all_bounded(&mut self.buf, stream, 1024 * 1024, deadline)
                .await?;
            if resp_head.wants_close {
                self.stream = None;
            }
            if resp_head.status != 200 {
                return Err(TailHttpError::HttpStatus(
                    resp_head.status,
                    String::from_utf8_lossy(&resp_body).into_owned(),
                ));
            }
            serde_json::from_slice(&resp_body).map_err(|e| TailHttpError::Json(e.to_string()))
        }
        .await;

        if res.is_err() {
            self.stream = None;
        }
        res
    }

    /// Streams `GET /api/files/download?<query>` to `dest_path` using a temp file with automatic cleanup on error.
    pub async fn download_file(
        &mut self,
        query: &str,
        dest_path: &Path,
    ) -> Result<u64, TailHttpError> {
        let target = format!("/api/files/download?{query}");
        let req_bytes = self.build_request_head("GET", &target, &[], None, false);
        let timeout = self.config.timeout;
        let pacer = self.config.pacer.clone();
        let cancel = Arc::clone(&self.config.cancel);

        static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.tailhttp-dl-{seq}.part",
            dest_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("download")
        );
        let tmp_path = dest_path.with_file_name(tmp_name);

        let res = async {
            let stream = self.ensure_connected().await?;
            write_all_timeout(stream, &req_bytes, timeout).await?;
            stream.flush().await?;

            let resp_head = self.read_final_response_head().await?;
            if resp_head.status != 200 {
                let mut reader = BodyReader::for_response(&resp_head, false);
                let deadline = Some(Instant::now() + timeout);
                let stream = self
                    .stream
                    .as_mut()
                    .ok_or(TailHttpError::Protocol("not connected"))?;
                let err_body = reader
                    .read_all_bounded(&mut self.buf, stream, 64 * 1024, deadline)
                    .await
                    .unwrap_or_default();
                if resp_head.wants_close {
                    self.stream = None;
                }
                return Err(TailHttpError::HttpStatus(
                    resp_head.status,
                    String::from_utf8_lossy(&err_body).into_owned(),
                ));
            }

            let mut file = File::create(&tmp_path).await?;
            let pace_transfer = resp_head
                .content_length
                .map(|sz| sz >= DOWNLOAD_PACE_THRESHOLD_BYTES)
                .unwrap_or(true);
            let mut reader = BodyReader::for_response(&resp_head, false);
            let mut written = 0u64;
            let stream = self
                .stream
                .as_mut()
                .ok_or(TailHttpError::Protocol("not connected"))?;
            while let Some(chunk) = reader
                .next_chunk(&mut self.buf, stream, Some(Instant::now() + timeout))
                .await?
            {
                if pace_transfer {
                    if let Some(ref p) = pacer {
                        p.pace(chunk.len(), &cancel).await;
                        if cancel.load(Ordering::Relaxed) {
                            return Err(TailHttpError::Cancelled);
                        }
                    }
                }
                file.write_all(&chunk).await?;
                written += chunk.len() as u64;
            }
            file.flush().await?;
            drop(file);
            tokio::fs::rename(&tmp_path, dest_path).await?;
            if resp_head.wants_close {
                self.stream = None;
            }
            Ok(written)
        }
        .await;

        if res.is_err() {
            self.stream = None;
            let _ = tokio::fs::remove_file(&tmp_path).await;
        }
        res
    }

    /// Opens a bidirectional framed `TailHttpStream` via `POST /api/stream` HTTP/1.1 Upgrade.
    pub async fn open_stream(
        addr: SocketAddr,
        config: &TailHttpClientConfig,
    ) -> Result<TailHttpStream, TailHttpError> {
        let mut stream = connect_tcp(addr, config.timeout).await?;
        let host = config
            .host_header
            .clone()
            .unwrap_or_else(|| addr.to_string());

        let mut req = BytesMut::with_capacity(512);
        req.put_slice(b"POST /api/stream HTTP/1.1\r\nHost: ");
        req.put_slice(host.as_bytes());
        req.put_slice(b"\r\nConnection: Upgrade\r\nUpgrade: ");
        req.put_slice(STREAM_UPGRADE_TOKEN.as_bytes());
        req.put_slice(b"\r\n");
        if let Some(ref token) = config.auth_token {
            req.put_slice(b"Authorization: Bearer ");
            req.put_slice(token.as_bytes());
            req.put_slice(b"\r\n");
        }
        if let Some(ref origin) = config.origin {
            req.put_slice(b"Origin: ");
            req.put_slice(origin.as_bytes());
            req.put_slice(b"\r\n");
        }
        req.put_slice(b"\r\n");

        write_all_timeout(&mut stream, &req, config.timeout).await?;
        stream.flush().await?;

        let mut buf = ConnBuffer::new();
        let resp = buf.parse_response_head(&mut stream, config.timeout).await?;
        if resp.status != 101 {
            return Err(TailHttpError::HttpStatus(
                resp.status,
                format!("stream upgrade failed with status {}", resp.status),
            ));
        }
        let upgraded = resp
            .header("upgrade")
            .map(|v| v.eq_ignore_ascii_case(STREAM_UPGRADE_TOKEN))
            .unwrap_or(false);
        if !upgraded {
            return Err(TailHttpError::Protocol(
                "missing tailhttp-stream Upgrade header in 101 response",
            ));
        }

        let peer_addr = stream.peer_addr().unwrap_or(addr);
        Ok(TailHttpStream::new(
            stream,
            buf.into_bytes(),
            peer_addr,
            config.pacer.clone(),
            Arc::clone(&config.cancel),
        ))
    }
}

async fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, TailHttpError> {
    let stream = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(res) => res?,
        Err(_) => return Err(TailHttpError::Parse(ParseError::Timeout)),
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn write_all_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    timeout: Duration,
) -> Result<(), TailHttpError> {
    match tokio::time::timeout(timeout, writer.write_all(data)).await {
        Ok(res) => res.map_err(TailHttpError::Io),
        Err(_) => Err(TailHttpError::Parse(ParseError::Timeout)),
    }
}
