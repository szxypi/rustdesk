use bytes::{Bytes, BytesMut};
use std::{
    fmt,
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::Instant,
};

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_REQUEST_LINE_BYTES: usize = 4096;
pub const MAX_METHOD_LEN: usize = 16;
pub const MAX_TARGET_LEN: usize = 2048;
pub const MAX_CHUNK_LINE_BYTES: usize = 256;
pub const MAX_TRAILER_BYTES: usize = 8192;
pub const DEFAULT_MAX_BUFFERED_BODY: usize = 4 * 1024 * 1024;
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
}

impl HttpVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }
}

#[derive(Debug)]
pub enum ParseError {
    Eof,
    BadRequest(&'static str),
    HeaderTooLarge,
    PayloadTooLarge,
    Timeout,
    Io(std::io::Error),
}

impl ParseError {
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::BadRequest(_) => Some(400),
            Self::HeaderTooLarge => Some(431),
            Self::PayloadTooLarge => Some(413),
            Self::Timeout => Some(408),
            Self::Eof | Self::Io(_) => None,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => write!(f, "unexpected EOF"),
            Self::BadRequest(msg) => write!(f, "bad HTTP request: {msg}"),
            Self::HeaderTooLarge => write!(f, "request header fields too large"),
            Self::PayloadTooLarge => write!(f, "payload too large"),
            Self::Timeout => write!(f, "request timed out"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl From<std::io::Error> for ParseError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Forbidden,
    NotFound,
    NotRegularFile,
}

impl PathError {
    pub fn status_code(self) -> u16 {
        match self {
            Self::Forbidden => 403,
            Self::NotFound | Self::NotRegularFile => 404,
        }
    }
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forbidden => write!(f, "forbidden path"),
            Self::NotFound => write!(f, "path not found"),
            Self::NotRegularFile => write!(f, "not a regular file"),
        }
    }
}

impl std::error::Error for PathError {}

#[inline]
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
pub fn is_bad_ctl(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

pub fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

pub fn validate_host_header(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    host.bytes().all(|b| {
        b > 0x20 && b != 0x7f && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
    })
}

pub fn const_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..max_len {
        let ca = a.get(i).copied().unwrap_or(0);
        let cb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ca ^ cb);
    }
    diff == 0
}

pub fn origin_matches(origin_hdr: Option<&str>, expected_origin: &str) -> bool {
    match origin_hdr {
        None | Some("") => false,
        Some(orig) => !expected_origin.is_empty() && orig.eq_ignore_ascii_case(expected_origin),
    }
}

pub fn percent_decode(input: &str, plus_as_space: bool) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let decoded = if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ParseError::BadRequest("truncated percent-encoding"));
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or(ParseError::BadRequest("invalid hex in percent-encoding"))?;
            let lo = hex_val(bytes[i + 2])
                .ok_or(ParseError::BadRequest("invalid hex in percent-encoding"))?;
            i += 3;
            (hi << 4) | lo
        } else if plus_as_space && b == b'+' {
            i += 1;
            b' '
        } else {
            i += 1;
            b
        };
        if decoded < 0x20 || decoded == 0x7f {
            return Err(ParseError::BadRequest("control character in URI"));
        }
        out.push(decoded);
    }
    String::from_utf8(out).map_err(|_| ParseError::BadRequest("non-UTF8 percent-decoded URI"))
}

pub fn parse_query_params(query: &str) -> Result<Vec<(String, String)>, ParseError> {
    let mut params = Vec::new();
    if query.is_empty() {
        return Ok(params);
    }
    for seg in query.split('&') {
        if seg.is_empty() {
            continue;
        }
        let (k, v) = match seg.split_once('=') {
            Some((k, v)) => (k, v),
            None => (seg, ""),
        };
        let key = percent_decode(k, true)?;
        let val = percent_decode(v, true)?;
        params.push((key, val));
    }
    Ok(params)
}

pub fn parse_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    for seg in cookie_header.split(';') {
        let seg = trim_ows(seg);
        if let Some((k, v)) = seg.split_once('=') {
            if trim_ows(k) == name {
                return Some(trim_ows(v).to_string());
            }
        }
    }
    None
}

pub fn mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// Validates and resolves `req_path` within `root`, rejecting traversal, symlink escapes,
/// directories, FIFOs, and other non-regular files.
pub fn safe_resolve_path(
    root: &Path,
    req_path: &str,
    default_index: bool,
) -> Result<PathBuf, PathError> {
    if req_path.contains('\0') || req_path.contains('\\') || req_path.contains("..") {
        return Err(PathError::Forbidden);
    }
    let trimmed = req_path.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        if default_index {
            "index.html"
        } else {
            return Err(PathError::NotFound);
        }
    } else {
        trimmed
    };

    let rel_path = Path::new(rel);
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." {
                    return Err(PathError::Forbidden);
                }
            }
            _ => return Err(PathError::Forbidden),
        }
    }

    let canon_root = std::fs::canonicalize(root).map_err(|_| PathError::NotFound)?;
    let candidate = canon_root.join(rel_path);
    let resolved = std::fs::canonicalize(&candidate).map_err(|_| PathError::NotFound)?;
    if !resolved.starts_with(&canon_root) {
        return Err(PathError::Forbidden);
    }
    let meta = std::fs::metadata(&resolved).map_err(|_| PathError::NotFound)?;
    if !meta.file_type().is_file() {
        return Err(PathError::NotRegularFile);
    }
    Ok(resolved)
}

/// Validates a single upload filename so it cannot escape the upload directory.
pub fn safe_upload_filename(raw: &str) -> Result<String, PathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PathError::Forbidden);
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone)]
pub struct HttpRequestHead {
    pub method: String,
    pub raw_target: String,
    pub path: String,
    pub query: String,
    pub query_params: Vec<(String, String)>,
    pub version: HttpVersion,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub expect_100_continue: bool,
    pub expect_invalid: bool,
    pub wants_close: bool,
}

impl HttpRequestHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query_params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.header("cookie")
            .and_then(|hdr| parse_cookie_value(hdr, name))
    }

    pub fn host(&self) -> Option<&str> {
        self.header("host")
    }

    pub fn has_body(&self) -> bool {
        self.chunked || self.content_length.unwrap_or(0) > 0
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponseHead {
    pub version: HttpVersion,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub wants_close: bool,
}

impl HttpResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Persistent connection receive buffer preserving unread bytes across keep-alive or stream upgrade.
pub struct ConnBuffer {
    buf: BytesMut,
}

impl Default for ConnBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnBuffer {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn into_bytes(self) -> BytesMut {
        self.buf
    }

    pub fn take_buffered(&mut self, max: usize) -> Bytes {
        let n = self.buf.len().min(max);
        self.buf.split_to(n).freeze()
    }

    async fn fill<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        deadline: Option<Instant>,
    ) -> Result<usize, ParseError> {
        let mut tmp = [0u8; 16 * 1024];
        let n = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, reader.read(&mut tmp)).await {
                Ok(res) => res?,
                Err(_) => return Err(ParseError::Timeout),
            },
            None => reader.read(&mut tmp).await?,
        };
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    /// Reads one strict CRLF-terminated line without NUL or bare CR/LF.
    pub async fn read_crlf_line<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        max_len: usize,
        over_limit_err: ParseError,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, ParseError> {
        let mut scan_from = 0usize;
        loop {
            while scan_from < self.buf.len() {
                let b = self.buf[scan_from];
                if b == 0 {
                    return Err(ParseError::BadRequest("NUL byte in header line"));
                }
                if b == b'\n' {
                    return Err(ParseError::BadRequest("bare LF in HTTP framing"));
                }
                if b == b'\r' {
                    if scan_from + 1 == self.buf.len() {
                        break;
                    }
                    if self.buf[scan_from + 1] != b'\n' {
                        return Err(ParseError::BadRequest("bare CR in HTTP framing"));
                    }
                    let line_total = scan_from + 2;
                    if line_total > max_len {
                        return Err(over_limit_err);
                    }
                    let line = self.buf[..scan_from].to_vec();
                    let _ = self.buf.split_to(line_total);
                    return Ok(Some(line));
                }
                scan_from += 1;
                if scan_from >= max_len {
                    return Err(over_limit_err);
                }
            }

            if self.buf.len() >= max_len {
                return Err(over_limit_err);
            }

            let n = self.fill(reader, deadline).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(ParseError::BadRequest("EOF before CRLF"));
            }
        }
    }

    async fn read_exact_bytes<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        len: usize,
        deadline: Option<Instant>,
    ) -> Result<Bytes, ParseError> {
        while self.buf.len() < len {
            let n = self.fill(reader, deadline).await?;
            if n == 0 {
                return Err(ParseError::BadRequest("unexpected EOF while reading body"));
            }
        }
        Ok(self.buf.split_to(len).freeze())
    }

    async fn read_up_to<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        max: usize,
        deadline: Option<Instant>,
    ) -> Result<Bytes, ParseError> {
        if self.buf.is_empty() {
            let n = self.fill(reader, deadline).await?;
            if n == 0 {
                return Err(ParseError::BadRequest("unexpected EOF while reading body"));
            }
        }
        let take = self.buf.len().min(max);
        Ok(self.buf.split_to(take).freeze())
    }

    /// Parses an RFC 9112 HTTP/1.x request head with Slowloris deadline protection.
    pub async fn parse_request_head<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        idle_timeout: Duration,
        header_timeout: Duration,
    ) -> Result<HttpRequestHead, ParseError> {
        if self.buf.is_empty() {
            let idle_dl = Instant::now() + idle_timeout;
            let n = self.fill(reader, Some(idle_dl)).await?;
            if n == 0 {
                return Err(ParseError::Eof);
            }
        }

        let deadline = Some(Instant::now() + header_timeout);

        let req_line_bytes = match self
            .read_crlf_line(
                reader,
                MAX_REQUEST_LINE_BYTES,
                ParseError::HeaderTooLarge,
                deadline,
            )
            .await?
        {
            Some(line) => line,
            None => return Err(ParseError::Eof),
        };

        let req_line = std::str::from_utf8(&req_line_bytes)
            .map_err(|_| ParseError::BadRequest("non-UTF8 request line"))?;

        let (method_s, rest) = req_line
            .split_once(' ')
            .ok_or(ParseError::BadRequest("missing spaces in request line"))?;
        let (target_s, version_s) = rest
            .split_once(' ')
            .ok_or(ParseError::BadRequest("missing version in request line"))?;
        if version_s.contains(' ') {
            return Err(ParseError::BadRequest("extra space in request line"));
        }

        if method_s.is_empty()
            || method_s.len() > MAX_METHOD_LEN
            || !method_s.bytes().all(is_tchar)
        {
            return Err(ParseError::BadRequest("invalid HTTP method"));
        }

        if !target_s.starts_with('/')
            || target_s.len() > MAX_TARGET_LEN
            || target_s.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(ParseError::BadRequest("invalid request target"));
        }

        let version = match version_s {
            "HTTP/1.1" => HttpVersion::Http11,
            "HTTP/1.0" => HttpVersion::Http10,
            _ => return Err(ParseError::BadRequest("unsupported HTTP version")),
        };

        let (raw_path, query) = match target_s.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target_s, ""),
        };
        let path = percent_decode(raw_path, false)?;
        let query_params = parse_query_params(query)?;

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut total_hdr_bytes = req_line_bytes.len() + 2;
        let mut raw_header_count = 0usize;
        let mut content_length: Option<u64> = None;
        let mut seen_te = false;
        let mut seen_host = false;
        let mut expect_100_continue = false;
        let mut expect_invalid = false;

        loop {
            let remaining_budget = MAX_HEADER_BYTES.saturating_sub(total_hdr_bytes);
            if remaining_budget < 2 {
                return Err(ParseError::HeaderTooLarge);
            }
            let line_bytes = match self
                .read_crlf_line(
                    reader,
                    remaining_budget,
                    ParseError::HeaderTooLarge,
                    deadline,
                )
                .await?
            {
                Some(l) => l,
                None => return Err(ParseError::BadRequest("EOF before end of headers")),
            };

            total_hdr_bytes += line_bytes.len() + 2;
            if line_bytes.is_empty() {
                break;
            }
            if total_hdr_bytes > MAX_HEADER_BYTES {
                return Err(ParseError::HeaderTooLarge);
            }
            raw_header_count += 1;
            if raw_header_count > MAX_HEADERS {
                return Err(ParseError::HeaderTooLarge);
            }

            let (name_raw, val_raw) = parse_header_field(&line_bytes)?;
            let name = name_raw.to_ascii_lowercase();

            if name == "content-length" {
                let parsed = parse_content_length_list(&val_raw, content_length)?;
                content_length = Some(parsed);
                upsert_header(&mut headers, name, parsed.to_string(), false);
            } else if name == "transfer-encoding" {
                if seen_te || !val_raw.eq_ignore_ascii_case("chunked") {
                    return Err(ParseError::BadRequest("invalid Transfer-Encoding"));
                }
                seen_te = true;
                upsert_header(&mut headers, name, "chunked".to_string(), false);
            } else if name == "host" {
                if seen_host || !validate_host_header(&val_raw) {
                    return Err(ParseError::BadRequest("invalid or duplicate Host header"));
                }
                seen_host = true;
                upsert_header(&mut headers, name, val_raw, false);
            } else if name == "expect" {
                if val_raw.eq_ignore_ascii_case("100-continue") {
                    expect_100_continue = true;
                } else {
                    expect_invalid = true;
                }
                upsert_header(&mut headers, name, val_raw, true);
            } else {
                upsert_header(&mut headers, name, val_raw, true);
            }
        }

        if seen_te && content_length.is_some() {
            return Err(ParseError::BadRequest(
                "both Transfer-Encoding and Content-Length present",
            ));
        }

        let conn_hdr = headers
            .iter()
            .find(|(k, _)| k == "connection")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let wants_close = match version {
            HttpVersion::Http10 => !header_has_token(conn_hdr, "keep-alive"),
            HttpVersion::Http11 => header_has_token(conn_hdr, "close"),
        };

        Ok(HttpRequestHead {
            method: method_s.to_string(),
            raw_target: target_s.to_string(),
            path,
            query: query.to_string(),
            query_params,
            version,
            headers,
            content_length,
            chunked: seen_te,
            expect_100_continue,
            expect_invalid,
            wants_close,
        })
    }

    /// Parses an RFC 9112 HTTP/1.x response head.
    pub async fn parse_response_head<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        timeout: Duration,
    ) -> Result<HttpResponseHead, ParseError> {
        let deadline = Some(Instant::now() + timeout);
        let status_bytes = match self
            .read_crlf_line(
                reader,
                MAX_REQUEST_LINE_BYTES,
                ParseError::HeaderTooLarge,
                deadline,
            )
            .await?
        {
            Some(line) => line,
            None => return Err(ParseError::Eof),
        };

        let status_line = std::str::from_utf8(&status_bytes)
            .map_err(|_| ParseError::BadRequest("non-UTF8 status line"))?;
        let (ver_s, rest) = status_line
            .split_once(' ')
            .ok_or(ParseError::BadRequest("malformed status line"))?;
        let version = match ver_s {
            "HTTP/1.1" => HttpVersion::Http11,
            "HTTP/1.0" => HttpVersion::Http10,
            _ => return Err(ParseError::BadRequest("unsupported HTTP response version")),
        };
        let (code_s, reason_s) = match rest.split_once(' ') {
            Some((c, r)) => (c, r),
            None => (rest, ""),
        };
        if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError::BadRequest("invalid HTTP status code"));
        }
        let status: u16 = code_s
            .parse()
            .map_err(|_| ParseError::BadRequest("invalid HTTP status code"))?;

        let mut headers: Vec<(String, String)> = Vec::new();
        let mut total_hdr_bytes = status_bytes.len() + 2;
        let mut raw_header_count = 0usize;
        let mut content_length: Option<u64> = None;
        let mut seen_te = false;

        loop {
            let remaining_budget = MAX_HEADER_BYTES.saturating_sub(total_hdr_bytes);
            if remaining_budget < 2 {
                return Err(ParseError::HeaderTooLarge);
            }
            let line_bytes = match self
                .read_crlf_line(
                    reader,
                    remaining_budget,
                    ParseError::HeaderTooLarge,
                    deadline,
                )
                .await?
            {
                Some(l) => l,
                None => return Err(ParseError::BadRequest("EOF before end of response headers")),
            };
            total_hdr_bytes += line_bytes.len() + 2;
            if line_bytes.is_empty() {
                break;
            }
            raw_header_count += 1;
            if raw_header_count > MAX_HEADERS {
                return Err(ParseError::HeaderTooLarge);
            }

            let (name_raw, val_raw) = parse_header_field(&line_bytes)?;
            let name = name_raw.to_ascii_lowercase();
            if name == "content-length" {
                let parsed = parse_content_length_list(&val_raw, content_length)?;
                content_length = Some(parsed);
                upsert_header(&mut headers, name, parsed.to_string(), false);
            } else if name == "transfer-encoding" {
                if seen_te || !val_raw.eq_ignore_ascii_case("chunked") {
                    return Err(ParseError::BadRequest("invalid response Transfer-Encoding"));
                }
                seen_te = true;
                upsert_header(&mut headers, name, "chunked".to_string(), false);
            } else {
                upsert_header(&mut headers, name, val_raw, true);
            }
        }

        if seen_te && content_length.is_some() {
            return Err(ParseError::BadRequest(
                "response has both Transfer-Encoding and Content-Length",
            ));
        }

        let conn_hdr = headers
            .iter()
            .find(|(k, _)| k == "connection")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let wants_close = match version {
            HttpVersion::Http10 => !header_has_token(conn_hdr, "keep-alive"),
            HttpVersion::Http11 => header_has_token(conn_hdr, "close"),
        };

        Ok(HttpResponseHead {
            version,
            status,
            reason: reason_s.to_string(),
            headers,
            content_length,
            chunked: seen_te,
            wants_close,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    Empty,
    Fixed(u64),
    Chunked { chunk_remaining: u64, done: bool },
}

/// Streaming RFC 9112 body decoder supporting fixed Content-Length, chunked framing, and lazy 100-continue.
pub struct BodyReader {
    mode: BodyMode,
    expect_100_continue: bool,
    failed: bool,
}

impl BodyReader {
    pub fn for_request(head: &HttpRequestHead) -> Self {
        let mode = if head.chunked {
            BodyMode::Chunked {
                chunk_remaining: 0,
                done: false,
            }
        } else if let Some(cl) = head.content_length {
            if cl == 0 {
                BodyMode::Empty
            } else {
                BodyMode::Fixed(cl)
            }
        } else {
            BodyMode::Empty
        };
        Self {
            mode,
            expect_100_continue: head.expect_100_continue && !matches!(mode, BodyMode::Empty),
            failed: false,
        }
    }

    pub fn for_response(head: &HttpResponseHead, is_head_method: bool) -> Self {
        if is_head_method
            || (100..200).contains(&head.status)
            || head.status == 204
            || head.status == 304
        {
            return Self {
                mode: BodyMode::Empty,
                expect_100_continue: false,
                failed: false,
            };
        }
        let mode = if head.chunked {
            BodyMode::Chunked {
                chunk_remaining: 0,
                done: false,
            }
        } else if let Some(cl) = head.content_length {
            if cl == 0 {
                BodyMode::Empty
            } else {
                BodyMode::Fixed(cl)
            }
        } else {
            BodyMode::Empty
        };
        Self {
            mode,
            expect_100_continue: false,
            failed: false,
        }
    }

    pub fn is_complete(&self) -> bool {
        match self.mode {
            BodyMode::Empty => true,
            BodyMode::Fixed(rem) => rem == 0,
            BodyMode::Chunked { done, .. } => done,
        }
    }

    pub fn has_failed(&self) -> bool {
        self.failed
    }

    pub fn declared_length(&self) -> Option<u64> {
        match self.mode {
            BodyMode::Empty => Some(0),
            BodyMode::Fixed(rem) => Some(rem),
            BodyMode::Chunked { .. } => None,
        }
    }

    pub async fn next_chunk<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        conn_buf: &mut ConnBuffer,
        stream: &mut S,
        deadline: Option<Instant>,
    ) -> Result<Option<Bytes>, ParseError> {
        if self.expect_100_continue {
            self.expect_100_continue = false;
            if let Err(err) = write_continue(stream, deadline).await {
                self.failed = true;
                return Err(err);
            }
        }

        let res = self.next_chunk_inner(conn_buf, stream, deadline).await;
        if res.is_err() {
            self.failed = true;
        }
        res
    }

    async fn next_chunk_inner<R: AsyncRead + Unpin>(
        &mut self,
        conn_buf: &mut ConnBuffer,
        reader: &mut R,
        deadline: Option<Instant>,
    ) -> Result<Option<Bytes>, ParseError> {
        match self.mode {
            BodyMode::Empty => Ok(None),
            BodyMode::Fixed(0) => Ok(None),
            BodyMode::Fixed(rem) => {
                let want = usize::try_from(rem).unwrap_or(STREAM_CHUNK_SIZE).min(STREAM_CHUNK_SIZE);
                let data = conn_buf.read_up_to(reader, want, deadline).await?;
                self.mode = BodyMode::Fixed(rem - data.len() as u64);
                Ok(Some(data))
            }
            BodyMode::Chunked { done: true, .. } => Ok(None),
            BodyMode::Chunked {
                mut chunk_remaining,
                done: false,
            } => {
                if chunk_remaining == 0 {
                    let line = match conn_buf
                        .read_crlf_line(
                            reader,
                            MAX_CHUNK_LINE_BYTES,
                            ParseError::BadRequest("chunk size line too long"),
                            deadline,
                        )
                        .await?
                    {
                        Some(l) => l,
                        None => return Err(ParseError::BadRequest("unexpected EOF in chunk header")),
                    };
                    let size = parse_chunk_size_line(&line)?;
                    if size == 0 {
                        let mut trailer_total = 0usize;
                        loop {
                            let rem_budget = MAX_TRAILER_BYTES.saturating_sub(trailer_total);
                            if rem_budget < 2 {
                                return Err(ParseError::BadRequest("chunk trailers too large"));
                            }
                            let tline = match conn_buf
                                .read_crlf_line(
                                    reader,
                                    rem_budget,
                                    ParseError::BadRequest("chunk trailer line too long"),
                                    deadline,
                                )
                                .await?
                            {
                                Some(l) => l,
                                None => {
                                    return Err(ParseError::BadRequest("EOF in chunk trailers"))
                                }
                            };
                            trailer_total += tline.len() + 2;
                            if tline.is_empty() {
                                break;
                            }
                            let _ = parse_header_field(&tline)?;
                        }
                        self.mode = BodyMode::Chunked {
                            chunk_remaining: 0,
                            done: true,
                        };
                        return Ok(None);
                    }
                    chunk_remaining = size;
                }

                let want = usize::try_from(chunk_remaining)
                    .unwrap_or(STREAM_CHUNK_SIZE)
                    .min(STREAM_CHUNK_SIZE);
                let data = conn_buf.read_up_to(reader, want, deadline).await?;
                chunk_remaining -= data.len() as u64;
                if chunk_remaining == 0 {
                    let crlf = conn_buf.read_exact_bytes(reader, 2, deadline).await?;
                    if crlf.as_ref() != b"\r\n" {
                        return Err(ParseError::BadRequest("missing CRLF after chunk payload"));
                    }
                }
                self.mode = BodyMode::Chunked {
                    chunk_remaining,
                    done: false,
                };
                Ok(Some(data))
            }
        }
    }

    /// Reads the entire body into memory up to `max_bytes`, returning `PayloadTooLarge` on overflow.
    pub async fn read_all_bounded<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        conn_buf: &mut ConnBuffer,
        stream: &mut S,
        max_bytes: usize,
        deadline: Option<Instant>,
    ) -> Result<Bytes, ParseError> {
        if let Some(decl) = self.declared_length() {
            if decl > max_bytes as u64 {
                self.failed = true;
                return Err(ParseError::PayloadTooLarge);
            }
            if decl == 0 {
                return Ok(Bytes::new());
            }
        }
        let mut out = BytesMut::new();
        while let Some(chunk) = self.next_chunk(conn_buf, stream, deadline).await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                self.failed = true;
                return Err(ParseError::PayloadTooLarge);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }
}

async fn write_continue<W: AsyncWrite + Unpin>(
    writer: &mut W,
    deadline: Option<Instant>,
) -> Result<(), ParseError> {
    let payload = b"HTTP/1.1 100 Continue\r\n\r\n";
    match deadline {
        Some(dl) => match tokio::time::timeout_at(dl, writer.write_all(payload)).await {
            Ok(res) => res?,
            Err(_) => return Err(ParseError::Timeout),
        },
        None => writer.write_all(payload).await?,
    }
    writer.flush().await?;
    Ok(())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_header_field(line: &[u8]) -> Result<(String, String), ParseError> {
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(ParseError::BadRequest("header missing colon"))?;
    if colon == 0 {
        return Err(ParseError::BadRequest("empty header name"));
    }
    let name_bytes = &line[..colon];
    if !name_bytes.iter().all(|&b| is_tchar(b)) {
        return Err(ParseError::BadRequest("invalid token in header name"));
    }
    let val_bytes = &line[colon + 1..];
    if val_bytes.iter().any(|&b| is_bad_ctl(b)) {
        return Err(ParseError::BadRequest("control character in header value"));
    }
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| ParseError::BadRequest("non-UTF8 header name"))?
        .to_string();
    let val = std::str::from_utf8(val_bytes)
        .map_err(|_| ParseError::BadRequest("non-UTF8 header value"))?;
    Ok((name, trim_ows(val).to_string()))
}

fn parse_content_length_list(val: &str, existing: Option<u64>) -> Result<u64, ParseError> {
    let mut current = existing;
    for part in val.split(',') {
        let p = trim_ows(part);
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError::BadRequest("invalid Content-Length"));
        }
        let parsed: u64 = p
            .parse()
            .map_err(|_| ParseError::BadRequest("Content-Length overflow"))?;
        if let Some(prev) = current {
            if prev != parsed {
                return Err(ParseError::BadRequest("conflicting Content-Length values"));
            }
        }
        current = Some(parsed);
    }
    current.ok_or(ParseError::BadRequest("empty Content-Length"))
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, ParseError> {
    let semi = line.iter().position(|&b| b == b';');
    let mut size_part = match semi {
        Some(idx) => &line[..idx],
        None => line,
    };
    while let Some(&last) = size_part.last() {
        if last == b' ' || last == b'\t' {
            size_part = &size_part[..size_part.len() - 1];
        } else {
            break;
        }
    }
    if size_part.is_empty() {
        return Err(ParseError::BadRequest("empty chunk size"));
    }
    let mut size = 0u64;
    for &b in size_part {
        let d = hex_val(b).ok_or(ParseError::BadRequest("non-hex digit in chunk size"))?;
        size = size
            .checked_mul(16)
            .and_then(|v| v.checked_add(u64::from(d)))
            .ok_or(ParseError::BadRequest("chunk size overflow"))?;
    }

    if let Some(idx) = semi {
        let ext = &line[idx + 1..];
        let mut in_quotes = false;
        let mut escaped = false;
        for &b in ext {
            if b == 0 || b == b'\r' || b == b'\n' || is_bad_ctl(b) {
                return Err(ParseError::BadRequest("invalid char in chunk extension"));
            }
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            }
        }
        if in_quotes {
            return Err(ParseError::BadRequest("unterminated quote in chunk extension"));
        }
    }

    Ok(size)
}

fn upsert_header(
    headers: &mut Vec<(String, String)>,
    name: String,
    value: String,
    combine: bool,
) {
    if let Some((_, existing)) = headers.iter_mut().find(|(k, _)| k == &name) {
        if combine {
            existing.push_str(if name == "cookie" { "; " } else { ", " });
            existing.push_str(&value);
        } else {
            *existing = value;
        }
    } else {
        headers.push((name, value));
    }
}

pub fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| trim_ows(part).eq_ignore_ascii_case(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    async fn parse_raw(raw: &[u8]) -> Result<HttpRequestHead, ParseError> {
        let (mut client, mut server) = tokio::io::duplex(128 * 1024);
        let data = raw.to_vec();
        tokio::spawn(async move {
            let _ = client.write_all(&data).await;
            let _ = client.shutdown().await;
        });
        let mut buf = ConnBuffer::new();
        buf.parse_request_head(&mut server, Duration::from_secs(2), Duration::from_secs(2))
            .await
    }

    #[tokio::test]
    async fn parser_accepts_valid_requests_and_identical_cl() {
        let head = parse_raw(
            b"POST /api/query?k=hello%20world+1 HTTP/1.1\r\nHost: 127.0.0.1:21120\r\nContent-Length: 5\r\nContent-Length: 5\r\nCookie: a=1; c=tok_99\r\n\r\nhello",
        )
        .await
        .unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(head.path, "/api/query");
        assert_eq!(head.query_param("k"), Some("hello world 1"));
        assert_eq!(head.cookie("c").as_deref(), Some("tok_99"));
        assert_eq!(head.content_length, Some(5));
        assert!(!head.chunked);
    }

    #[tokio::test]
    async fn parser_rejects_smuggling_and_malformed_requests() {
        let cases: &[(&[u8], u16)] = &[
            (b"BADREQUESTLINE\r\n\r\n", 400),
            (b"GET / HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n", 400),
            (b"AAAAAAAAAAAAAAAAAAAA / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\nHost: 127.0.0.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: 127.0.0.1\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nNoColon\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nSpace Name: 1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nX(Bad): 1\r\n\r\n", 400),
            (b"GET /api/ping\x00 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Ctl: a\x01b\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Del: a\x7fb\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\nHost: bad/host\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 3\r\nContent-Length: 9\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\n\r\n", 400),
            (b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999999999999999999\r\n\r\n", 400),
            (b"GET /%00index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 400),
        ];

        for (raw, expected) in cases {
            let err = parse_raw(raw).await.expect_err("expected parse error");
            assert_eq!(
                err.status_code(),
                Some(*expected),
                "unexpected status for {:?}: {:?}",
                String::from_utf8_lossy(raw),
                err
            );
        }
    }

    #[tokio::test]
    async fn parser_rejects_oversized_and_too_many_headers_with_431() {
        let huge = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Huge: {}\r\n\r\n",
            "A".repeat(70_000)
        );
        let err = parse_raw(huge.as_bytes()).await.unwrap_err();
        assert_eq!(err.status_code(), Some(431));

        let mut many = String::from("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        for i in 0..65 {
            many.push_str(&format!("X-H-{i}: v\r\n"));
        }
        many.push_str("\r\n");
        let err2 = parse_raw(many.as_bytes()).await.unwrap_err();
        assert_eq!(err2.status_code(), Some(431));
    }

    #[tokio::test]
    async fn chunked_decoder_handles_extensions_trailers_and_errors() {
        let raw = b"POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=\"val\"\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: deadbeef\r\n\r\n";
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = client.write_all(raw).await;
            let _ = client.shutdown().await;
        });
        let mut buf = ConnBuffer::new();
        let head = buf
            .parse_request_head(&mut server, Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap();
        let mut reader = BodyReader::for_request(&head);
        let body = reader
            .read_all_bounded(&mut buf, &mut server, 1024, Some(Instant::now() + Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"hello world");
        assert!(reader.is_complete());

        // Bad chunk framing cases.
        for bad in [
            &b"zzzz\r\n"[..],
            &b"3xyz\r\nabc\r\n0\r\n\r\n"[..],
            &b"3\r\nabcXX0\r\n\r\n"[..],
            &b"3;a=\"unclosed\r\nabc\r\n0\r\n\r\n"[..],
            &b"fffffffffffffffff\r\n"[..],
        ] {
            let mut req = b"POST /u HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
            req.extend_from_slice(bad);
            let (mut c, mut s) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = c.write_all(&req).await;
                let _ = c.shutdown().await;
            });
            let mut b = ConnBuffer::new();
            let h = b
                .parse_request_head(&mut s, Duration::from_secs(2), Duration::from_secs(2))
                .await
                .unwrap();
            let mut r = BodyReader::for_request(&h);
            let err = r
                .read_all_bounded(&mut b, &mut s, 1024, Some(Instant::now() + Duration::from_secs(2)))
                .await
                .unwrap_err();
            assert_eq!(err.status_code(), Some(400));
        }
    }

    #[test]
    fn const_time_eq_semantics() {
        assert!(const_time_eq(b"secret123", b"secret123"));
        assert!(!const_time_eq(b"secret123", b"secret124"));
        assert!(!const_time_eq(b"secret", b"secret123"));
        assert!(!const_time_eq(b"", b""));
        let mut padded = b"abc".to_vec();
        padded.extend_from_slice(&[0u8; 256]);
        assert!(!const_time_eq(b"abc", &padded));
        assert!(!const_time_eq(&padded, b"abc"));
    }
}
