use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_MSECTIONS: usize = 8;
pub const MAX_CANDIDATES: usize = 16;
pub const SCTP_MAX_MSG_SIZE: u32 = 262_144;
pub const DEFAULT_MAX_MSG_SIZE: u32 = 65_536;
pub const DEFAULT_SCTP_PORT: u16 = 5000;

pub const EXT_PLAYOUT_DELAY_URI: &str =
    "http://www.webrtc.org/experiments/rtp-hdrext/playout-delay";
pub const EXT_TWCC_URI: &str =
    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SdpError {
    #[error("invalid or empty SDP input")]
    InvalidInput,
    #[error("missing required video m-section, ICE credentials, or DTLS fingerprint")]
    MissingRequiredFields,
    #[error("ICE credential length invalid (must be 1..=256 bytes)")]
    InvalidIceCredentials,
    #[error("no supported video codec (H.264 packetization-mode=1 or H.265) found")]
    UnsupportedCodec,
    #[error("at least one local host IP address is required")]
    MissingHostIp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    H264,
    H265,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DtlsSetup {
    Actpass,
    Active,
    Passive,
}

impl DtlsSetup {
    pub fn as_str(self) -> &'static str {
        match self {
            DtlsSetup::Actpass => "actpass",
            DtlsSetup::Active => "active",
            DtlsSetup::Passive => "passive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaDirection {
    SendRecv,
    RecvOnly,
    SendOnly,
    Inactive,
}

impl MediaDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaDirection::SendRecv => "sendrecv",
            MediaDirection::RecvOnly => "recvonly",
            MediaDirection::SendOnly => "sendonly",
            MediaDirection::Inactive => "inactive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpCandidate {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdpMSection {
    pub kind: String,
    pub proto: String,
    pub first_fmt: String,
    pub mid: String,
    pub port: u16,
    pub bundle_only: bool,
    pub direction: MediaDirection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSdpOffer {
    pub has_video: bool,
    pub video_mline_idx: Option<usize>,
    pub video_mid: String,
    pub video_codec: VideoCodec,
    pub video_pt: u8,
    pub rtx_pt: u8,
    pub video_fmtp: String,
    pub h264_pt: u8,
    pub h264_packetization_mode: i32,
    pub h264_profile_level_id: String,
    pub rtcp_mux: bool,
    pub fb_nack: bool,
    pub fb_nack_pli: bool,
    pub fb_ccm_fir: bool,
    pub fb_transport_cc: bool,
    pub playout_delay_ext_id: u8,
    pub twcc_ext_id: u8,
    pub video_ssrc: u32,
    pub rtx_ssrc: u32,

    pub has_audio: bool,
    pub audio_mline_idx: Option<usize>,
    pub audio_mid: String,
    pub audio_pt: u8,
    pub audio_fmtp: String,
    pub audio_stereo: bool,
    pub audio_ssrc: u32,

    pub has_application: bool,
    pub app_mline_idx: Option<usize>,
    pub app_mid: String,
    pub sctp_port: u16,
    pub max_message_size: u32,

    pub remote_ufrag: String,
    pub remote_pwd: String,
    pub remote_fingerprint: String,
    pub remote_setup: DtlsSetup,

    pub bundle_mids: Vec<String>,
    pub msections: Vec<SdpMSection>,
    pub candidates: Vec<SdpCandidate>,
}

/// Parameters for generating an SDP answer (host/answerer role).
#[derive(Debug, Clone)]
pub struct SdpAnswerParams<'a> {
    pub offer: &'a ParsedSdpOffer,
    pub local_ufrag: &'a str,
    pub local_pwd: &'a str,
    pub local_fingerprint: &'a str,
    pub local_is_dtls_server: bool,
    pub video_ssrc: u32,
    pub rtx_ssrc: u32,
    pub audio_ssrc: u32,
    pub accept_audio: bool,
    pub accept_application: bool,
    pub sdp_version: u32,
    pub local_port: u16,
    pub host_ips: &'a [&'a str],
}

/// Parameters for building a standard WebRTC BUNDLE SDP offer (native RustDesk client/offerer role).
#[derive(Debug, Clone)]
pub struct SdpOfferParams<'a> {
    pub local_ufrag: &'a str,
    pub local_pwd: &'a str,
    pub local_fingerprint: &'a str,
    pub setup: DtlsSetup,
    pub local_port: u16,
    pub host_ips: &'a [&'a str],
    pub offer_h265: bool,
    pub offer_audio: bool,
    pub audio_direction: MediaDirection,
    pub offer_application: bool,
    pub sctp_port: u16,
    pub max_message_size: u32,
    pub sdp_version: u32,
}

impl<'a> SdpOfferParams<'a> {
    pub fn default_client(
        local_ufrag: &'a str,
        local_pwd: &'a str,
        local_fingerprint: &'a str,
        local_port: u16,
        host_ips: &'a [&'a str],
    ) -> Self {
        Self {
            local_ufrag,
            local_pwd,
            local_fingerprint,
            setup: DtlsSetup::Actpass,
            local_port,
            host_ips,
            offer_h265: true,
            offer_audio: true,
            audio_direction: MediaDirection::RecvOnly,
            offer_application: true,
            sctp_port: DEFAULT_SCTP_PORT,
            max_message_size: SCTP_MAX_MSG_SIZE,
            sdp_version: 2,
        }
    }
}

#[derive(Default, Clone)]
struct PtEntry {
    is_h264: bool,
    is_h265: bool,
    is_rtx: bool,
    pt: u8,
    rtx_apt: i32,
    packetization_mode: i32,
    h265_profile_id: i32,
    h265_level_id: i32,
    h265_max_recv_level_id: i32,
    profile_level_id: String,
    raw_fmtp: String,
    fb_nack: bool,
    fb_nack_pli: bool,
    fb_ccm_fir: bool,
    fb_transport_cc: bool,
}

fn score_h264_entry(e: &PtEntry) -> i32 {
    let mut score = 0;
    if e.packetization_mode == 1 {
        score += 1000;
    }
    let plid = e.profile_level_id.as_str();
    if plid.len() >= 4
        && (plid[..4].eq_ignore_ascii_case("6400") || plid[..4].eq_ignore_ascii_case("640c"))
    {
        score += 500;
    } else if plid.len() >= 4
        && (plid[..4].eq_ignore_ascii_case("4d00") || plid[..4].eq_ignore_ascii_case("4d40"))
    {
        score += 300;
    } else if plid.len() >= 4 && plid[..4].eq_ignore_ascii_case("42e0") {
        score += 200;
    } else if !plid.is_empty() {
        score += 100;
    }
    if plid.len() == 6 {
        if let Ok(level) = u8::from_str_radix(&plid[4..6], 16) {
            score += level as i32;
        }
    }
    score
}

fn score_h265_entry(e: &PtEntry) -> i32 {
    let mut score = 100;
    if e.h265_profile_id == 1 {
        score += 500;
    } else if e.h265_profile_id == 0 {
        score += 200;
    }
    let level = if e.h265_max_recv_level_id > 0 {
        e.h265_max_recv_level_id
    } else {
        e.h265_level_id
    };
    if level > 0 {
        score += level;
    }
    score
}

fn parse_positive_u8(s: &str) -> i32 {
    let trimmed = s.trim_end();
    if trimmed.is_empty() {
        return 0;
    }
    let mut val: u32 = 0;
    for b in trimmed.bytes() {
        if !b.is_ascii_digit() {
            return 0;
        }
        val = val * 10 + (b - b'0') as u32;
        if val > 255 {
            return 0;
        }
    }
    val as i32
}

fn parse_c_atoi_prefix(s: &str) -> i32 {
    let s = s.trim_start();
    let mut sign = 1i32;
    let mut bytes = s.bytes().peekable();
    if let Some(&b) = bytes.peek() {
        if b == b'-' {
            sign = -1;
            bytes.next();
        } else if b == b'+' {
            bytes.next();
        }
    }
    let mut val: i32 = 0;
    for b in bytes {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.saturating_mul(10).saturating_add((b - b'0') as i32);
    }
    val.saturating_mul(sign)
}

fn parse_fmtp_params(params: &str, entry: &mut PtEntry) {
    entry.raw_fmtp = params.to_string();
    for raw_tok in params.split(';') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("packetization-mode") {
                entry.packetization_mode = parse_c_atoi_prefix(v);
            } else if k.eq_ignore_ascii_case("profile-level-id") {
                entry.profile_level_id = v.trim().to_ascii_lowercase();
            } else if k.eq_ignore_ascii_case("apt") {
                let apt = parse_c_atoi_prefix(v);
                if (0..=127).contains(&apt) {
                    entry.rtx_apt = apt;
                }
            } else if k.eq_ignore_ascii_case("profile-id") {
                entry.h265_profile_id = parse_c_atoi_prefix(v);
            } else if k.eq_ignore_ascii_case("level-id") {
                let lvl = parse_positive_u8(v);
                if lvl > 0 {
                    entry.h265_level_id = lvl;
                }
            } else if k.eq_ignore_ascii_case("max-recv-level-id") {
                let lvl = parse_positive_u8(v);
                if lvl > 0 {
                    entry.h265_max_recv_level_id = lvl;
                }
            }
        }
    }
}

fn parse_rtcp_fb(fb: &str, entry: &mut PtEntry) {
    let fb = fb.trim_start_matches([' ', '\t']);
    if fb.eq_ignore_ascii_case("nack") {
        entry.fb_nack = true;
    } else if fb.eq_ignore_ascii_case("nack pli") {
        entry.fb_nack_pli = true;
    } else if fb.eq_ignore_ascii_case("ccm fir") {
        entry.fb_ccm_fir = true;
    } else if fb.eq_ignore_ascii_case("transport-cc") {
        entry.fb_transport_cc = true;
    }
}

fn parse_direction_attr(line: &str) -> Option<MediaDirection> {
    match line {
        "a=sendrecv" => Some(MediaDirection::SendRecv),
        "a=recvonly" => Some(MediaDirection::RecvOnly),
        "a=sendonly" => Some(MediaDirection::SendOnly),
        "a=inactive" => Some(MediaDirection::Inactive),
        _ => None,
    }
}

fn parse_candidate_line(val: &str, out: &mut Vec<SdpCandidate>) {
    if out.len() >= MAX_CANDIDATES {
        return;
    }
    let parts: Vec<&str> = val.split_whitespace().collect();
    if parts.len() < 8 {
        return;
    }
    let component: u32 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    let transport = parts[2];
    let ip = parts[4];
    let port: u32 = match parts[5].parse() {
        Ok(v) => v,
        Err(_) => return,
    };
    if component != 1 || !transport.eq_ignore_ascii_case("udp") || port == 0 || port > 65535 {
        return;
    }
    if ip.parse::<IpAddr>().is_err() {
        return;
    }
    let port = port as u16;
    if out.iter().any(|c| c.port == port && c.ip == ip) {
        return;
    }
    out.push(SdpCandidate {
        ip: ip.to_string(),
        port,
    });
}

fn sanitize_h265_fmtp(src: &str) -> String {
    let mut parts = Vec::new();
    for raw_tok in src.split(';') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.len() >= 19 && tok[..19].eq_ignore_ascii_case("sprop-max-don-diff=") {
            parts.push("sprop-max-don-diff=0");
        } else {
            parts.push(tok);
        }
    }
    parts.join(";")
}

fn parse_mline(line: &str) -> Option<(String, u16, String, String)> {
    let rest = line.strip_prefix("m=")?;
    let mut parts = rest.split_whitespace();
    let kind = parts.next()?;
    let port: u32 = parts.next()?.parse().ok()?;
    let proto = parts.next()?;
    let first_fmt = parts.next()?;
    let clamped_port = if port > 65535 { 65535 } else { port as u16 };
    Some((
        kind.to_string(),
        clamped_port,
        proto.to_string(),
        first_fmt.to_string(),
    ))
}

fn parse_sdp_internal(
    sdp: &str,
    preferred_codec: Option<&str>,
    is_answer: bool,
) -> Result<ParsedSdpOffer, SdpError> {
    if sdp.is_empty() {
        return Err(SdpError::InvalidInput);
    }

    let mut bundle_mids: Vec<String> = Vec::new();
    let mut msections: Vec<SdpMSection> = Vec::new();
    let mut session_dir = MediaDirection::SendRecv;
    let mut cur_msection_idx: Option<usize> = None;

    // Pass 1: collect BUNDLE group mids, session direction, and m-section metadata
    for raw_line in sdp.split('\n') {
        let line = raw_line.trim_end_matches(['\r', ' ', '\t']);
        if line.starts_with("m=") {
            if msections.len() < MAX_MSECTIONS {
                if let Some((kind, port, proto, first_fmt)) = parse_mline(line) {
                    msections.push(SdpMSection {
                        kind,
                        proto,
                        first_fmt,
                        mid: String::new(),
                        port,
                        bundle_only: false,
                        direction: session_dir,
                    });
                    cur_msection_idx = Some(msections.len() - 1);
                } else {
                    cur_msection_idx = None;
                }
            } else {
                cur_msection_idx = None;
            }
        } else if let Some(idx) = cur_msection_idx {
            let ms = &mut msections[idx];
            if let Some(mid) = line.strip_prefix("a=mid:") {
                ms.mid = mid.to_string();
            } else if line == "a=bundle-only" {
                ms.bundle_only = true;
            } else if let Some(d) = parse_direction_attr(line) {
                ms.direction = d;
            }
        } else if let Some(bval) = line.strip_prefix("a=group:BUNDLE ") {
            for tok in bval.split_whitespace() {
                if bundle_mids.len() < MAX_MSECTIONS {
                    bundle_mids.push(tok.to_string());
                }
            }
        } else if let Some(d) = parse_direction_attr(line) {
            session_dir = d;
        }
    }

    let mut video_mline_idx: Option<usize> = None;
    let mut audio_mline_idx: Option<usize> = None;
    let mut app_mline_idx: Option<usize> = None;
    let mut video_mid = String::new();
    let mut audio_mid = String::new();
    let mut app_mid = String::new();
    let mut has_video = false;
    let mut has_application = false;
    let mut sctp_port: u16 = 0;
    let mut max_message_size: u32 = 0;

    for (i, ms) in msections.iter().enumerate() {
        let in_bundle = !ms.mid.is_empty() && bundle_mids.iter().any(|m| m == &ms.mid);
        let is_active = ms.port > 0 || (ms.bundle_only && in_bundle);
        if !is_active {
            continue;
        }
        if ms.kind == "video" && video_mline_idx.is_none() {
            video_mline_idx = Some(i);
            has_video = true;
            video_mid = ms.mid.clone();
        } else if ms.kind == "audio" && audio_mline_idx.is_none() {
            audio_mline_idx = Some(i);
            audio_mid = ms.mid.clone();
        } else if ms.kind == "application"
            && app_mline_idx.is_none()
            && ms.proto.eq_ignore_ascii_case("UDP/DTLS/SCTP")
            && ms.first_fmt.eq_ignore_ascii_case("webrtc-datachannel")
        {
            app_mline_idx = Some(i);
            has_application = true;
            sctp_port = DEFAULT_SCTP_PORT;
            max_message_size = DEFAULT_MAX_MSG_SIZE;
            app_mid = ms.mid.clone();
        }
    }

    let mut pt_table: Vec<PtEntry> = vec![
        PtEntry {
            rtx_apt: -1,
            ..PtEntry::default()
        };
        128
    ];
    let mut wildcard_fb = PtEntry::default();
    let mut audio_opus_pt: Option<u8> = None;
    let mut audio_fmtp_table: Vec<String> = vec![String::new(); 128];

    let mut remote_ufrag = String::new();
    let mut remote_pwd = String::new();
    let mut remote_fingerprint = String::new();
    let mut remote_setup = DtlsSetup::Actpass;
    let mut rtcp_mux = false;
    let mut playout_delay_ext_id: u8 = 0;
    let mut twcc_ext_id: u8 = 0;
    let mut video_ssrc: u32 = 0;
    let mut rtx_ssrc: u32 = 0;
    let mut audio_ssrc: u32 = 0;
    let mut candidates: Vec<SdpCandidate> = Vec::new();

    // Pass 2: parse session/transport and selected m-section attributes
    let mut m_cursor: usize = 0;
    cur_msection_idx = None;
    let mut in_video = false;
    let mut in_audio = false;
    let mut in_app = false;

    for raw_line in sdp.split('\n') {
        let line = raw_line.trim_end_matches(['\r', ' ', '\t']);
        if line.starts_with("m=") {
            if m_cursor < msections.len() && parse_mline(line).is_some() {
                let idx = m_cursor;
                m_cursor += 1;
                cur_msection_idx = Some(idx);
                in_video = video_mline_idx == Some(idx);
                in_audio = audio_mline_idx == Some(idx);
                in_app = app_mline_idx == Some(idx);
            } else {
                cur_msection_idx = None;
                in_video = false;
                in_audio = false;
                in_app = false;
            }
        } else if let Some(val) = line.strip_prefix("a=ice-ufrag:") {
            if remote_ufrag.is_empty() || in_video {
                if val.is_empty() || val.len() > 256 {
                    return Err(SdpError::InvalidIceCredentials);
                }
                remote_ufrag = val.to_string();
            }
        } else if let Some(val) = line.strip_prefix("a=ice-pwd:") {
            if remote_pwd.is_empty() || in_video {
                if val.is_empty() || val.len() > 256 {
                    return Err(SdpError::InvalidIceCredentials);
                }
                remote_pwd = val.to_string();
            }
        } else if line.len() > 22 && line[..22].eq_ignore_ascii_case("a=fingerprint:sha-256 ") {
            if remote_fingerprint.is_empty() || in_video {
                remote_fingerprint = line[22..].to_ascii_uppercase();
            }
        } else if let Some(val) = line.strip_prefix("a=setup:") {
            if cur_msection_idx.is_none() || in_video {
                if val.eq_ignore_ascii_case("active") {
                    remote_setup = DtlsSetup::Active;
                } else if val.eq_ignore_ascii_case("passive") {
                    remote_setup = DtlsSetup::Passive;
                } else {
                    remote_setup = DtlsSetup::Actpass;
                }
            }
        } else if let Some(val) = line.strip_prefix("a=candidate:") {
            parse_candidate_line(val, &mut candidates);
        } else if in_audio {
            if let Some(val) = line.strip_prefix("a=rtpmap:") {
                let mut parts = val.split_whitespace();
                if let (Some(pt_s), Some(codec_clock)) = (parts.next(), parts.next()) {
                    if let Ok(pt) = pt_s.parse::<u32>() {
                        if pt <= 127
                            && codec_clock.eq_ignore_ascii_case("opus/48000/2")
                            && audio_opus_pt.is_none()
                        {
                            audio_opus_pt = Some(pt as u8);
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=fmtp:") {
                if let Some((pt_s, params)) = val.split_once(' ') {
                    if let Ok(pt) = pt_s.parse::<u32>() {
                        if pt <= 127 {
                            audio_fmtp_table[pt as usize] = params.to_string();
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=ssrc:") {
                if audio_ssrc == 0 {
                    if let Some(ssrc_s) = val.split_whitespace().next() {
                        if let Ok(s) = ssrc_s.parse::<u32>() {
                            audio_ssrc = s;
                        }
                    }
                }
            }
        } else if in_app {
            if let Some(val) = line.strip_prefix("a=sctp-port:") {
                if let Ok(sp) = val.parse::<u32>() {
                    if sp > 0 && sp <= 65535 {
                        sctp_port = sp as u16;
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=max-message-size:") {
                if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                    let mms = val.parse::<u64>().unwrap_or(u64::MAX);
                    max_message_size = if mms == 0 || mms > SCTP_MAX_MSG_SIZE as u64 {
                        SCTP_MAX_MSG_SIZE
                    } else {
                        mms as u32
                    };
                }
            }
        } else if in_video {
            if line == "a=rtcp-mux" {
                rtcp_mux = true;
            } else if let Some(val) = line.strip_prefix("a=extmap:") {
                let mut parts = val.split_whitespace();
                if let (Some(id_tok), Some(uri)) = (parts.next(), parts.next()) {
                    let id_part = id_tok.split('/').next().unwrap_or("");
                    if !id_part.is_empty() && id_part.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(parsed_id) = id_part.parse::<u32>() {
                            if (1..=14).contains(&parsed_id) {
                                if uri == EXT_PLAYOUT_DELAY_URI {
                                    playout_delay_ext_id = parsed_id as u8;
                                } else if uri == EXT_TWCC_URI {
                                    twcc_ext_id = parsed_id as u8;
                                }
                            }
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=rtpmap:") {
                let mut parts = val.split_whitespace();
                if let (Some(pt_s), Some(codec_clock)) = (parts.next(), parts.next()) {
                    if let Ok(pt) = pt_s.parse::<u32>() {
                        if pt <= 127 {
                            let entry = &mut pt_table[pt as usize];
                            if codec_clock.eq_ignore_ascii_case("H264/90000") {
                                entry.is_h264 = true;
                                entry.pt = pt as u8;
                            } else if codec_clock.eq_ignore_ascii_case("H265/90000")
                                || codec_clock.eq_ignore_ascii_case("HEVC/90000")
                            {
                                entry.is_h265 = true;
                                entry.pt = pt as u8;
                            } else if codec_clock.eq_ignore_ascii_case("rtx/90000") {
                                entry.is_rtx = true;
                                entry.pt = pt as u8;
                            }
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=fmtp:") {
                if let Some((pt_s, params)) = val.split_once(' ') {
                    if let Ok(pt) = pt_s.parse::<u32>() {
                        if pt <= 127 {
                            let entry = &mut pt_table[pt as usize];
                            entry.pt = pt as u8;
                            parse_fmtp_params(params, entry);
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=rtcp-fb:") {
                if let Some((pt_s, fb)) = val.split_once(' ') {
                    if pt_s == "*" {
                        parse_rtcp_fb(fb, &mut wildcard_fb);
                    } else if let Ok(pt) = pt_s.parse::<u32>() {
                        if pt <= 127 {
                            let entry = &mut pt_table[pt as usize];
                            entry.pt = pt as u8;
                            parse_rtcp_fb(fb, entry);
                        }
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=ssrc-group:FID ") {
                let mut parts = val.split_whitespace();
                if let (Some(v_s), Some(r_s)) = (parts.next(), parts.next()) {
                    if let (Ok(v), Ok(r)) = (v_s.parse::<u32>(), r_s.parse::<u32>()) {
                        video_ssrc = v;
                        rtx_ssrc = r;
                    }
                }
            } else if let Some(val) = line.strip_prefix("a=ssrc:") {
                if video_ssrc == 0 {
                    if let Some(ssrc_s) = val.split_whitespace().next() {
                        if let Ok(s) = ssrc_s.parse::<u32>() {
                            video_ssrc = s;
                        }
                    }
                }
            }
        }
    }

    if !has_video || remote_ufrag.is_empty() || remote_pwd.is_empty() || remote_fingerprint.is_empty()
    {
        return Err(SdpError::MissingRequiredFields);
    }

    // Score H.264 (packetization-mode=1) and H.265 candidates
    let mut best_h264: Option<(usize, i32)> = None;
    let mut best_h265: Option<(usize, i32)> = None;
    for (pt, entry) in pt_table.iter().enumerate() {
        if entry.is_h264 && entry.packetization_mode == 1 {
            let s = score_h264_entry(entry);
            if best_h264.is_none_or(|(_, best)| s > best) {
                best_h264 = Some((pt, s));
            }
        }
        if entry.is_h265 {
            let s = score_h265_entry(entry);
            if best_h265.is_none_or(|(_, best)| s > best) {
                best_h265 = Some((pt, s));
            }
        }
    }

    let want_h265 = preferred_codec
        .map(|c| c.eq_ignore_ascii_case("H265") || c.eq_ignore_ascii_case("HEVC"))
        .unwrap_or(false);

    let (chosen_pt, video_codec) = if want_h265 && best_h265.is_some() {
        (best_h265.map(|(p, _)| p).unwrap_or(0), VideoCodec::H265)
    } else if let Some((p, _)) = best_h264 {
        (p, VideoCodec::H264)
    } else if let Some((p, _)) = best_h265 {
        (p, VideoCodec::H265)
    } else {
        return Err(SdpError::UnsupportedCodec);
    };

    let sel = &pt_table[chosen_pt];
    let video_pt = sel.pt;
    let fb_nack = sel.fb_nack || wildcard_fb.fb_nack;
    let fb_nack_pli = sel.fb_nack_pli || wildcard_fb.fb_nack_pli;
    let fb_ccm_fir = sel.fb_ccm_fir || wildcard_fb.fb_ccm_fir;
    let fb_transport_cc = sel.fb_transport_cc || wildcard_fb.fb_transport_cc;
    let video_fmtp = sel.raw_fmtp.clone();

    let (h264_pt, h264_packetization_mode, h264_profile_level_id) =
        if video_codec == VideoCodec::H264 {
            let plid = if sel.profile_level_id.is_empty() {
                "42e01f".to_string()
            } else {
                sel.profile_level_id.clone()
            };
            (sel.pt, sel.packetization_mode, plid)
        } else {
            (0, 0, String::new())
        };

    let mut rtx_pt = 0u8;
    for (pt, entry) in pt_table.iter().enumerate() {
        if entry.is_rtx && entry.rtx_apt == chosen_pt as i32 {
            rtx_pt = pt as u8;
            break;
        }
    }

    if video_mid.is_empty() {
        video_mid = "0".to_string();
    }

    let mut has_audio = false;
    let mut audio_pt = 0u8;
    let mut audio_fmtp = String::new();
    let mut audio_stereo = false;
    if let Some(aidx) = audio_mline_idx {
        if audio_mid.is_empty() {
            audio_mid = "1".to_string();
        }
        if let Some(opt) = audio_opus_pt {
            audio_pt = opt;
            if !audio_fmtp_table[opt as usize].is_empty() {
                audio_fmtp = audio_fmtp_table[opt as usize].clone();
                for tok in audio_fmtp.split(';') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("stereo=1")
                        || t.eq_ignore_ascii_case("sprop-stereo=1")
                    {
                        audio_stereo = true;
                    }
                }
            }
            let adir = msections[aidx].direction;
            if is_answer {
                if adir == MediaDirection::SendOnly || adir == MediaDirection::SendRecv {
                    has_audio = true;
                }
            } else if adir == MediaDirection::RecvOnly || adir == MediaDirection::SendRecv {
                has_audio = true;
            }
        }
    }

    if has_application && app_mid.is_empty() {
        app_mid = "2".to_string();
    }

    Ok(ParsedSdpOffer {
        has_video,
        video_mline_idx,
        video_mid,
        video_codec,
        video_pt,
        rtx_pt,
        video_fmtp,
        h264_pt,
        h264_packetization_mode,
        h264_profile_level_id,
        rtcp_mux,
        fb_nack,
        fb_nack_pli,
        fb_ccm_fir,
        fb_transport_cc,
        playout_delay_ext_id,
        twcc_ext_id,
        video_ssrc,
        rtx_ssrc,
        has_audio,
        audio_mline_idx,
        audio_mid,
        audio_pt,
        audio_fmtp,
        audio_stereo,
        audio_ssrc,
        has_application,
        app_mline_idx,
        app_mid,
        sctp_port,
        max_message_size,
        remote_ufrag,
        remote_pwd,
        remote_fingerprint,
        remote_setup,
        bundle_mids,
        msections,
        candidates,
    })
}

/// Parse an SDP offer with default codec preference (H.264, falling back to H.265).
pub fn parse_offer(sdp: &str) -> Result<ParsedSdpOffer, SdpError> {
    parse_sdp_internal(sdp, None, false)
}

/// Parse an SDP offer honoring an optional preferred codec (`"H265"` / `"HEVC"` or `"H264"`).
pub fn parse_offer_with_preferred(
    sdp: &str,
    preferred_codec: Option<&str>,
) -> Result<ParsedSdpOffer, SdpError> {
    parse_sdp_internal(sdp, preferred_codec, false)
}

/// Parse an SDP answer (native RustDesk client role), extracting SSRCs, codecs, and ICE/DTLS params.
pub fn parse_answer(sdp: &str) -> Result<ParsedSdpOffer, SdpError> {
    parse_sdp_internal(sdp, None, true)
}

fn addr_type_for(ip: &str) -> &'static str {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => "IP6",
        _ => "IP4",
    }
}

fn emit_host_candidates(out: &mut String, host_ips: &[&str], port: u16) {
    for (idx, ip) in host_ips.iter().enumerate() {
        if ip.is_empty() {
            continue;
        }
        let prio = 2_122_260_223u32.saturating_sub((idx as u32).saturating_mul(256));
        out.push_str(&format!(
            "a=candidate:{} 1 udp {} {} {} typ host generation 0\r\n",
            idx + 1,
            prio,
            ip,
            port
        ));
    }
}

/// Generate a multi-m-section RFC 8843 BUNDLE SDP answer (host/answerer role).
pub fn generate_answer(params: &SdpAnswerParams<'_>) -> Result<String, SdpError> {
    let primary_ip = params
        .host_ips
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .ok_or(SdpError::MissingHostIp)?;

    let offer = params.offer;
    let primary_addr_type = addr_type_for(primary_ip);
    let setup_str = if params.local_is_dtls_server {
        "passive"
    } else {
        "active"
    };
    let answer_port = if params.local_port != 0 {
        params.local_port
    } else {
        9
    };
    let use_rtx = offer.rtx_pt > 0 && params.rtx_ssrc != 0;

    let audio_is_inactive_offer = offer
        .audio_mline_idx
        .and_then(|idx| offer.msections.get(idx))
        .is_some_and(|ms| {
            ms.direction == MediaDirection::Inactive || ms.direction == MediaDirection::SendOnly
        });

    let accept_audio = params.accept_audio
        && offer.has_audio
        && offer.audio_pt > 0
        && params.audio_ssrc != 0
        && !audio_is_inactive_offer
        && offer.audio_mline_idx.is_some();

    let accept_app =
        params.accept_application && offer.has_application && offer.app_mline_idx.is_some();

    let vpt = if offer.video_pt != 0 {
        offer.video_pt
    } else {
        offer.h264_pt
    };
    let codec_name = match offer.video_codec {
        VideoCodec::H265 => "H265/90000",
        VideoCodec::H264 => "H264/90000",
    };
    let sdp_ver = params.sdp_version.max(2);

    // Build BUNDLE group MID list preserving offer's tag order (RFC 8843 §7.3.1)
    let mut accepted_mids: Vec<&str> = Vec::new();
    for (i, ms) in offer.msections.iter().enumerate() {
        let mid = if offer.video_mline_idx == Some(i) {
            Some(offer.video_mid.as_str())
        } else if offer.audio_mline_idx == Some(i) && (accept_audio || audio_is_inactive_offer) {
            Some(if !offer.audio_mid.is_empty() {
                offer.audio_mid.as_str()
            } else {
                ms.mid.as_str()
            })
        } else if offer.app_mline_idx == Some(i) && accept_app {
            Some(offer.app_mid.as_str())
        } else {
            None
        };
        if let Some(m) = mid {
            if !m.is_empty() {
                accepted_mids.push(m);
            }
        }
    }

    let mut emitted = vec![false; accepted_mids.len()];
    let mut ordered_bundle: Vec<&str> = Vec::new();
    for bmid in &offer.bundle_mids {
        for (j, amid) in accepted_mids.iter().enumerate() {
            if !emitted[j] && bmid == amid {
                emitted[j] = true;
                ordered_bundle.push(amid);
                break;
            }
        }
    }
    for (j, amid) in accepted_mids.iter().enumerate() {
        if !emitted[j] {
            emitted[j] = true;
            ordered_bundle.push(amid);
        }
    }
    let bundle_line = if ordered_bundle.is_empty() {
        offer.video_mid.clone()
    } else {
        ordered_bundle.join(" ")
    };

    let mut out = String::with_capacity(2048);
    out.push_str(&format!(
        "v=0\r\n\
         o=- 4219847261 {sdp_ver} IN IP4 127.0.0.1\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=group:BUNDLE {bundle_line}\r\n\
         a=extmap-allow-mixed\r\n\
         a=msid-semantic: WMS desktop-video desktop-audio\r\n"
    ));

    let mut emitted_candidates = false;
    for (i, ms) in offer.msections.iter().enumerate() {
        if offer.video_mline_idx == Some(i) {
            let vdir = if ms.direction == MediaDirection::Inactive
                || ms.direction == MediaDirection::SendOnly
            {
                "inactive"
            } else {
                "sendonly"
            };
            if use_rtx {
                out.push_str(&format!(
                    "m=video {answer_port} UDP/TLS/RTP/SAVPF {vpt} {}\r\n",
                    offer.rtx_pt
                ));
            } else {
                out.push_str(&format!("m=video {answer_port} UDP/TLS/RTP/SAVPF {vpt}\r\n"));
            }
            out.push_str(&format!(
                "c=IN {primary_addr_type} {primary_ip}\r\n\
                 a=rtcp:{answer_port} IN {primary_addr_type} {primary_ip}\r\n\
                 a=ice-ufrag:{}\r\n\
                 a=ice-pwd:{}\r\n\
                 a=ice-options:trickle\r\n\
                 a=fingerprint:sha-256 {}\r\n\
                 a=setup:{setup_str}\r\n\
                 a=mid:{}\r\n\
                 a={vdir}\r\n\
                 a=msid:desktop-video screen\r\n\
                 a=rtcp-mux\r\n\
                 a=rtcp-rsize\r\n\
                 a=rtpmap:{vpt} {codec_name}\r\n",
                params.local_ufrag,
                params.local_pwd,
                params.local_fingerprint,
                offer.video_mid,
            ));

            if offer.fb_ccm_fir {
                out.push_str(&format!("a=rtcp-fb:{vpt} ccm fir\r\n"));
            }
            if offer.fb_nack_pli {
                out.push_str(&format!("a=rtcp-fb:{vpt} nack pli\r\n"));
            }
            if offer.fb_nack && use_rtx {
                out.push_str(&format!("a=rtcp-fb:{vpt} nack\r\n"));
            }
            if offer.fb_transport_cc {
                out.push_str(&format!("a=rtcp-fb:{vpt} transport-cc\r\n"));
            }

            if offer.video_codec == VideoCodec::H264 {
                out.push_str(&format!(
                    "a=fmtp:{vpt} level-asymmetry-allowed=1;packetization-mode=1;profile-level-id={}\r\n",
                    offer.h264_profile_level_id
                ));
            } else if !offer.video_fmtp.is_empty() {
                let sanitized = sanitize_h265_fmtp(&offer.video_fmtp);
                if !sanitized.is_empty() {
                    out.push_str(&format!("a=fmtp:{vpt} {sanitized}\r\n"));
                }
            }

            if use_rtx {
                out.push_str(&format!(
                    "a=rtpmap:{} rtx/90000\r\n\
                     a=fmtp:{} apt={vpt}\r\n\
                     a=ssrc-group:FID {} {}\r\n\
                     a=ssrc:{} cname:tailrtc\r\n\
                     a=ssrc:{} msid:desktop-video screen\r\n\
                     a=ssrc:{} cname:tailrtc\r\n\
                     a=ssrc:{} msid:desktop-video screen\r\n",
                    offer.rtx_pt,
                    offer.rtx_pt,
                    params.video_ssrc,
                    params.rtx_ssrc,
                    params.video_ssrc,
                    params.video_ssrc,
                    params.rtx_ssrc,
                    params.rtx_ssrc,
                ));
            } else {
                out.push_str(&format!(
                    "a=ssrc:{} cname:tailrtc\r\n\
                     a=ssrc:{} msid:desktop-video screen\r\n",
                    params.video_ssrc, params.video_ssrc,
                ));
            }

            if (1..=14).contains(&offer.playout_delay_ext_id) {
                out.push_str(&format!(
                    "a=extmap:{} {EXT_PLAYOUT_DELAY_URI}\r\n",
                    offer.playout_delay_ext_id
                ));
            }
            if (1..=14).contains(&offer.twcc_ext_id) {
                out.push_str(&format!(
                    "a=extmap:{} {EXT_TWCC_URI}\r\n",
                    offer.twcc_ext_id
                ));
            }

            if !emitted_candidates {
                emitted_candidates = true;
                emit_host_candidates(&mut out, params.host_ips, params.local_port);
            }
            out.push_str("a=end-of-candidates\r\n");
        } else if offer.audio_mline_idx == Some(i) && accept_audio {
            let afmtp = if offer.audio_fmtp.is_empty() {
                "minptime=10;useinbandfec=1"
            } else {
                offer.audio_fmtp.as_str()
            };
            out.push_str(&format!(
                "m=audio {answer_port} UDP/TLS/RTP/SAVPF {}\r\n\
                 c=IN {primary_addr_type} {primary_ip}\r\n\
                 a=rtcp:{answer_port} IN {primary_addr_type} {primary_ip}\r\n\
                 a=ice-ufrag:{}\r\n\
                 a=ice-pwd:{}\r\n\
                 a=ice-options:trickle\r\n\
                 a=fingerprint:sha-256 {}\r\n\
                 a=setup:{setup_str}\r\n\
                 a=mid:{}\r\n\
                 a=sendonly\r\n\
                 a=msid:desktop-audio system-audio\r\n\
                 a=rtcp-mux\r\n\
                 a=rtpmap:{} opus/48000/2\r\n\
                 a=fmtp:{} {afmtp}\r\n\
                 a=ssrc:{} cname:tailrtc\r\n\
                 a=ssrc:{} msid:desktop-audio system-audio\r\n",
                offer.audio_pt,
                params.local_ufrag,
                params.local_pwd,
                params.local_fingerprint,
                offer.audio_mid,
                offer.audio_pt,
                offer.audio_pt,
                params.audio_ssrc,
                params.audio_ssrc,
            ));
            if !emitted_candidates {
                emitted_candidates = true;
                emit_host_candidates(&mut out, params.host_ips, answer_port);
            }
            out.push_str("a=end-of-candidates\r\n");
        } else if offer.audio_mline_idx == Some(i) && audio_is_inactive_offer {
            let amid = if !offer.audio_mid.is_empty() {
                offer.audio_mid.as_str()
            } else {
                ms.mid.as_str()
            };
            let fmt_str = if offer.audio_pt > 0 {
                offer.audio_pt.to_string()
            } else {
                ms.first_fmt.clone()
            };
            out.push_str(&format!(
                "m=audio {answer_port} {} {fmt_str}\r\n\
                 c=IN {primary_addr_type} {primary_ip}\r\n\
                 a=rtcp:{answer_port} IN {primary_addr_type} {primary_ip}\r\n\
                 a=ice-ufrag:{}\r\n\
                 a=ice-pwd:{}\r\n\
                 a=ice-options:trickle\r\n\
                 a=fingerprint:sha-256 {}\r\n\
                 a=setup:{setup_str}\r\n\
                 a=mid:{amid}\r\n\
                 a=inactive\r\n\
                 a=rtcp-mux\r\n",
                ms.proto,
                params.local_ufrag,
                params.local_pwd,
                params.local_fingerprint,
            ));
            if offer.audio_pt > 0 {
                out.push_str(&format!("a=rtpmap:{} opus/48000/2\r\n", offer.audio_pt));
            }
            if !emitted_candidates {
                emitted_candidates = true;
                emit_host_candidates(&mut out, params.host_ips, answer_port);
            }
            out.push_str("a=end-of-candidates\r\n");
        } else if offer.app_mline_idx == Some(i) && accept_app {
            let sport = if offer.sctp_port != 0 {
                offer.sctp_port
            } else {
                DEFAULT_SCTP_PORT
            };
            out.push_str(&format!(
                "m=application {answer_port} UDP/DTLS/SCTP webrtc-datachannel\r\n\
                 c=IN {primary_addr_type} {primary_ip}\r\n\
                 a=ice-ufrag:{}\r\n\
                 a=ice-pwd:{}\r\n\
                 a=ice-options:trickle\r\n\
                 a=fingerprint:sha-256 {}\r\n\
                 a=setup:{setup_str}\r\n\
                 a=mid:{}\r\n\
                 a=sctp-port:{sport}\r\n\
                 a=max-message-size:{SCTP_MAX_MSG_SIZE}\r\n",
                params.local_ufrag,
                params.local_pwd,
                params.local_fingerprint,
                offer.app_mid,
            ));
            if !emitted_candidates {
                emitted_candidates = true;
                emit_host_candidates(&mut out, params.host_ips, answer_port);
            }
            out.push_str("a=end-of-candidates\r\n");
        } else {
            let fallback_mid = i.to_string();
            let mid = if !ms.mid.is_empty() {
                ms.mid.as_str()
            } else {
                fallback_mid.as_str()
            };
            out.push_str(&format!(
                "m={} 0 {} {}\r\n\
                 c=IN IP4 0.0.0.0\r\n\
                 a=mid:{mid}\r\n\
                 a=inactive\r\n",
                ms.kind, ms.proto, ms.first_fmt,
            ));
        }
    }

    Ok(out)
}

/// Build an RFC 8843 BUNDLE SDP offer (for native RustDesk client initiating a TailRTC session).
pub fn build_offer(params: &SdpOfferParams<'_>) -> Result<String, SdpError> {
    let primary_ip = params
        .host_ips
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .ok_or(SdpError::MissingHostIp)?;
    if params.local_ufrag.is_empty()
        || params.local_ufrag.len() > 256
        || params.local_pwd.is_empty()
        || params.local_pwd.len() > 256
    {
        return Err(SdpError::InvalidIceCredentials);
    }

    let primary_addr_type = addr_type_for(primary_ip);
    let offer_port = if params.local_port != 0 {
        params.local_port
    } else {
        9
    };
    let sdp_ver = params.sdp_version.max(2);
    let setup_str = params.setup.as_str();

    let mut mids: Vec<&str> = vec!["0"];
    if params.offer_application {
        mids.push("1");
    }
    if params.offer_audio {
        mids.push("2");
    }

    let mut out = String::with_capacity(2048);
    out.push_str(&format!(
        "v=0\r\n\
         o=- 918273645 {sdp_ver} IN IP4 127.0.0.1\r\n\
         s=-\r\n\
         t=0 0\r\n\
         a=group:BUNDLE {}\r\n\
         a=extmap-allow-mixed\r\n",
        mids.join(" ")
    ));

    // Video m-section (mid 0)
    let pts = if params.offer_h265 {
        "104 105 102 103 108 109"
    } else {
        "104 105 102 103"
    };
    out.push_str(&format!(
        "m=video {offer_port} UDP/TLS/RTP/SAVPF {pts}\r\n\
         c=IN {primary_addr_type} {primary_ip}\r\n\
         a=rtcp:{offer_port} IN {primary_addr_type} {primary_ip}\r\n\
         a=ice-ufrag:{}\r\n\
         a=ice-pwd:{}\r\n\
         a=ice-options:trickle\r\n\
         a=fingerprint:sha-256 {}\r\n\
         a=setup:{setup_str}\r\n\
         a=mid:0\r\n\
         a=recvonly\r\n\
         a=rtcp-mux\r\n\
         a=rtcp-rsize\r\n\
         a=extmap:3 {EXT_TWCC_URI}\r\n\
         a=extmap:5 {EXT_PLAYOUT_DELAY_URI}\r\n\
         a=rtpmap:104 H264/90000\r\n\
         a=rtcp-fb:104 ccm fir\r\n\
         a=rtcp-fb:104 nack\r\n\
         a=rtcp-fb:104 nack pli\r\n\
         a=rtcp-fb:104 transport-cc\r\n\
         a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n\
         a=rtpmap:105 rtx/90000\r\n\
         a=fmtp:105 apt=104\r\n\
         a=rtpmap:102 H264/90000\r\n\
         a=rtcp-fb:102 ccm fir\r\n\
         a=rtcp-fb:102 nack\r\n\
         a=rtcp-fb:102 nack pli\r\n\
         a=rtcp-fb:102 transport-cc\r\n\
         a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n\
         a=rtpmap:103 rtx/90000\r\n\
         a=fmtp:103 apt=102\r\n",
        params.local_ufrag, params.local_pwd, params.local_fingerprint,
    ));

    if params.offer_h265 {
        out.push_str(
            "a=rtpmap:108 H265/90000\r\n\
             a=rtcp-fb:108 ccm fir\r\n\
             a=rtcp-fb:108 nack\r\n\
             a=rtcp-fb:108 nack pli\r\n\
             a=rtcp-fb:108 transport-cc\r\n\
             a=fmtp:108 level-id=153;profile-id=1;tier-flag=0;tx-mode=SRST\r\n\
             a=rtpmap:109 rtx/90000\r\n\
             a=fmtp:109 apt=108\r\n",
        );
    }
    emit_host_candidates(&mut out, params.host_ips, params.local_port);
    out.push_str("a=end-of-candidates\r\n");

    // Application m-section (mid 1)
    if params.offer_application {
        let sport = if params.sctp_port != 0 {
            params.sctp_port
        } else {
            DEFAULT_SCTP_PORT
        };
        let mms = if params.max_message_size != 0 {
            params.max_message_size.min(SCTP_MAX_MSG_SIZE)
        } else {
            SCTP_MAX_MSG_SIZE
        };
        out.push_str(&format!(
            "m=application {offer_port} UDP/DTLS/SCTP webrtc-datachannel\r\n\
             c=IN {primary_addr_type} {primary_ip}\r\n\
             a=ice-ufrag:{}\r\n\
             a=ice-pwd:{}\r\n\
             a=ice-options:trickle\r\n\
             a=fingerprint:sha-256 {}\r\n\
             a=setup:{setup_str}\r\n\
             a=mid:1\r\n\
             a=sctp-port:{sport}\r\n\
             a=max-message-size:{mms}\r\n",
            params.local_ufrag, params.local_pwd, params.local_fingerprint,
        ));
    }

    // Audio m-section (mid 2)
    if params.offer_audio {
        out.push_str(&format!(
            "m=audio {offer_port} UDP/TLS/RTP/SAVPF 111\r\n\
             c=IN {primary_addr_type} {primary_ip}\r\n\
             a=rtcp:{offer_port} IN {primary_addr_type} {primary_ip}\r\n\
             a=ice-ufrag:{}\r\n\
             a=ice-pwd:{}\r\n\
             a=ice-options:trickle\r\n\
             a=fingerprint:sha-256 {}\r\n\
             a=setup:{setup_str}\r\n\
             a=mid:2\r\n\
             a={}\r\n\
             a=rtcp-mux\r\n\
             a=rtpmap:111 opus/48000/2\r\n\
             a=fmtp:111 minptime=10;useinbandfec=1;stereo=1\r\n",
            params.local_ufrag,
            params.local_pwd,
            params.local_fingerprint,
            params.audio_direction.as_str(),
        ));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OFFER: &str = "\
v=0\r\n\
o=- 123456789 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0 1\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 102 104\r\n\
c=IN IP4 0.0.0.0\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host generation 0\r\n\
a=candidate:2 1 tcp 1518280447 127.0.0.1 9 typ host tcptype active\r\n\
a=ice-ufrag:remufrag\r\n\
a=ice-pwd:remotepassword1234567890\r\n\
a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=recvonly\r\n\
a=rtcp-mux\r\n\
a=extmap:5 http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:102 H264/90000\r\n\
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n\
a=rtpmap:104 H264/90000\r\n\
a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
c=IN IP4 0.0.0.0\r\n\
a=mid:1\r\n\
a=sctp-port:5000\r\n";

    const SAMPLE_FP: &str = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    #[test]
    fn test_sdp_sample_offer_and_answer() {
        let offer = parse_offer(SAMPLE_OFFER).unwrap();
        assert!(offer.has_video);
        assert_eq!(offer.remote_ufrag, "remufrag");
        assert_eq!(offer.remote_pwd, "remotepassword1234567890");
        assert_eq!(offer.remote_setup, DtlsSetup::Actpass);
        assert_eq!(offer.video_mid, "0");
        assert!(offer.rtcp_mux);
        assert_eq!(offer.playout_delay_ext_id, 5);
        assert_eq!(offer.h264_pt, 104);
        assert_eq!(offer.h264_profile_level_id, "640032");
        assert_eq!(offer.h264_packetization_mode, 1);
        assert_eq!(offer.msections.len(), 2);
        assert_eq!(offer.candidates.len(), 1);
        assert_eq!(offer.candidates[0].ip, "127.0.0.1");
        assert_eq!(offer.candidates[0].port, 54321);

        let host_ips = ["127.0.0.1"];
        let answer = generate_answer(&SdpAnswerParams {
            offer: &offer,
            local_ufrag: "locufrag",
            local_pwd: "localpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 0x1234_5678,
            rtx_ssrc: 0,
            audio_ssrc: 0,
            accept_audio: false,
            accept_application: false,
            sdp_version: 2,
            local_port: 40123,
            host_ips: &host_ips,
        })
        .unwrap();

        assert!(answer.contains("a=group:BUNDLE 0\r\n"));
        assert!(answer.contains("m=video 40123 UDP/TLS/RTP/SAVPF 104\r\n"));
        assert!(answer.contains("a=setup:passive\r\n"));
        assert!(answer.contains("a=sendonly\r\n"));
        assert!(answer.contains("a=rtcp-mux\r\n"));
        assert!(answer.contains("a=rtpmap:104 H264/90000\r\n"));
        assert!(answer.contains("a=extmap:5 http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n"));
        assert!(answer.contains(" 127.0.0.1 40123 typ host"));
        assert!(answer.contains("m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n"));
    }

    #[test]
    fn test_sdp_adversarial_and_rfc8839_credentials() {
        assert!(parse_offer("").is_err());
        assert!(parse_offer("v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=ice-ufrag:u\r\na=ice-pwd:p\r\na=fingerprint:sha-256 AA\r\n").is_err());
        assert!(parse_offer("v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=ice-pwd:p\r\na=fingerprint:sha-256 AA\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1\r\n").is_err());

        // pt > 127 and non-exact H264/900000 rejected
        assert!(parse_offer(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 128\r\n\
             a=ice-ufrag:u\r\na=ice-pwd:p\r\na=fingerprint:sha-256 AA\r\n\
             a=rtpmap:128 H264/90000\r\na=fmtp:128 packetization-mode=1\r\n\
             a=rtpmap:102 H264/900000\r\na=fmtp:102 packetization-mode=1\r\n"
        ).is_err());

        // Mode-0-only H.264 rejected
        assert!(parse_offer(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 102\r\n\
             a=ice-ufrag:u\r\na=ice-pwd:p\r\na=fingerprint:sha-256 AA\r\n\
             a=rtpmap:102 H264/90000\r\na=fmtp:102 packetization-mode=0;profile-level-id=42e01f\r\n"
        ).is_err());

        // Direction-qualified extmap & fmtp before rtpmap
        let o = parse_offer(
            "v=0\r\nm=broken\r\nm=video 9 UDP/TLS/RTP/SAVPF 104 102\r\n\
             a=ice-ufrag:u\r\na=ice-pwd:p\r\na=fingerprint:sha-256 aa:bb\r\n\
             a=extmap:7/sendonly http://www.webrtc.org/experiments/rtp-hdrext/playout-delay\r\n\
             a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n\
             a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=640034\r\n\
             a=rtpmap:104 H264/90000\r\na=rtpmap:102 H264/90000\r\n",
        )
        .unwrap();
        assert_eq!(o.msections.len(), 1);
        assert_eq!(o.playout_delay_ext_id, 7);
        assert_eq!(o.h264_pt, 104);
        assert_eq!(o.remote_fingerprint, "AA:BB");

        // 256-char creds ok; 257-char rejected
        let u256 = "u".repeat(256);
        let p256 = "p".repeat(256);
        let u257 = "U".repeat(257);
        let sdp_ok = format!(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 102\r\na=ice-ufrag:{u256}\r\na=ice-pwd:{p256}\r\na=fingerprint:sha-256 AA\r\na=rtpmap:102 H264/90000\r\na=fmtp:102 packetization-mode=1\r\n"
        );
        let parsed = parse_offer(&sdp_ok).unwrap();
        assert_eq!(parsed.remote_ufrag, u256);
        assert_eq!(parsed.remote_pwd, p256);

        let sdp_bad = format!(
            "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 102\r\na=ice-ufrag:{u257}\r\na=ice-pwd:{p256}\r\na=fingerprint:sha-256 AA\r\na=rtpmap:102 H264/90000\r\na=fmtp:102 packetization-mode=1\r\n"
        );
        assert_eq!(parse_offer(&sdp_bad), Err(SdpError::InvalidIceCredentials));
    }

    #[test]
    fn test_sdp_hevc_scoring_rtx_wildcard_and_sprop_sanitization() {
        let offer_sdp = "\
v=0\r\no=- 888 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 108 109 110 111 112\r\nc=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:wild\r\na=ice-pwd:wildpassword123456789012\r\na=fingerprint:sha-256 AA:BB:CC\r\n\
a=setup:actpass\r\na=mid:0\r\na=recvonly\r\na=rtcp-mux\r\n\
a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n\
a=rtcp-fb:* nack\r\na=rtcp-fb:* nack pli\r\na=rtcp-fb:* transport-cc\r\n\
a=rtpmap:108 H265/90000\r\na=fmtp:108 level-id=93;profile-id=1;tx-mode=SRST\r\n\
a=rtpmap:110 H265/90000\r\na=fmtp:110 level-id=153;profile-id=1;sprop-max-don-diff=32767;tx-mode=SRST\r\n\
a=rtpmap:109 rtx/90000\r\na=fmtp:109 apt=110\r\n\
a=rtpmap:111 H265/90000\r\na=fmtp:111 level-id=99999999999;max-recv-level-id=186abc;profile-id=1\r\n\
a=rtpmap:112 H265/90000\r\na=fmtp:112 level-id=180;profile-id=2\r\n";

        let offer = parse_offer_with_preferred(offer_sdp, Some("H265")).unwrap();
        assert_eq!(offer.video_codec, VideoCodec::H265);
        assert_eq!(offer.video_pt, 110);
        assert_eq!(offer.rtx_pt, 109);
        assert_eq!(offer.twcc_ext_id, 3);
        assert!(offer.fb_nack && offer.fb_nack_pli && offer.fb_transport_cc);

        let host_ips = ["127.0.0.1"];
        let ans = generate_answer(&SdpAnswerParams {
            offer: &offer,
            local_ufrag: "locufrag",
            local_pwd: "localpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 0x1111_2222,
            rtx_ssrc: 0x3333_4444,
            audio_ssrc: 0,
            accept_audio: false,
            accept_application: false,
            sdp_version: 2,
            local_port: 40123,
            host_ips: &host_ips,
        })
        .unwrap();
        assert!(ans.contains("m=video 40123 UDP/TLS/RTP/SAVPF 110 109\r\n"));
        assert!(ans.contains("a=rtcp-fb:110 nack\r\n"));
        assert!(ans.contains("a=ssrc-group:FID 286335522 858997828\r\n"));
        assert!(!ans.contains("sprop-max-don-diff=32767"));
        assert!(ans.contains("a=fmtp:110 level-id=153;profile-id=1;sprop-max-don-diff=0;tx-mode=SRST\r\n"));

        // Without RTX SSRC, nack must NOT be emitted
        let ans_no_rtx = generate_answer(&SdpAnswerParams {
            offer: &offer,
            local_ufrag: "locufrag",
            local_pwd: "localpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 0x1111_2222,
            rtx_ssrc: 0,
            audio_ssrc: 0,
            accept_audio: false,
            accept_application: false,
            sdp_version: 2,
            local_port: 40123,
            host_ips: &host_ips,
        })
        .unwrap();
        assert!(!ans_no_rtx.contains("a=rtcp-fb:110 nack\r\n"));
        assert!(ans_no_rtx.contains("a=rtcp-fb:110 nack pli\r\n"));
    }

    #[test]
    fn test_sdp_bundle_order_bundle_only_renegotiation_and_client_roundtrip() {
        // RFC 8843 §7.3.1: BUNDLE order "v a" preserved even when bundle-only audio precedes video
        let bundle_order_offer = "\
v=0\r\no=- 783 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE v a\r\n\
m=audio 0 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=mid:a\r\na=bundle-only\r\na=recvonly\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 104\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:orduf\r\na=ice-pwd:ordpassword1234567890123\r\na=fingerprint:sha-256 AA:BB:CC\r\na=setup:actpass\r\na=mid:v\r\na=recvonly\r\na=rtcp-mux\r\na=rtpmap:104 H264/90000\r\na=fmtp:104 packetization-mode=1;profile-level-id=640032\r\n";

        let offer = parse_offer(bundle_order_offer).unwrap();
        assert!(offer.has_video && offer.video_mid == "v" && offer.video_mline_idx == Some(1));
        assert!(offer.has_audio && offer.audio_mid == "a" && offer.audio_mline_idx == Some(0));
        let host_ips = ["127.0.0.1"];
        let ans = generate_answer(&SdpAnswerParams {
            offer: &offer,
            local_ufrag: "locufrag",
            local_pwd: "localpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 1001,
            rtx_ssrc: 0,
            audio_ssrc: 2002,
            accept_audio: true,
            accept_application: false,
            sdp_version: 2,
            local_port: 40123,
            host_ips: &host_ips,
        })
        .unwrap();
        assert!(ans.contains("a=group:BUNDLE v a\r\n"));
        assert!(!ans.contains("a=bundle-only"));

        // Native client build_offer -> host parse_offer -> host generate_answer -> client parse_answer
        let client_ips = ["100.64.0.2"];
        let client_offer_sdp = build_offer(&SdpOfferParams::default_client(
            "cliufrag",
            "clientpassword1234567890",
            SAMPLE_FP,
            50001,
            &client_ips,
        ))
        .unwrap();
        let host_parsed = parse_offer_with_preferred(&client_offer_sdp, Some("H265")).unwrap();
        assert_eq!(host_parsed.video_codec, VideoCodec::H265);
        assert_eq!(host_parsed.video_pt, 108);
        assert_eq!(host_parsed.rtx_pt, 109);
        assert!(host_parsed.has_audio && host_parsed.audio_pt == 111 && host_parsed.audio_stereo);
        assert!(host_parsed.has_application && host_parsed.max_message_size == SCTP_MAX_MSG_SIZE);

        let host_ips2 = ["100.64.0.1"];
        let host_answer_sdp = generate_answer(&SdpAnswerParams {
            offer: &host_parsed,
            local_ufrag: "hstufrag",
            local_pwd: "hostpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 0xAAAA_0001,
            rtx_ssrc: 0xAAAA_0002,
            audio_ssrc: 0xBBBB_0001,
            accept_audio: true,
            accept_application: true,
            sdp_version: 2,
            local_port: 50002,
            host_ips: &host_ips2,
        })
        .unwrap();

        let client_parsed = parse_answer(&host_answer_sdp).unwrap();
        assert_eq!(client_parsed.video_codec, VideoCodec::H265);
        assert_eq!(client_parsed.video_pt, 108);
        assert_eq!(client_parsed.rtx_pt, 109);
        assert_eq!(client_parsed.video_ssrc, 0xAAAA_0001);
        assert_eq!(client_parsed.rtx_ssrc, 0xAAAA_0002);
        assert!(client_parsed.has_audio);
        assert_eq!(client_parsed.audio_ssrc, 0xBBBB_0001);
        assert!(client_parsed.has_application);
        assert_eq!(client_parsed.remote_setup, DtlsSetup::Passive);
        assert_eq!(client_parsed.candidates.len(), 1);
        assert_eq!(client_parsed.candidates[0].ip, "100.64.0.1");
        assert_eq!(client_parsed.candidates[0].port, 50002);

        // Late audio renegotiation: inactive -> active
        let mut reneg_params = SdpOfferParams::default_client(
            "cliufrag",
            "clientpassword1234567890",
            SAMPLE_FP,
            50001,
            &client_ips,
        );
        reneg_params.audio_direction = MediaDirection::Inactive;
        reneg_params.sdp_version = 3;
        let inactive_sdp = build_offer(&reneg_params).unwrap();
        let inactive_parsed = parse_offer(&inactive_sdp).unwrap();
        assert!(!inactive_parsed.has_audio);
        let inactive_ans = generate_answer(&SdpAnswerParams {
            offer: &inactive_parsed,
            local_ufrag: "hstufrag",
            local_pwd: "hostpassword123456789012",
            local_fingerprint: SAMPLE_FP,
            local_is_dtls_server: true,
            video_ssrc: 0xAAAA_0001,
            rtx_ssrc: 0xAAAA_0002,
            audio_ssrc: 0xBBBB_0001,
            accept_audio: false,
            accept_application: true,
            sdp_version: 3,
            local_port: 50002,
            host_ips: &host_ips2,
        })
        .unwrap();
        assert!(inactive_ans.contains("o=- 4219847261 3 IN IP4 127.0.0.1\r\n"));
        assert!(inactive_ans.contains("a=group:BUNDLE 0 1 2\r\n"));
        let audio_sec = inactive_ans.find("m=audio 50002 ").unwrap();
        assert!(inactive_ans[audio_sec..].contains("a=inactive\r\n"));
        assert!(!inactive_ans[audio_sec..].contains("a=ssrc:"));
    }
}
