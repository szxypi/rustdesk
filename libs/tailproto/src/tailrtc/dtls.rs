use std::any::Any;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::{mpsc, Notify};
use webrtc_dtls::cipher_suite::CipherSuiteId;
use webrtc_dtls::config::{ClientAuthType, Config, ExtendedMasterSecretType};
use webrtc_dtls::conn::DTLSConn;
use webrtc_dtls::crypto::{Certificate, CryptoPrivateKey};
use webrtc_dtls::extension::extension_use_srtp::SrtpProtectionProfile;
use webrtc_util::{Conn, KeyingMaterialExporter};

use super::srtp::{SrtpKeyMaterial, SRTP_KEY_MATERIAL_LEN};

pub const DTLS_DEFAULT_MTU: usize = 1200;
pub const DTLS_SRTP_EXPORT_LABEL: &str = "EXTRACTOR-dtls_srtp";
pub const DTLS_SRTP_EXPORT_LEN: usize = 60;
const DTLS_RX_QUEUE_CAP: usize = 64;

#[derive(Debug, Error)]
pub enum DtlsError {
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("expected remote DTLS SHA-256 fingerprint is empty")]
    EmptyExpectedFingerprint,
    #[error("peer presented no DTLS certificate")]
    MissingPeerCertificate,
    #[error("peer DTLS SHA-256 fingerprint mismatch")]
    FingerprintMismatch,
    #[error("negotiated DTLS-SRTP profile is not SRTP_AES128_CM_HMAC_SHA1_80")]
    UnsupportedSrtpProfile,
    #[error("DTLS-SRTP key export failed: {0}")]
    KeyExport(String),
    #[error("DTLS handshake or I/O error: {0}")]
    Dtls(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsRole {
    /// Active DTLS client (initiator).
    Client,
    /// Passive DTLS server (responder).
    Server,
}

/// Self-signed ECDSA P-256 identity used for a TailRTC DTLS 1.2 session.
#[derive(Clone)]
pub struct DtlsIdentity {
    pub certificate: Certificate,
    pub cert_der: Vec<u8>,
    pub fingerprint: String,
}

impl DtlsIdentity {
    /// Generate a fresh self-signed X.509 v3 ECDSA P-256 certificate (`CN=TailRTC`).
    pub fn generate() -> Result<Self, DtlsError> {
        let mut params = CertificateParams::new(vec!["TailRTC".to_string()])
            .map_err(|e| DtlsError::CertGen(e.to_string()))?;
        params
            .distinguished_name
            .push(DnType::CommonName, "TailRTC");

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| DtlsError::CertGen(e.to_string()))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| DtlsError::CertGen(e.to_string()))?;
        let cert_der_owned = cert.der().to_owned();
        let cert_der = cert_der_owned.as_ref().to_vec();
        let fingerprint = format_sha256_fingerprint(&cert_der);
        let private_key = CryptoPrivateKey::from_key_pair(&key_pair)
            .map_err(|e| DtlsError::CertGen(e.to_string()))?;

        Ok(Self {
            certificate: Certificate {
                certificate: vec![cert_der_owned],
                private_key,
            },
            cert_der,
            fingerprint,
        })
    }
}

/// Compute uppercase colon-separated SHA-256 fingerprint (`AA:BB:...`, 95 chars) of DER bytes.
pub fn format_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(95);
    for (i, b) in digest.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}

/// Normalize an SDP SHA-256 fingerprint string to trimmed uppercase ASCII.
pub fn normalize_fingerprint(fp: &str) -> String {
    fp.trim().to_ascii_uppercase()
}

/// Constant-time fail-closed verification of a peer certificate DER against expected SHA-256 fingerprint.
pub fn verify_peer_fingerprint(cert_der: &[u8], expected_fp: &str) -> bool {
    let expected = normalize_fingerprint(expected_fp);
    if expected.is_empty() {
        return false;
    }
    let actual = format_sha256_fingerprint(cert_der);
    if actual.len() != expected.len() {
        return false;
    }
    bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}

/// In-memory / channel-backed datagram transport implementing `webrtc_util::Conn`
/// for feeding demuxed DTLS datagrams without holding any mutex across `.await`.
pub struct ChannelDatagramConn {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    rx_queue: Mutex<VecDeque<Vec<u8>>>,
    rx_notify: Notify,
    outbound_tx: mpsc::UnboundedSender<Vec<u8>>,
    closed: AtomicBool,
}

impl ChannelDatagramConn {
    pub fn new(
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let conn = Arc::new(Self {
            local_addr,
            remote_addr,
            rx_queue: Mutex::new(VecDeque::with_capacity(DTLS_RX_QUEUE_CAP)),
            rx_notify: Notify::new(),
            outbound_tx,
            closed: AtomicBool::new(false),
        });
        (conn, outbound_rx)
    }

    /// Push a demuxed inbound DTLS datagram from the shared UDP socket.
    /// Returns `false` if the connection is closed or the datagram exceeds 2048 bytes.
    pub fn push_inbound(&self, datagram: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Acquire) || datagram.len() > 2048 {
            return false;
        }
        if let Ok(mut q) = self.rx_queue.lock() {
            if q.len() >= DTLS_RX_QUEUE_CAP {
                q.pop_front();
            }
            q.push_back(datagram);
        } else {
            return false;
        }
        self.rx_notify.notify_one();
        true
    }

    /// Close the datagram channel and wake any waiting DTLS reader.
    pub fn close_channel(&self) {
        self.closed.store(true, Ordering::Release);
        self.rx_notify.notify_waiters();
    }
}

#[async_trait]
impl Conn for ChannelDatagramConn {
    async fn connect(&self, _addr: SocketAddr) -> webrtc_util::Result<()> {
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        loop {
            let notified = self.rx_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let next_pkt = {
                let mut q = self
                    .rx_queue
                    .lock()
                    .map_err(|_| webrtc_util::Error::Other("rx queue poisoned".to_string()))?;
                q.pop_front()
            };

            if let Some(pkt) = next_pkt {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                return Ok(n);
            }

            if self.closed.load(Ordering::Acquire) {
                return Err(webrtc_util::Error::Other("closed pipe".to_string()));
            }

            notified.await;
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> webrtc_util::Result<(usize, SocketAddr)> {
        let n = self.recv(buf).await?;
        Ok((n, self.remote_addr))
    }

    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(webrtc_util::Error::Other("closed pipe".to_string()));
        }
        self.outbound_tx
            .send(buf.to_vec())
            .map_err(|_| webrtc_util::Error::Other("closed pipe".to_string()))?;
        Ok(buf.len())
    }

    async fn send_to(&self, buf: &[u8], _target: SocketAddr) -> webrtc_util::Result<usize> {
        self.send(buf).await
    }

    fn local_addr(&self) -> webrtc_util::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.remote_addr)
    }

    async fn close(&self) -> webrtc_util::Result<()> {
        self.close_channel();
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

/// Helper for creating a pair of connected [`ChannelDatagramConn`] endpoints (useful for tests/loopback).
pub fn create_dummy_addrs() -> (SocketAddr, SocketAddr) {
    (
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001),
    )
}

/// Completed DTLS 1.2 session with fail-closed peer fingerprint verification and exported RFC 5764 SRTP keys.
pub struct DtlsSession {
    conn: Arc<DTLSConn>,
    role: DtlsRole,
    peer_fingerprint: String,
    srtp_keys: SrtpKeyMaterial,
}

impl DtlsSession {
    /// Run a DTLS 1.2 handshake (either active client or passive server) over `datagram_conn`,
    /// verify the peer certificate SHA-256 fingerprint fail-closed, assert `SRTP_AES128_CM_HMAC_SHA1_80`,
    /// and export 60 bytes of RFC 5764 `"EXTRACTOR-dtls_srtp"` keying material.
    pub async fn handshake(
        role: DtlsRole,
        identity: &DtlsIdentity,
        expected_remote_fp: &str,
        datagram_conn: Arc<dyn Conn + Send + Sync>,
    ) -> Result<Self, DtlsError> {
        let expected_norm = normalize_fingerprint(expected_remote_fp);
        if expected_norm.is_empty() {
            return Err(DtlsError::EmptyExpectedFingerprint);
        }

        let expected_for_cb = expected_norm.clone();
        let is_client = role == DtlsRole::Client;

        let config = Config {
            certificates: vec![identity.certificate.clone()],
            cipher_suites: vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256],
            srtp_protection_profiles: vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80],
            client_auth: if is_client {
                ClientAuthType::NoClientCert
            } else {
                ClientAuthType::RequireAnyClientCert
            },
            extended_master_secret: ExtendedMasterSecretType::Require,
            flight_interval: Duration::from_millis(250),
            insecure_skip_verify: true,
            verify_peer_certificate: Some(Arc::new(move |raw_certs, _| {
                let first = raw_certs.first().ok_or_else(|| {
                    webrtc_dtls::Error::Other("missing peer DTLS certificate".to_string())
                })?;
                if !verify_peer_fingerprint(first, &expected_for_cb) {
                    return Err(webrtc_dtls::Error::Other(
                        "peer DTLS SHA-256 fingerprint mismatch".to_string(),
                    ));
                }
                Ok(())
            })),
            mtu: DTLS_DEFAULT_MTU,
            replay_protection_window: 64,
            ..Default::default()
        };

        let dtls_conn = DTLSConn::new(datagram_conn, config, is_client, None)
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("fingerprint mismatch") {
                    DtlsError::FingerprintMismatch
                } else if msg.contains("missing peer DTLS certificate") {
                    DtlsError::MissingPeerCertificate
                } else {
                    DtlsError::Dtls(msg)
                }
            })?;

        let state = dtls_conn.connection_state().await;

        // Fail-closed post-handshake verification of peer certificate fingerprint
        let peer_cert_der = state
            .peer_certificates
            .first()
            .ok_or(DtlsError::MissingPeerCertificate)?;
        if !verify_peer_fingerprint(peer_cert_der, &expected_norm) {
            let _ = dtls_conn.close().await;
            return Err(DtlsError::FingerprintMismatch);
        }
        let peer_fingerprint = format_sha256_fingerprint(peer_cert_der);

        // Enforce negotiated SRTP_AES128_CM_HMAC_SHA1_80
        if dtls_conn.selected_srtpprotection_profile()
            != SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80
        {
            let _ = dtls_conn.close().await;
            return Err(DtlsError::UnsupportedSrtpProfile);
        }

        // RFC 5764 §4.2: export 60 bytes via TLS 1.2 PRF with label "EXTRACTOR-dtls_srtp"
        let key_mat = state
            .export_keying_material(DTLS_SRTP_EXPORT_LABEL, &[], DTLS_SRTP_EXPORT_LEN)
            .await
            .map_err(|e| DtlsError::KeyExport(e.to_string()))?;
        if key_mat.len() != DTLS_SRTP_EXPORT_LEN {
            let _ = dtls_conn.close().await;
            return Err(DtlsError::KeyExport(format!(
                "expected {DTLS_SRTP_EXPORT_LEN} bytes, got {}",
                key_mat.len()
            )));
        }

        let srtp_keys = split_dtls_srtp_key_material(&key_mat, role);

        Ok(Self {
            conn: Arc::new(dtls_conn),
            role,
            peer_fingerprint,
            srtp_keys,
        })
    }

    pub fn role(&self) -> DtlsRole {
        self.role
    }

    pub fn peer_fingerprint(&self) -> &str {
        &self.peer_fingerprint
    }

    pub fn srtp_keys(&self) -> &SrtpKeyMaterial {
        &self.srtp_keys
    }

    pub fn conn(&self) -> Arc<DTLSConn> {
        Arc::clone(&self.conn)
    }

    /// Read decrypted DTLS application data (e.g., SCTP packet).
    pub async fn read_app_data(
        &self,
        buf: &mut [u8],
        timeout: Option<Duration>,
    ) -> Result<usize, DtlsError> {
        self.conn
            .read(buf, timeout)
            .await
            .map_err(|e| DtlsError::Dtls(e.to_string()))
    }

    /// Encrypt and write DTLS application data (e.g., SCTP packet).
    pub async fn write_app_data(
        &self,
        data: &[u8],
        timeout: Option<Duration>,
    ) -> Result<usize, DtlsError> {
        self.conn
            .write(data, timeout)
            .await
            .map_err(|e| DtlsError::Dtls(e.to_string()))
    }

    pub async fn close(&self) -> Result<(), DtlsError> {
        self.conn
            .close()
            .await
            .map_err(|e| DtlsError::Dtls(e.to_string()))
    }
}

/// Split 60-byte RFC 5764 `EXTRACTOR-dtls_srtp` output into directional 30-byte `(key || salt)`.
///
/// Layout per RFC 5764 §4.2:
/// - `client_write_key[0..16]`, `server_write_key[16..32]`
/// - `client_write_salt[32..46]`, `server_write_salt[46..60]`
pub fn split_dtls_srtp_key_material(key_mat: &[u8], role: DtlsRole) -> SrtpKeyMaterial {
    let mut local_key = [0u8; SRTP_KEY_MATERIAL_LEN];
    let mut remote_key = [0u8; SRTP_KEY_MATERIAL_LEN];

    match role {
        DtlsRole::Server => {
            local_key[..16].copy_from_slice(&key_mat[16..32]);
            local_key[16..30].copy_from_slice(&key_mat[46..60]);
            remote_key[..16].copy_from_slice(&key_mat[0..16]);
            remote_key[16..30].copy_from_slice(&key_mat[32..46]);
        }
        DtlsRole::Client => {
            local_key[..16].copy_from_slice(&key_mat[0..16]);
            local_key[16..30].copy_from_slice(&key_mat[32..46]);
            remote_key[..16].copy_from_slice(&key_mat[16..32]);
            remote_key[16..30].copy_from_slice(&key_mat[46..60]);
        }
    }

    SrtpKeyMaterial {
        local_key,
        remote_key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tailrtc::srtp::SrtpContext;

    fn spawn_channel_pair() -> (Arc<ChannelDatagramConn>, Arc<ChannelDatagramConn>) {
        let (a_addr, b_addr) = create_dummy_addrs();
        let (client_conn, mut client_out) = ChannelDatagramConn::new(a_addr, b_addr);
        let (server_conn, mut server_out) = ChannelDatagramConn::new(b_addr, a_addr);

        let srv_for_cli = Arc::clone(&server_conn);
        tokio::spawn(async move {
            while let Some(pkt) = client_out.recv().await {
                if !srv_for_cli.push_inbound(pkt) {
                    break;
                }
            }
        });

        let cli_for_srv = Arc::clone(&client_conn);
        tokio::spawn(async move {
            while let Some(pkt) = server_out.recv().await {
                if !cli_for_srv.push_inbound(pkt) {
                    break;
                }
            }
        });

        (client_conn, server_conn)
    }

    #[tokio::test]
    async fn test_dtls_12_handshake_key_export_app_data_and_srtp_roundtrip() {
        let client_id = DtlsIdentity::generate().expect("client identity");
        let server_id = DtlsIdentity::generate().expect("server identity");
        assert_eq!(client_id.fingerprint.len(), 95);
        assert_eq!(server_id.fingerprint.len(), 95);
        assert_ne!(client_id.fingerprint, server_id.fingerprint);

        let (client_conn, server_conn) = spawn_channel_pair();
        let c_fp = client_id.fingerprint.clone();
        let s_fp = server_id.fingerprint.clone();

        let client_fut = DtlsSession::handshake(DtlsRole::Client, &client_id, &s_fp, client_conn);
        let server_fut = DtlsSession::handshake(DtlsRole::Server, &server_id, &c_fp, server_conn);

        let (client_res, server_res) = tokio::join!(client_fut, server_fut);
        let client_sess = client_res.expect("client DTLS handshake");
        let server_sess = server_res.expect("server DTLS handshake");

        assert_eq!(client_sess.peer_fingerprint(), server_id.fingerprint);
        assert_eq!(server_sess.peer_fingerprint(), client_id.fingerprint);
        assert_eq!(
            client_sess.srtp_keys().local_key,
            server_sess.srtp_keys().remote_key
        );
        assert_eq!(
            server_sess.srtp_keys().local_key,
            client_sess.srtp_keys().remote_key
        );

        // Bidirectional DTLS application data round-trip (SCTP carrier)
        let msg = b"dtls-app-data-sctp-payload";
        server_sess
            .write_app_data(msg, Some(Duration::from_secs(2)))
            .await
            .expect("server write");
        let mut rx_buf = [0u8; 128];
        let n = client_sess
            .read_app_data(&mut rx_buf, Some(Duration::from_secs(2)))
            .await
            .expect("client read");
        assert_eq!(&rx_buf[..n], msg);

        // End-to-end SRTP RTP + RTCP round-trip using exported DTLS-SRTP keys
        let mut s_srtp = SrtpContext::new(server_sess.srtp_keys()).unwrap();
        let mut c_srtp = SrtpContext::new(client_sess.srtp_keys()).unwrap();

        let mut rtp = vec![0x80, 0xE8, 0x00, 0x01, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0x78];
        rtp.extend_from_slice(b"Hello TailRTC SRTP!");
        let orig_rtp = rtp.clone();

        s_srtp.protect_rtp(&mut rtp).unwrap();
        assert_eq!(rtp.len(), orig_rtp.len() + 10);
        c_srtp.unprotect_rtp(&mut rtp).unwrap();
        assert_eq!(rtp, orig_rtp);

        let mut rtcp = vec![0u8; 28];
        rtcp[0] = 0x80;
        rtcp[1] = 200;
        rtcp[3] = 6;
        rtcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        let orig_rtcp = rtcp.clone();
        s_srtp.protect_rtcp(&mut rtcp).unwrap();
        c_srtp.unprotect_rtcp(&mut rtcp).unwrap();
        assert_eq!(rtcp, orig_rtcp);

        let _ = client_sess.close().await;
        let _ = server_sess.close().await;
    }

    #[tokio::test]
    async fn test_dtls_fingerprint_mismatch_and_empty_fail_closed() {
        let client_id = DtlsIdentity::generate().unwrap();
        let server_id = DtlsIdentity::generate().unwrap();

        // Empty expected fingerprint fails closed immediately
        let (c1, _) = spawn_channel_pair();
        let err = DtlsSession::handshake(DtlsRole::Client, &client_id, "", c1)
            .await
            .err()
            .expect("empty fp must fail");
        assert!(matches!(err, DtlsError::EmptyExpectedFingerprint));

        // Mismatched peer fingerprint fails closed on server
        let wrong_fp = "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:\
                        00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00";
        let (client_conn, server_conn) = spawn_channel_pair();
        let s_fp = server_id.fingerprint.clone();
        let client_fut = tokio::time::timeout(
            Duration::from_secs(3),
            DtlsSession::handshake(DtlsRole::Client, &client_id, &s_fp, client_conn),
        );
        let server_fut = tokio::time::timeout(
            Duration::from_secs(3),
            DtlsSession::handshake(DtlsRole::Server, &server_id, wrong_fp, server_conn),
        );
        let (_client_res, server_res) = tokio::join!(client_fut, server_fut);
        let server_inner = server_res.expect("server should not hang");
        assert!(server_inner.is_err(), "server must fail closed on fingerprint mismatch");
    }
}
