use crate::{
    bail,
    bytes_codec::{frame_header_len, write_frame_header, BytesCodec},
    config::Socks5Server,
    proxy::Proxy,
    ResultType,
};
use anyhow::Context as AnyhowCtx;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use protobuf::Message;
use sodiumoxide::crypto::{
    box_, generichash,
    secretbox::{self, Key, Nonce},
};
use std::{
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpListener, TcpSocket, ToSocketAddrs},
};
use tokio_socks::IntoTargetAddr;
use tokio_util::codec::Framed;

/// Initial read/write buffer capacity for Framed TCP streams (512 KiB).
/// Avoids repeated small 8 KiB reads/reallocations for 2K/4K frames and file chunks.
pub const FRAMED_BUFFER_CAPACITY: usize = 512 * 1024;
/// Flush automatically when batched `feed()` writes accumulate >= 1 MiB.
const WRITE_FLUSH_HIGH_WATER_BYTES: usize = 1024 * 1024;

pub trait TcpStreamTrait: AsyncRead + AsyncWrite + Unpin {}
pub struct DynTcpStream(pub Box<dyn TcpStreamTrait + Send + Sync>);

/// The newest key exchange version this build speaks. Version 0 is the original scheme, and
/// what an absent field means: one key for both directions. Version 1 splits the exchanged key
/// into one per direction, the way Noise splits its cipher states after the handshake, binds
/// the handshake transcript into both, and keeps the nonce layout.
pub const KX_VERSION_LATEST: u32 = 1;

/// Prefix of what the server signs as `KxParams`. The same key signs other messages, and a
/// protobuf carries no type of its own, so the prefix is what keeps them apart.
pub const KX_PARAMS_DOMAIN: &[u8] = b"rdkx-params";

/// The version to run against a peer that advertised `advertised`: the highest both sides
/// support.
#[inline]
pub fn kx_version_for(advertised: u32) -> u32 {
    advertised.min(KX_VERSION_LATEST)
}

const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;

/// What both sides saw during the key exchange, each from its own side of the wire, mixed
/// into the split keys.
pub struct KxTranscript<'a> {
    /// The ephemeral public key of the side that sent the sealed key.
    pub initiator_pk: &'a [u8],
    /// The ephemeral public key the sealed key was sealed to.
    pub responder_pk: &'a [u8],
    /// The version the responder advertised: what it sent, what the initiator received.
    pub advertised: u32,
    /// The version the initiator picked.
    pub picked: u32,
}

/// The sending key, the send and receive counters, and the receiving key where it differs.
#[derive(Clone)]
pub struct Encrypt(pub Key, pub u64, pub u64, Option<Key>);

pub struct FramedStream(
    pub Framed<DynTcpStream, BytesCodec>,
    pub SocketAddr,
    pub Option<Encrypt>,
    pub u64,
);

impl Deref for FramedStream {
    type Target = Framed<DynTcpStream, BytesCodec>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FramedStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for DynTcpStream {
    type Target = Box<dyn TcpStreamTrait + Send + Sync>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DynTcpStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub(crate) fn new_socket(addr: std::net::SocketAddr, reuse: bool) -> Result<TcpSocket, std::io::Error> {
    let socket = match addr {
        std::net::SocketAddr::V4(..) => TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    if reuse {
        // windows has no reuse_port, but its reuse_address
        // almost equals to unix's reuse_port + reuse_address,
        // though may introduce nondeterministic behavior
        // illumos has no support for SO_REUSEPORT
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuseport(true).ok();
        socket.set_reuseaddr(true).ok();
    }
    socket.bind(addr)?;
    Ok(socket)
}

#[inline]
fn write_msg_into_bytes_mut(
    msg: &impl Message,
    plain_len: usize,
    buf: &mut BytesMut,
) -> ResultType<()> {
    let payload_pos = buf.len();
    buf.put_bytes(0, plain_len);
    let write_res = {
        let mut os =
            protobuf::CodedOutputStream::bytes(&mut buf[payload_pos..payload_pos + plain_len]);
        msg.write_to_with_cached_sizes(&mut os)
            .and_then(|()| os.flush())
            .map(|()| os.total_bytes_written() as usize)
    };
    match write_res {
        Ok(written) if written == plain_len => Ok(()),
        Ok(_) => {
            buf.truncate(payload_pos);
            bail!("protobuf serialized length mismatch");
        }
        Err(err) => {
            buf.truncate(payload_pos);
            Err(err.into())
        }
    }
}

impl FramedStream {
    pub async fn new<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        let mut last_error = None;
        for remote_addr in lookup_host(&remote_addr).await? {
            let local = if let Some(addr) = local_addr {
                addr
            } else {
                crate::config::Config::get_any_listen_addr(remote_addr.is_ipv4())
            };
            let result: ResultType<_> = async {
                let socket = new_socket(local, true)?;
                Ok(super::timeout(ms_timeout, socket.connect(remote_addr)).await??)
            }
            .await;
            match result {
                Ok(stream) => {
                    stream.set_nodelay(true).ok();
                    let addr = stream.local_addr()?;
                    return Ok(Self(
                        Framed::with_capacity(
                            DynTcpStream(Box::new(stream)),
                            BytesCodec::new(),
                            FRAMED_BUFFER_CAPACITY,
                        ),
                        addr,
                        None,
                        0,
                    ));
                }
                Err(err) => last_error = Some(err),
            }
        }
        if let Some(err) = last_error {
            let message = format!("Failed to connect to {remote_addr}: {err}");
            return Err(err.context(message));
        }
        bail!(format!("Failed to connect to {remote_addr}"));
    }

    pub async fn connect<'t, T>(
        target: T,
        local_addr: Option<SocketAddr>,
        proxy_conf: &Socks5Server,
        ms_timeout: u64,
    ) -> ResultType<Self>
    where
        T: IntoTargetAddr<'t>,
    {
        let proxy = Proxy::from_conf(proxy_conf, Some(ms_timeout))?;
        proxy.connect::<T>(target, local_addr).await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.1
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.3 = ms;
    }

    pub fn from(stream: impl TcpStreamTrait + Send + Sync + 'static, addr: SocketAddr) -> Self {
        Self(
            Framed::with_capacity(
                DynTcpStream(Box::new(stream)),
                BytesCodec::new(),
                FRAMED_BUFFER_CAPACITY,
            ),
            addr,
            None,
            0,
        )
    }

    pub fn set_raw(&mut self) {
        self.0.codec_mut().set_raw();
        self.2 = None;
    }

    pub fn is_secured(&self) -> bool {
        self.2.is_some()
    }

    /// Encode and encrypt `msg` directly into the Framed write buffer without flushing.
    /// Zero intermediate protobuf/ciphertext Vec allocations; call `flush()` to transmit.
    #[inline]
    pub async fn feed(&mut self, msg: &impl Message) -> ResultType<()> {
        let plain_len = msg.compute_size() as usize;
        let is_raw = self.0.codec().is_raw();
        if is_raw {
            let buf = self.0.write_buffer_mut();
            let rollback_len = buf.len();
            buf.reserve(plain_len);
            if let Err(err) = write_msg_into_bytes_mut(msg, plain_len, buf) {
                buf.truncate(rollback_len);
                return Err(err);
            }
        } else if let Some(key) = self.2.as_mut() {
            let cipher_len = plain_len
                .checked_add(secretbox::MACBYTES)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Overflow"))?;
            let header_len = frame_header_len(cipher_len)?;
            let buf = self.0.write_buffer_mut();
            let rollback_len = buf.len();
            buf.reserve(header_len + cipher_len);
            write_frame_header(cipher_len, buf)?;
            let tag_pos = buf.len();
            buf.put_bytes(0, secretbox::MACBYTES);
            let payload_pos = buf.len();
            if let Err(err) = write_msg_into_bytes_mut(msg, plain_len, buf) {
                buf.truncate(rollback_len);
                return Err(err);
            }
            let tag = key.seal_in_place(&mut buf[payload_pos..]);
            buf[tag_pos..payload_pos].copy_from_slice(&tag.0);
        } else {
            let header_len = frame_header_len(plain_len)?;
            let buf = self.0.write_buffer_mut();
            let rollback_len = buf.len();
            buf.reserve(header_len + plain_len);
            write_frame_header(plain_len, buf)?;
            if let Err(err) = write_msg_into_bytes_mut(msg, plain_len, buf) {
                buf.truncate(rollback_len);
                return Err(err);
            }
        }
        if self.0.write_buffer().len() >= WRITE_FLUSH_HIGH_WATER_BYTES {
            self.flush().await?;
        }
        Ok(())
    }

    /// Frame and encrypt raw bytes directly into the Framed write buffer without flushing.
    #[inline]
    pub async fn feed_raw_slice(&mut self, msg: &[u8]) -> ResultType<()> {
        let is_raw = self.0.codec().is_raw();
        if is_raw {
            let buf = self.0.write_buffer_mut();
            buf.reserve(msg.len());
            buf.put_slice(msg);
        } else if let Some(key) = self.2.as_mut() {
            let cipher_len = msg
                .len()
                .checked_add(secretbox::MACBYTES)
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "Overflow"))?;
            let header_len = frame_header_len(cipher_len)?;
            let buf = self.0.write_buffer_mut();
            buf.reserve(header_len + cipher_len);
            write_frame_header(cipher_len, buf)?;
            let tag_pos = buf.len();
            buf.put_bytes(0, secretbox::MACBYTES);
            let payload_pos = buf.len();
            buf.put_slice(msg);
            let tag = key.seal_in_place(&mut buf[payload_pos..]);
            buf[tag_pos..payload_pos].copy_from_slice(&tag.0);
        } else {
            let header_len = frame_header_len(msg.len())?;
            let buf = self.0.write_buffer_mut();
            buf.reserve(header_len + msg.len());
            write_frame_header(msg.len(), buf)?;
            buf.put_slice(msg);
        }
        if self.0.write_buffer().len() >= WRITE_FLUSH_HIGH_WATER_BYTES {
            self.flush().await?;
        }
        Ok(())
    }

    #[inline]
    pub async fn feed_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        self.feed_raw_slice(&msg).await
    }

    /// Flush all pending framed messages to the underlying TCP socket.
    #[inline]
    pub async fn flush(&mut self) -> ResultType<()> {
        if self.0.write_buffer().is_empty() {
            return Ok(());
        }
        if self.3 > 0 {
            super::timeout(self.3, self.0.flush()).await??;
        } else {
            self.0.flush().await?;
        }
        Ok(())
    }

    #[inline]
    pub async fn send(&mut self, msg: &impl Message) -> ResultType<()> {
        self.feed(msg).await?;
        self.flush().await
    }

    #[inline]
    pub async fn send_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        self.feed_raw_slice(&msg).await?;
        self.flush().await
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: Bytes) -> ResultType<()> {
        if self.3 > 0 {
            super::timeout(self.3, self.0.send(bytes)).await??;
        } else {
            self.0.send(bytes).await?;
        }
        Ok(())
    }

    #[inline]
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        let mut res = self.0.next().await;
        if let Some(Ok(bytes)) = res.as_mut() {
            if let Some(key) = self.2.as_mut() {
                if let Err(err) = key.dec(bytes) {
                    return Some(Err(err));
                }
            }
        }
        res
    }

    #[inline]
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = super::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }

    pub fn set_key(&mut self, key: Key) {
        self.2 = Some(Encrypt::new(key));
    }

    pub fn set_key_split(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &KxTranscript,
    ) -> ResultType<()> {
        self.2 = Some(Encrypt::new_split(key, is_initiator, t)?);
        Ok(())
    }

    fn get_nonce(seqnum: u64) -> Nonce {
        let mut nonce = Nonce([0u8; secretbox::NONCEBYTES]);
        nonce.0[..std::mem::size_of_val(&seqnum)].copy_from_slice(&seqnum.to_le_bytes());
        nonce
    }
}

const DEFAULT_BACKLOG: u32 = 128;

pub async fn new_listener<T: ToSocketAddrs>(addr: T, reuse: bool) -> ResultType<TcpListener> {
    if !reuse {
        Ok(TcpListener::bind(addr).await?)
    } else {
        let addr = lookup_host(&addr)
            .await?
            .next()
            .context("could not resolve to any address")?;
        new_socket(addr, true)?
            .listen(DEFAULT_BACKLOG)
            .map_err(anyhow::Error::msg)
    }
}

pub async fn listen_any(port: u16) -> ResultType<TcpListener> {
    if let Ok(mut socket) = TcpSocket::new_v6() {
        #[cfg(unix)]
        {
            // illumos has no support for SO_REUSEPORT
            #[cfg(not(target_os = "illumos"))]
            socket.set_reuseport(true).ok();
            socket.set_reuseaddr(true).ok();
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            let raw_fd = socket.into_raw_fd();
            let sock2 = unsafe { socket2::Socket::from_raw_fd(raw_fd) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_fd(sock2.into_raw_fd()) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::prelude::{FromRawSocket, IntoRawSocket};
            let raw_socket = socket.into_raw_socket();
            let sock2 = unsafe { socket2::Socket::from_raw_socket(raw_socket) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_socket(sock2.into_raw_socket()) };
        }
        if socket
            .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            .is_ok()
        {
            if let Ok(l) = socket.listen(DEFAULT_BACKLOG) {
                return Ok(l);
            }
        }
    }
    Ok(new_socket(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        true,
    )?
    .listen(DEFAULT_BACKLOG)?)
}

impl Unpin for DynTcpStream {}

impl AsyncRead for DynTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl AsyncWrite for DynTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl<R: AsyncRead + AsyncWrite + Unpin> TcpStreamTrait for R {}

impl Encrypt {
    pub fn new(key: Key) -> Self {
        Self(key, 0, 0, None)
    }

    /// Version 1: the initiator, the side that sent the sealed key, sends under one subkey and
    /// receives under the other; the responder the reverse.
    pub fn new_split(key: Key, is_initiator: bool, t: &KxTranscript) -> ResultType<Self> {
        let initiator = Self::derive_subkey(&key, KX_SPLIT_INITIATOR, t)?;
        let responder = Self::derive_subkey(&key, KX_SPLIT_RESPONDER, t)?;
        Ok(if is_initiator {
            Self(initiator, 0, 0, Some(responder))
        } else {
            Self(responder, 0, 0, Some(initiator))
        })
    }

    fn derive_subkey(key: &Key, direction: u8, t: &KxTranscript) -> ResultType<Key> {
        if t.initiator_pk.len() != box_::PUBLICKEYBYTES
            || t.responder_pk.len() != box_::PUBLICKEYBYTES
        {
            bail!("key exchange transcript has a public key of the wrong length");
        }
        let failed = |_| anyhow::anyhow!("key derivation failed");
        let mut h =
            generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
        for part in [
            KX_SPLIT_CONTEXT,
            &[direction],
            &t.advertised.to_le_bytes(),
            &t.picked.to_le_bytes(),
            t.initiator_pk,
            t.responder_pk,
        ] {
            h.update(part).map_err(failed)?;
        }
        let mut subkey = [0u8; secretbox::KEYBYTES];
        subkey.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
        Ok(Key(subkey))
    }

    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.2 += 1;
        if bytes.len() < secretbox::MACBYTES {
            return Err(Error::new(ErrorKind::Other, "decryption error"));
        }
        let nonce = FramedStream::get_nonce(self.2);
        let mut tag_bytes = [0u8; secretbox::MACBYTES];
        tag_bytes.copy_from_slice(&bytes[..secretbox::MACBYTES]);
        let tag = secretbox::Tag(tag_bytes);
        let key = self.3.as_ref().unwrap_or(&self.0);
        match secretbox::open_detached(&mut bytes[secretbox::MACBYTES..], &tag, &nonce, key) {
            Ok(()) => {
                bytes.advance(secretbox::MACBYTES);
                Ok(())
            }
            Err(()) => Err(Error::new(ErrorKind::Other, "decryption error")),
        }
    }

    #[inline]
    pub fn seal_in_place(&mut self, data: &mut [u8]) -> secretbox::Tag {
        self.1 += 1;
        let nonce = FramedStream::get_nonce(self.1);
        secretbox::seal_detached(data, &nonce, &self.0)
    }

    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.1 += 1;
        let nonce = FramedStream::get_nonce(self.1);
        secretbox::seal(data, &nonce, &self.0)
    }

    pub fn decode(
        symmetric_data: &[u8],
        their_pk_b: &[u8],
        our_sk_b: &box_::SecretKey,
    ) -> ResultType<Key> {
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            anyhow::bail!("Handshake failed: pk length {}", their_pk_b.len());
        }
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let mut pk_ = [0u8; box_::PUBLICKEYBYTES];
        pk_[..].copy_from_slice(their_pk_b);
        let their_pk_b = box_::PublicKey(pk_);
        let symmetric_key = box_::open(symmetric_data, &nonce, &their_pk_b, &our_sk_b)
            .map_err(|_| anyhow::anyhow!("Handshake failed: box decryption failure"))?;
        if symmetric_key.len() != secretbox::KEYBYTES {
            anyhow::bail!("Handshake failed: invalid secret key length from peer");
        }
        let mut key = [0u8; secretbox::KEYBYTES];
        key[..].copy_from_slice(&symmetric_key);
        Ok(Key(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIATOR_PK: [u8; 32] = [1u8; 32];
    const RESPONDER_PK: [u8; 32] = [2u8; 32];

    fn transcript(advertised: u32) -> KxTranscript<'static> {
        KxTranscript {
            initiator_pk: &INITIATOR_PK,
            responder_pk: &RESPONDER_PK,
            advertised,
            picked: KX_VERSION_LATEST,
        }
    }

    fn seal_and_open(a: &mut Encrypt, b: &mut Encrypt, msg: &[u8]) -> Vec<u8> {
        let sealed = a.enc(msg);
        let mut buf = BytesMut::from(&sealed[..]);
        b.dec(&mut buf).unwrap();
        assert_eq!(&buf[..], msg);
        sealed
    }

    #[test]
    fn test_v0_shares_one_key_across_directions() {
        let key = secretbox::gen_key();
        let (mut initiator, mut responder) = (Encrypt::new(key.clone()), Encrypt::new(key));
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_eq!(sent, back);
    }

    // Fixed bytes: the version 0 frame is what released peers send, and the subkeys are the ones
    // hbbs's own copy of this code pins, so a change here breaks the wire, not just this test.
    #[test]
    fn test_wire_vectors() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let key = Key([0x11u8; 32]);
        assert_eq!(
            hex(&Encrypt::new(key.clone()).enc(b"hello")),
            "3b768f827fdcc4af555b9e42533be6611e2c333481"
        );
        let mut t = KxTranscript {
            initiator_pk: &[0x22u8; 32],
            responder_pk: &[0x33u8; 32],
            advertised: 1,
            picked: 1,
        };
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key.clone(), true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"
        );
        // With the two versions equal, swapping their order in the derivation would go unseen.
        t.advertised = 3;
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key, true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"
        );
    }

    #[test]
    fn test_split_directions_use_different_keys() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut initiator = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut responder = Encrypt::new_split(key.clone(), false, &t).unwrap();
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_ne!(sent, back);
        // Neither direction's key is the exchanged key itself, so a version 0 peer cannot be
        // paired with a split one by accident.
        let mut v0 = Encrypt::new(key);
        let mut buf = BytesMut::from(&sent[..]);
        assert!(v0.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_roles_must_differ() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut a = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut b = Encrypt::new_split(key, true, &t).unwrap();
        let sealed = a.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(b.dec(&mut buf).is_err());
    }

    #[test]
    fn test_kx_version_for_picks_the_highest_shared() {
        assert_eq!(kx_version_for(0), 0);
        assert_eq!(kx_version_for(1), 1);
        assert_eq!(kx_version_for(KX_VERSION_LATEST), KX_VERSION_LATEST);
        assert_eq!(kx_version_for(KX_VERSION_LATEST + 7), KX_VERSION_LATEST);
    }

    #[test]
    fn test_split_binds_the_transcript() {
        let key = secretbox::gen_key();
        // The two sides put different advertisements into the transcript.
        let mut initiator =
            Encrypt::new_split(key.clone(), true, &transcript(KX_VERSION_LATEST + 1)).unwrap();
        let mut responder = Encrypt::new_split(key, false, &transcript(KX_VERSION_LATEST)).unwrap();
        let sealed = initiator.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(responder.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_rejects_a_short_public_key() {
        let t = KxTranscript {
            initiator_pk: &[1u8; 31],
            responder_pk: &RESPONDER_PK,
            advertised: KX_VERSION_LATEST,
            picked: KX_VERSION_LATEST,
        };
        assert!(Encrypt::new_split(secretbox::gen_key(), true, &t).is_err());
    }

    #[test]
    fn test_in_place_seal_and_open_wire_compatible_with_standard_secretbox() {
        let key = secretbox::gen_key();
        let mut enc_inplace = Encrypt::new(key.clone());
        let mut enc_legacy = Encrypt::new(key.clone());
        let mut dec_inplace = Encrypt::new(key.clone());

        for &len in &[0usize, 1, 17, 4096, 65536, 512 * 1024] {
            let plain: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) ^ 0xA5) as u8).collect();
            let legacy_ct = enc_legacy.enc(&plain);

            let mut wire = BytesMut::with_capacity(secretbox::MACBYTES + len);
            wire.put_bytes(0, secretbox::MACBYTES);
            wire.put_slice(&plain);
            let tag = enc_inplace.seal_in_place(&mut wire[secretbox::MACBYTES..]);
            wire[..secretbox::MACBYTES].copy_from_slice(&tag.0);

            // Bit-for-bit identical ciphertext & MAC tag to secretbox::seal.
            assert_eq!(&wire[..], &legacy_ct[..], "mismatch at len={len}");

            // Legacy secretbox::open decrypts our detached ciphertext.
            let nonce = FramedStream::get_nonce(enc_inplace.1);
            let legacy_opened = secretbox::open(&wire, &nonce, &key).unwrap();
            assert_eq!(legacy_opened, plain);

            // In-place Encrypt::dec decrypts legacy ciphertext cleanly.
            let mut recv_buf = BytesMut::from(&legacy_ct[..]);
            dec_inplace.dec(&mut recv_buf).unwrap();
            assert_eq!(&recv_buf[..], &plain[..]);
        }

        // Tampered ciphertext/tag must fail decryption cleanly.
        let mut tampered = BytesMut::from(&enc_legacy.enc(b"tamper-check")[..]);
        tampered[0] ^= 0x01;
        assert!(dec_inplace.dec(&mut tampered).is_err());

        // Short frame (< MACBYTES, > 1) must fail cleanly without panicking.
        let mut short = BytesMut::from(&[0u8; 4][..]);
        assert!(dec_inplace.dec(&mut short).is_err());
    }

    #[test]
    fn test_write_msg_into_bytes_mut_matches_write_to_bytes() {
        use crate::rendezvous_proto::{PeerDiscovery, RendezvousMessage};
        for size in [0usize, 32, 8192, 256 * 1024] {
            let mut msg = RendezvousMessage::new();
            msg.set_peer_discovery(PeerDiscovery {
                cmd: "ping".to_owned(),
                hostname: "x".repeat(size),
                ..Default::default()
            });
            let expected = msg.write_to_bytes().unwrap();
            let plain_len = msg.compute_size() as usize;
            let mut buf = BytesMut::with_capacity(plain_len);
            write_msg_into_bytes_mut(&msg, plain_len, &mut buf).unwrap();
            assert_eq!(&buf[..], &expected[..], "mismatch at size={size}");
        }
    }

    #[test]
    #[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
    fn bench_protobuf_serialize_bytes_mut_ab() {
        use crate::rendezvous_proto::{PeerDiscovery, RendezvousMessage};
        use std::time::Instant;
        let mut msg = RendezvousMessage::new();
        msg.set_peer_discovery(PeerDiscovery {
            cmd: "pong".to_owned(),
            hostname: "workstation-01".to_owned(),
            platform: "Linux".to_owned(),
            ..Default::default()
        });
        const ITERS: usize = 100_000;
        let mut buf = BytesMut::with_capacity(1024);

        let t0 = Instant::now();
        for _ in 0..ITERS {
            buf.clear();
            let _plain_len = msg.compute_size();
            msg.write_to_writer(&mut (&mut buf).writer()).unwrap();
        }
        let legacy_ns = t0.elapsed().as_nanos() as f64 / ITERS as f64;

        let t1 = Instant::now();
        for _ in 0..ITERS {
            buf.clear();
            let plain_len = msg.compute_size() as usize;
            write_msg_into_bytes_mut(&msg, plain_len, &mut buf).unwrap();
        }
        let fast_ns = t1.elapsed().as_nanos() as f64 / ITERS as f64;
        println!(
            "[BENCH protobuf serialize small msg] legacy_writer_8k={legacy_ns:.1} ns | direct_bytes={fast_ns:.1} ns | speedup={:.2}x",
            legacy_ns / fast_ns.max(1e-9)
        );
    }

    #[tokio::test]
    async fn test_framed_stream_feed_flush_batched_encrypted_roundtrip() {
        use crate::rendezvous_proto::{PeerDiscovery, RendezvousMessage};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key = secretbox::gen_key();
        let key_srv = key.clone();

        let server = tokio::spawn(async move {
            let (sock, peer_addr) = listener.accept().await.unwrap();
            sock.set_nodelay(true).unwrap();
            let mut stream = FramedStream::from(sock, peer_addr);
            stream.set_key(key_srv);
            let mut received = Vec::new();
            for _ in 0..8 {
                let raw = stream.next().await.unwrap().unwrap();
                let msg = RendezvousMessage::parse_from_tokio_bytes(&raw.freeze()).unwrap();
                received.push(msg);
            }
            received
        });

        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.set_nodelay(true).unwrap();
        let mut client = FramedStream::from(sock, addr);
        client.set_key(key);

        for i in 0..8 {
            let mut msg = RendezvousMessage::new();
            msg.set_peer_discovery(PeerDiscovery {
                cmd: format!("cmd-{i}"),
                hostname: "a".repeat(if i == 7 { 256 * 1024 } else { 64 }),
                ..Default::default()
            });
            client.feed(&msg).await.unwrap();
        }
        client.flush().await.unwrap();

        let received = server.await.unwrap();
        assert_eq!(received.len(), 8);
        for (i, msg) in received.into_iter().enumerate() {
            let pd = msg.peer_discovery();
            assert_eq!(pd.cmd, format!("cmd-{i}"));
            assert_eq!(pd.hostname.len(), if i == 7 { 256 * 1024 } else { 64 });
        }
    }

    #[tokio::test]
    #[ignore]
    async fn bench_framed_stream_zero_copy_vs_legacy() {
        use std::time::Instant;
        let key = secretbox::gen_key();

        for &(label, payload_len, frames, batch) in &[
            ("64KiB_4K_Pframe", 64 * 1024usize, 4000usize, 4usize),
            ("512KiB_4K_Iframe_or_File", 512 * 1024usize, 500usize, 4usize),
        ] {
            let payload = vec![0x5Au8; payload_len];
            let total_bytes = (payload_len * frames) as f64;

            // --- Legacy baseline: 8 KiB Framed + secretbox::seal/open + per-frame send/flush ---
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let key_r = key.clone();
            let rx_legacy = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                sock.set_nodelay(true).unwrap();
                let mut framed = Framed::new(DynTcpStream(Box::new(sock)), BytesCodec::new());
                let mut seq = 0u64;
                for _ in 0..frames {
                    let mut raw = framed.next().await.unwrap().unwrap();
                    seq += 1;
                    let nonce = FramedStream::get_nonce(seq);
                    let plain = secretbox::open(&raw, &nonce, &key_r).unwrap();
                    raw.clear();
                    raw.put_slice(&plain);
                    assert_eq!(raw.len(), payload_len);
                }
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            sock.set_nodelay(true).unwrap();
            let mut framed = Framed::new(DynTcpStream(Box::new(sock)), BytesCodec::new());
            let mut enc = Encrypt::new(key.clone());
            let t0 = Instant::now();
            for _ in 0..frames {
                let sealed = enc.enc(&payload);
                framed.send(Bytes::from(sealed)).await.unwrap();
            }
            rx_legacy.await.unwrap();
            let legacy_dt = t0.elapsed();
            let legacy_mbps = (total_bytes / (1024.0 * 1024.0)) / legacy_dt.as_secs_f64();

            // --- Optimized: 512 KiB Framed + in-place seal_detached/open_detached + feed/flush ---
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let key_r = key.clone();
            let rx_opt = tokio::spawn(async move {
                let (sock, peer_addr) = listener.accept().await.unwrap();
                sock.set_nodelay(true).unwrap();
                let mut stream = FramedStream::from(sock, peer_addr);
                stream.set_key(key_r);
                for _ in 0..frames {
                    let raw = stream.next().await.unwrap().unwrap();
                    assert_eq!(raw.len(), payload_len);
                }
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            sock.set_nodelay(true).unwrap();
            let mut client = FramedStream::from(sock, addr);
            client.set_key(key.clone());
            let t1 = Instant::now();
            for i in 0..frames {
                client.feed_raw_slice(&payload).await.unwrap();
                if (i + 1) % batch == 0 || i + 1 == frames {
                    client.flush().await.unwrap();
                }
            }
            rx_opt.await.unwrap();
            let opt_dt = t1.elapsed();
            let opt_mbps = (total_bytes / (1024.0 * 1024.0)) / opt_dt.as_secs_f64();

            println!(
                "[BENCH tcp {label}] legacy: {:.1} MiB/s ({:.1} us/frame) | optimized: {:.1} MiB/s ({:.1} us/frame) | speedup: {:.2}x",
                legacy_mbps,
                legacy_dt.as_secs_f64() * 1e6 / frames as f64,
                opt_mbps,
                opt_dt.as_secs_f64() * 1e6 / frames as f64,
                opt_mbps / legacy_mbps
            );
        }
    }
}
