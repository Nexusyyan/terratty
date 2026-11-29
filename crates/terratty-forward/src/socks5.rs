use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{ForwardError, ForwardResult};
use crate::stats::ForwardMetrics;

/// RFC 1928 SOCKS protocol version 5.
pub const SOCKS_VERSION: u8 = 0x05;

/// RFC 1928 authentication method: no authentication required.
pub const AUTH_NO_AUTH: u8 = 0x00;
/// RFC 1928 authentication reply: no acceptable methods.
pub const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

/// RFC 1928 command: TCP CONNECT.
pub const CMD_CONNECT: u8 = 0x01;

/// RFC 1928 address types.
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// RFC 1928 reply status codes.
pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Perform the RFC 1928 SOCKS5 method negotiation and CONNECT request parsing.
///
/// Supports `NO_AUTH` (`0x00`) and `CONNECT` (`0x01`) for IPv4, IPv6, and
/// Domain Name targets. Returns `(target_host, target_port)`.
///
/// The caller should open the upstream connection and then call
/// [`send_socks5_reply`] with [`REP_SUCCEEDED`] or an appropriate error reply
/// code before relaying payload bytes.
pub async fn negotiate_socks5<S>(stream: &mut S) -> ForwardResult<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Phase 1: Greeting [VER, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let version = header[0];
    let nmethods = header[1] as usize;

    if version != SOCKS_VERSION {
        return Err(ForwardError::Socks5Protocol(format!(
            "unsupported SOCKS version: 0x{version:02x}"
        )));
    }
    if nmethods == 0 {
        stream
            .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
            .await?;
        stream.flush().await?;
        return Err(ForwardError::Socks5UnsupportedAuth);
    }

    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&AUTH_NO_AUTH) {
        stream
            .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
            .await?;
        stream.flush().await?;
        return Err(ForwardError::Socks5UnsupportedAuth);
    }

    stream.write_all(&[SOCKS_VERSION, AUTH_NO_AUTH]).await?;
    stream.flush().await?;

    // Phase 2: Request [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    let req_ver = req_head[0];
    let cmd = req_head[1];
    let rsv = req_head[2];
    let atyp = req_head[3];

    if req_ver != SOCKS_VERSION {
        return Err(ForwardError::Socks5Protocol(format!(
            "invalid request version: 0x{req_ver:02x}"
        )));
    }
    if rsv != 0x00 {
        let _ = send_socks5_reply(stream, REP_GENERAL_FAILURE, unspecified_v4()).await;
        return Err(ForwardError::Socks5Protocol(format!(
            "non-zero reserved byte: 0x{rsv:02x}"
        )));
    }
    if cmd != CMD_CONNECT {
        let _ = send_socks5_reply(stream, REP_COMMAND_NOT_SUPPORTED, unspecified_v4()).await;
        return Err(ForwardError::Socks5UnsupportedCommand(cmd));
    }

    let target_host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let domain_len = len_buf[0] as usize;
            if domain_len == 0 {
                let _ = send_socks5_reply(stream, REP_GENERAL_FAILURE, unspecified_v4()).await;
                return Err(ForwardError::Socks5Protocol(
                    "empty domain name in SOCKS5 request".to_string(),
                ));
            }
            let mut domain_bytes = vec![0u8; domain_len];
            stream.read_exact(&mut domain_bytes).await?;
            let domain = String::from_utf8(domain_bytes).map_err(|_| {
                ForwardError::Socks5Protocol("non-UTF-8 domain name in SOCKS5 request".to_string())
            })?;
            if domain.as_bytes().contains(&0) {
                let _ = send_socks5_reply(stream, REP_GENERAL_FAILURE, unspecified_v4()).await;
                return Err(ForwardError::Socks5Protocol(
                    "NUL byte in SOCKS5 domain name".to_string(),
                ));
            }
            domain
        }
        other => {
            let _ =
                send_socks5_reply(stream, REP_ADDRESS_TYPE_NOT_SUPPORTED, unspecified_v4()).await;
            return Err(ForwardError::Socks5UnsupportedAddressType(other));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    Ok((target_host, target_port))
}

/// Write an RFC 1928 SOCKS5 reply packet with the given status code and bound address.
pub async fn send_socks5_reply<S>(
    stream: &mut S,
    reply_code: u8,
    bind_addr: SocketAddr,
) -> ForwardResult<()>
where
    S: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS_VERSION);
    buf.push(reply_code);
    buf.push(0x00);

    match bind_addr.ip() {
        IpAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&bind_addr.port().to_be_bytes());

    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

/// Stream wrapper that increments atomic TX/RX counters on every read/write chunk.
///
/// Reads from the wrapped local-side stream count as outbound TX bytes (heading
/// into the SSH tunnel), and writes to the local-side stream count as inbound RX
/// bytes (arriving from the SSH tunnel).
struct CountingStream<'a, S> {
    inner: &'a mut S,
    metrics: Arc<ForwardMetrics>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let read_len = buf.filled().len().saturating_sub(before);
            if read_len > 0 {
                self.metrics.add_tx(read_len as u64);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &res
            && *written > 0
        {
            self.metrics.add_rx(*written as u64);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Relay data bidirectionally between `local_side` and `tunnel_side` via
/// `tokio::io::copy_bidirectional`, updating `metrics` atomically in real time.
///
/// Returns `(tx_bytes, rx_bytes)` copied on this connection.
pub async fn relay_bidirectional<A, B>(
    local_side: &mut A,
    tunnel_side: &mut B,
    metrics: &Arc<ForwardMetrics>,
) -> ForwardResult<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut counted_local = CountingStream {
        inner: local_side,
        metrics: Arc::clone(metrics),
    };
    let (tx, rx) = tokio::io::copy_bidirectional(&mut counted_local, tunnel_side).await?;
    Ok((tx, rx))
}

fn unspecified_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks5_negotiates_ipv4_ipv6_and_domain() {
        // IPv4 target 127.0.0.1:8080
        {
            let (mut client, mut server) = tokio::io::duplex(256);
            let server_task = tokio::spawn(async move {
                let target = negotiate_socks5(&mut server).await?;
                send_socks5_reply(
                    &mut server,
                    REP_SUCCEEDED,
                    SocketAddr::from(([127, 0, 0, 1], 1080)),
                )
                .await?;
                Ok::<_, ForwardError>(target)
            });

            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x05, 0x00]);

            let port = 8080u16.to_be_bytes();
            client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[0..4], [0x05, REP_SUCCEEDED, 0x00, ATYP_IPV4]);

            let (host, port) = server_task.await.unwrap().unwrap();
            assert_eq!(host, "127.0.0.1");
            assert_eq!(port, 8080);
        }

        // Domain target example.internal:443
        {
            let (mut client, mut server) = tokio::io::duplex(256);
            let server_task = tokio::spawn(async move { negotiate_socks5(&mut server).await });

            client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x05, 0x00]);

            let domain = b"example.internal";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
            req.extend_from_slice(domain);
            req.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&req).await.unwrap();

            let (host, port) = server_task.await.unwrap().unwrap();
            assert_eq!(host, "example.internal");
            assert_eq!(port, 443);
        }

        // IPv6 target [::1]:9090
        {
            let (mut client, mut server) = tokio::io::duplex(256);
            let server_task = tokio::spawn(async move { negotiate_socks5(&mut server).await });

            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x05, 0x00]);

            let mut req = vec![0x05, 0x01, 0x00, 0x04];
            req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            req.extend_from_slice(&9090u16.to_be_bytes());
            client.write_all(&req).await.unwrap();

            let (host, port) = server_task.await.unwrap().unwrap();
            assert_eq!(host, "::1");
            assert_eq!(port, 9090);
        }
    }

    #[tokio::test]
    async fn socks5_rejects_unsupported_auth_and_command() {
        // Unsupported auth (only user/pass 0x02 offered)
        {
            let (mut client, mut server) = tokio::io::duplex(64);
            let server_task = tokio::spawn(async move { negotiate_socks5(&mut server).await });

            client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut rep = [0u8; 2];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep, [0x05, AUTH_NO_ACCEPTABLE]);

            let err = server_task.await.unwrap().unwrap_err();
            assert!(matches!(err, ForwardError::Socks5UnsupportedAuth));
        }

        // Unsupported command (UDP ASSOCIATE 0x03)
        {
            let (mut client, mut server) = tokio::io::duplex(64);
            let server_task = tokio::spawn(async move { negotiate_socks5(&mut server).await });

            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut auth_rep = [0u8; 2];
            client.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x05, 0x00]);

            client
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            client.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], REP_COMMAND_NOT_SUPPORTED);

            let err = server_task.await.unwrap().unwrap_err();
            assert!(matches!(err, ForwardError::Socks5UnsupportedCommand(0x03)));
        }
    }
}
