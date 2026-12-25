"""Fixed Rust sources for the hybrid TLS migration (aegis/remediate/tls_rust.py) and its handshake test.

HELPER replaces `tokio_tungstenite::connect_async` with the same signature. It lists the key exchange groups itself
instead of relying on rustls' `prefer-post-quantum` feature, so the order does not depend on what other crates in the
build enable, and it neither reads nor installs the process-wide rustls provider.

HARNESS is Aegis's own judge: it reads the ClientHello a crate really sends. Only `fn drive(port: u16)`, which makes
the crate connect, is specific to a crate."""

HELPER_PATH = "hybrid_tls.rs"
HELPER = '''\
//! TLS for outgoing WebSocket connections, preferring the hybrid X25519MLKEM768 key exchange.
//!
//! Servers without ML-KEM support still negotiate a classical group. Certificates are checked against the system trust
//! store. The rustls provider is passed explicitly: this crate neither uses nor installs the process-wide default.

use std::{io, sync::Arc};

use rustls::{
    crypto::{
        aws_lc_rs::{self, kx_group},
        CryptoProvider,
    },
    ClientConfig, RootCertStore,
};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, handshake::client::Response, Error},
    Connector, MaybeTlsStream, WebSocketStream,
};

/// Connect like `tokio_tungstenite::connect_async`, with the hybrid key exchange preferred for `wss`.
pub(crate) async fn connect_async<R>(
    request: R,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Response), Error>
where
    R: IntoClientRequest + Unpin,
{
    let request = request.into_client_request()?;
    let connector = match request.uri().scheme_str() {
        Some("wss") => Some(Connector::Rustls(Arc::new(client_config()?))),
        _ => None,
    };
    connect_async_tls_with_config(request, None, false, connector).await
}

fn client_config() -> Result<ClientConfig, io::Error> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(found.certs);
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no usable system root certificates",
        ));
    }
    let provider = CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    };
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}
'''

# (operator, exact text in HELPER, replacement, description). Each text occurs once; each result must still compile.
HELPER_MUTANTS = (
    ("kx-classical-first",
     "            kx_group::X25519MLKEM768,\n            kx_group::X25519,\n",
     "            kx_group::X25519,\n            kx_group::X25519MLKEM768,\n",
     "X25519 listed before the hybrid group"),
    ("kx-drop-hybrid", "            kx_group::X25519MLKEM768,\n", "", "hybrid group not offered"),
    ("kx-drop-x25519", "            kx_group::X25519,\n", "", "no classical X25519 fallback offered"),
    ("kx-drop-p256", "            kx_group::SECP256R1,\n", "", "no P-256 fallback offered"),
    ("kx-drop-p384", "            kx_group::SECP384R1,\n", "", "no P-384 fallback offered"),
    ("tls-config-unused", 'Some("wss") => Some(Connector::Rustls(Arc::new(client_config()?))),',
     'Some("wss") => client_config().map(|_| None)?,', "the hybrid configuration is built but not used"),
)

HARNESS_NAME = "aegis_hybrid_kx"
HARNESS = '''\
//! Added by Aegis-PQC. Checks what this crate puts on the wire: its TLS ClientHello must carry a hybrid X25519MLKEM768
//! key share first, next to a classical X25519 share for servers without ML-KEM support.

use std::{
    io::{ErrorKind, Read},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const X25519_MLKEM768: usize = 0x11ec;
const X25519: usize = 0x001d;
const SECP256R1: usize = 0x0017;
const SECP384R1: usize = 0x0018;

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

/// Body of one extension of a ClientHello handshake message (RFC 8446, section 4.1.2).
fn extension(hello: &[u8], wanted: usize) -> Vec<u8> {
    let mut at = 4 + 2 + 32; // handshake header, legacy version, random
    at += 1 + usize::from(hello[at]); // session id
    at += 2 + u16_at(hello, at); // cipher suites
    at += 1 + usize::from(hello[at]); // compression methods
    if at + 2 > hello.len() {
        return Vec::new();
    }
    let end = at + 2 + u16_at(hello, at);
    at += 2;
    while at < end {
        let (kind, len) = (u16_at(hello, at), u16_at(hello, at + 2));
        at += 4;
        if kind == wanted {
            return hello[at..at + len].to_vec();
        }
        at += len;
    }
    Vec::new()
}

/// Groups the client sends a key for (key_share, extension 51), in order.
fn key_shares(hello: &[u8]) -> Vec<usize> {
    let body = extension(hello, 51);
    let (mut groups, mut at) = (Vec::new(), 2);
    while at < body.len() {
        groups.push(u16_at(&body, at));
        at += 4 + u16_at(&body, at + 2);
    }
    groups
}

/// Groups the client accepts (supported_groups, extension 10), in order.
fn supported_groups(hello: &[u8]) -> Vec<usize> {
    let body = extension(hello, 10);
    (2..body.len())
        .step_by(2)
        .map(|at| u16_at(&body, at))
        .collect()
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).expect("nonblocking");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).expect("blocking");
                return socket;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("the crate opened no connection: {e}"),
        }
    }
}

/// The ClientHello of the first connection `drive` makes to `localhost:port`. The listener then hangs up.
fn client_hello() -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let server = thread::spawn(move || {
        let mut socket = accept(&listener);
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("timeout");
        let mut header = [0; 5];
        socket.read_exact(&mut header).expect("record header");
        assert_eq!(header[0], 22, "expected a TLS handshake record");
        let mut hello = vec![0; u16_at(&header, 3)];
        socket.read_exact(&mut hello).expect("ClientHello");
        hello
    });
    drive(port);
    server.join().expect("no ClientHello")
}

#[test]
fn client_hello_prefers_hybrid_key_share() {
    let hello = client_hello();
    let (shares, groups) = (key_shares(&hello), supported_groups(&hello));
    println!("aegis-kx key_share={shares:?} supported_groups={groups:?}");
    // The extra X25519 share lets classical-only servers answer without another round trip.
    assert_eq!(shares, [X25519_MLKEM768, X25519]);
    assert_eq!(groups.first(), Some(&X25519_MLKEM768));
    for fallback in [X25519, SECP256R1, SECP384R1] {
        assert!(groups.contains(&fallback), "group {fallback:#06x} missing");
    }
}

/// Control: the parser above must tell a classical ClientHello from a hybrid one.
#[test]
fn parser_reads_a_classical_client_hello() {
    let mut hello = vec![0; 38];
    hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]); // no session id, one cipher suite, null compression
    hello.extend([0, 18, 0, 10, 0, 4, 0, 2, 0, 0x1d]); // extensions; supported_groups: x25519
    hello.extend([0, 51, 0, 6, 0, 4, 0, 0x1d, 0, 0]); // key_share: x25519 with an empty key
    assert_eq!(key_shares(&hello), [X25519]);
    assert_eq!(supported_groups(&hello), [X25519]);
}

'''

# For a crate that builds rustls configurations from the aws-lc-rs default provider.
DEFAULT_PROVIDER_DRIVER = '''\
/// Start a handshake with the provider this crate uses, `rustls::crypto::aws_lc_rs::default_provider()`.
fn drive(port: u16) {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = "localhost".try_into().expect("server name");
    let mut client = rustls::ClientConnection::new(config.into(), name).expect("client");
    let mut socket = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.write_tls(&mut socket).expect("write ClientHello");
}
'''
