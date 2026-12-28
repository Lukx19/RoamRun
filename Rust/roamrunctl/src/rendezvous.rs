//! Single-attempt rendezvous on a private ZeroTier IPv4. Both computers dial
//! out. Only the phone IP is accepted as an Apple client. No destination is
//! supplied over the wire. The relay has no private introduction keys.
use crate::{
    wire,
    zerotier::{Computer, Route},
};
use ed25519_dalek::{Signature, VerifyingKey};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as Stream};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(600);
const AUTH: Duration = Duration::from_secs(6);
const HOST: u8 = 1;
const NEAR: u8 = 2;
const APPLE: u8 = 3;
const FORWARD: u8 = 5;
const OK: u8 = 1;
const READY: u8 = 2;

fn transcript(role: u8, addr: Ipv4Addr, challenge: &[u8; 32]) -> Vec<u8> {
    [
        b"roamrun-join-v1\0".as_slice(),
        &[role],
        &addr.octets(),
        challenge,
    ]
    .concat()
}

fn join(z: &Route, role: u8) -> Result<TcpStream, String> {
    z.check()?;
    let relay = z.relay().ok_or("missing relay")?;
    let remote = SocketAddr::from((relay.ip, wire::PORT));
    let mut socket =
        TcpStream::connect_timeout(&remote, AUTH).map_err(|_| "private rendezvous unavailable")?;
    if socket.local_addr().map_err(|e| e.to_string())?.ip() != z.own().ip {
        return Err("unexpected ZeroTier source".into());
    }
    let mut handshake = || -> io::Result<()> {
        socket.set_read_timeout(Some(AUTH))?;
        socket.set_write_timeout(Some(AUTH))?;
        socket.write_all(&[role])?;
        let mut nonce = [0; 32];
        socket.read_exact(&mut nonce)?;
        let signature = z
            .join_signature(&transcript(role, relay.ip, &nonce))
            .map_err(io::Error::other)?;
        socket.write_all(&signature)?;
        let mut reply = [0];
        socket.read_exact(&mut reply)?;
        if reply[0] != OK {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if role != APPLE && role != FORWARD {
            socket.set_read_timeout(Some(LIMIT))?;
            socket.read_exact(&mut reply)?;
            if reply[0] != READY {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        socket.set_nodelay(true)
    };
    handshake().map_err(|_| "rendezvous refused the role or the other computer did not join")?;
    Ok(socket)
}

pub fn control(z: &Route, host: bool) -> Result<wire::Wire, String> {
    wire::Wire::over(join(z, if host { HOST } else { NEAR })?)
        .ok_or_else(|| "cannot open control stream".into())
}

pub fn forward(z: &Route) -> Result<TcpStream, String> {
    join(z, FORWARD)
}

pub fn outbound(z: &Route) -> Result<TcpStream, String> {
    join(z, APPLE)
}

struct Policy {
    relay: Ipv4Addr,
    phone: Ipv4Addr,
    host: (Ipv4Addr, VerifyingKey),
    near: (Ipv4Addr, VerifyingKey),
}

impl Policy {
    fn new(z: &Route) -> Result<Self, String> {
        let endpoint = |c: &Computer| c.key().map(|key| (c.ip, key));
        Ok(Self {
            relay: z.own().ip,
            phone: z.phone(),
            host: endpoint(z.host())?,
            near: endpoint(z.near()?)?,
        })
    }
}

// One socket per pinned role. No read-ahead into the signed control wire
// or the native Apple byte stream.
async fn authenticate(
    s: &mut Stream,
    role: u8,
    addr: Ipv4Addr,
    key: &VerifyingKey,
) -> io::Result<()> {
    if s.read_u8().await? != role {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("no randomness"))?;
    s.write_all(&nonce).await?;
    let mut proof = [0; 64];
    s.read_exact(&mut proof).await?;
    key.verify_strict(
        &transcript(role, addr, &nonce),
        &Signature::from_bytes(&proof),
    )
    .map_err(|_| io::ErrorKind::PermissionDenied)?;
    s.write_u8(OK).await
}

async fn admit(listener: &TcpListener, p: &Policy, roles: &[u8]) -> io::Result<(u8, Stream)> {
    loop {
        let (mut socket, peer) = listener.accept().await?;
        let Some(&role) = roles.iter().find(|r| {
            peer.ip()
                == match **r {
                    NEAR => p.near.0,
                    HOST | APPLE => p.host.0,
                    _ => p.phone,
                }
        }) else {
            continue;
        };
        socket.set_nodelay(true)?;
        if role == 0 {
            return Ok((role, socket));
        }
        let key = if role == NEAR { &p.near.1 } else { &p.host.1 };
        if matches!(
            timeout(AUTH, authenticate(&mut socket, role, p.relay, key)).await,
            Ok(Ok(()))
        ) {
            return Ok((role, socket));
        }
    }
}

async fn pump<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    mut r: R,
    mut w: W,
    max: usize,
) -> io::Result<()> {
    let mut buf = [0; 8192];
    let mut remaining = max;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        remaining = remaining.checked_sub(n).ok_or(io::ErrorKind::InvalidData)?;
        w.write_all(&buf[..n]).await?;
    }
}

async fn pipe(a: Stream, b: Stream, max: usize) -> io::Result<()> {
    let (a_read, a_write) = a.into_split();
    let (b_read, b_write) = b.into_split();
    tokio::select! {
        result=pump(a_read,b_write,max)=>result,
        result=pump(b_read,a_write,max)=>result,
    }
}

async fn round(listener: &TcpListener, p: &Policy) -> io::Result<()> {
    let (role, first) = admit(listener, p, &[HOST, NEAR]).await?;
    timeout(LIMIT, paired(listener, p, role, first)).await?
}

async fn paired(listener: &TcpListener, p: &Policy, role: u8, mut first: Stream) -> io::Result<()> {
    let other = [if role == HOST { NEAR } else { HOST }];
    let mut byte = [0];
    let (_, mut second) = tokio::select! {
        r=admit(listener,p,&other)=>r?,
        _=first.peek(&mut byte)=>return Err(io::ErrorKind::ConnectionAborted.into())
    };
    first.write_u8(READY).await?;
    second.write_u8(READY).await?;
    let control = pipe(first, second, 65536);
    tokio::pin!(control);
    let apple = async {
        let (_, host) = admit(listener, p, &[APPLE]).await?;
        let (_, phone) = admit(listener, p, &[0]).await?;
        pipe(host, phone, 1024 * 1024).await
    };
    // Keep the control channel alive while the host verifies the new key
    // directly with the phone. A closed control channel always tears down data.
    tokio::select! {
        result=&mut control=>result,
        result=apple=>{result?;control.await}
    }
}

pub fn run(z: Route, serve: bool) -> Result<(), String> {
    let policy = Policy::new(&z)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let listener = TcpListener::bind((policy.relay, wire::PORT))
            .await
            .map_err(|_| "cannot bind private rendezvous")?;
        note!("Waiting for two authorized computers on the configured ZeroTier address.");
        loop {
            z.check()?;
            if !serve {
                return match timeout(LIMIT, round(&listener, &policy)).await {
                    Ok(Ok(())) => Ok(()),
                    _ => Err("rendezvous expired or closed early".into()),
                };
            }
            // In service mode an idle server does not spend the next pair's budget.
            if round(&listener, &policy).await.is_err() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    fn key(v: u8) -> SigningKey {
        SigningKey::from_bytes(&[v; 32])
    }

    #[test]
    fn auth_pins_nonce_identity_and_role() {
        runtime().block_on(async {
            let addr = Ipv4Addr::LOCALHOST;
            let listener = TcpListener::bind((addr, 0)).await.unwrap();
            for wrong in 0..4 {
                let mut client = Stream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (mut server, _) = listener.accept().await.unwrap();
                let public = key(1).verifying_key();
                let peer = async {
                    client.write_u8(HOST).await.unwrap();
                    let mut nonce = [0; 32];
                    client.read_exact(&mut nonce).await.unwrap();
                    if wrong == 1 {
                        nonce[0] ^= 1
                    }
                    let sig = key(if wrong == 2 { 2 } else { 1 }).sign(&transcript(
                        if wrong == 3 { NEAR } else { HOST },
                        addr,
                        &nonce,
                    ));
                    client.write_all(&sig.to_bytes()).await.unwrap();
                };
                let (result, ()) =
                    tokio::join!(authenticate(&mut server, HOST, addr, &public), peer);
                assert_eq!(result.is_ok(), wrong == 0);
            }
        });
    }

    #[test]
    fn exhausted_budget_closes_without_forwarding_excess() {
        runtime().block_on(async {
            let mut out = Vec::new();
            assert!(pump(b"12345".as_slice(), &mut out, 4).await.is_err());
            assert!(out.is_empty());
            pump(b"1234".as_slice(), &mut out, 4).await.unwrap();
            assert_eq!(out, b"1234");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn two_outbound_computers_and_phone_only_to_worker() {
        async fn connect(ip: Ipv4Addr, addr: SocketAddr) -> Stream {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.bind((ip, 0).into()).unwrap();
            s.connect(addr).await.unwrap()
        }
        async fn client(addr: SocketAddr, role: u8) -> Stream {
            let who = if role == NEAR { 3 } else { 2 };
            let mut s = connect(Ipv4Addr::new(127, 0, 0, who), addr).await;
            s.write_u8(role).await.unwrap();
            let mut challenge = [0; 32];
            s.read_exact(&mut challenge).await.unwrap();
            let sig = key(who).sign(&transcript(role, Ipv4Addr::LOCALHOST, &challenge));
            s.write_all(&sig.to_bytes()).await.unwrap();
            assert_eq!(s.read_u8().await.unwrap(), OK);
            if role != APPLE {
                assert_eq!(s.read_u8().await.unwrap(), READY)
            }
            s
        }
        runtime().block_on(async {
            timeout(Duration::from_secs(8), async {
                let p = Policy {
                    relay: Ipv4Addr::LOCALHOST,
                    phone: Ipv4Addr::new(127, 0, 0, 4),
                    host: (Ipv4Addr::new(127, 0, 0, 2), key(2).verifying_key()),
                    near: (Ipv4Addr::new(127, 0, 0, 3), key(3).verifying_key()),
                };
                let listener = TcpListener::bind((p.relay, 0)).await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(async move { round(&listener, &p).await });
                let mut early = connect(Ipv4Addr::new(127, 0, 0, 4), addr).await;
                assert!(early.read_u8().await.is_err());
                let (mut host, mut near) = tokio::join!(client(addr, HOST), client(addr, NEAR));
                near.write_u8(55).await.unwrap();
                assert_eq!(host.read_u8().await.unwrap(), 55);
                let mut outbound = client(addr, APPLE).await;
                let mut wrong = connect(Ipv4Addr::new(127, 0, 0, 3), addr).await;
                assert!(wrong.read_u8().await.is_err());
                let mut phone = connect(Ipv4Addr::new(127, 0, 0, 4), addr).await;
                phone.write_all(b"phone").await.unwrap();
                let mut buf = [0; 5];
                outbound.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"phone");
                outbound.write_u8(42).await.unwrap();
                assert_eq!(phone.read_u8().await.unwrap(), 42);
                drop(phone);
                host.write_u8(77).await.unwrap();
                assert_eq!(near.read_u8().await.unwrap(), 77);
                drop(host);
                server.await.unwrap().unwrap();
            })
            .await
            .unwrap()
        });
    }
}
