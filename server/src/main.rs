mod control;
mod enrollment;
mod installer;
mod profiles;
mod registry;
mod web;
mod worker;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as URL},
};
use control::Lab;
use ed25519_dalek::VerifyingKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixListener, UnixStream},
    time::timeout,
};

type Res<T> = Result<T, &'static str>;
type State = Arc<Mutex<Lab>>;
const DENY: &str = "denied";
fn require(ok: bool) -> Res<()> {
    ok.then_some(()).ok_or(DENY)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn var(n: &str, fallback: &str) -> String {
    env::var(n).unwrap_or_else(|_| fallback.to_owned())
}
fn field<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str().ok_or(DENY)
}
fn decode<const N: usize>(s: &str) -> Res<[u8; N]> {
    B64.decode(s)
        .map_err(|_| DENY)?
        .try_into()
        .map_err(|_| DENY)
}
fn verify_key(s: &str) -> Res<VerifyingKey> {
    let k = VerifyingKey::from_bytes(&decode(s)?).map_err(|_| DENY)?;
    require(!k.is_weak())?;
    Ok(k)
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
async fn line(s: &mut (impl AsyncRead + Unpin), max: u64) -> Res<Vec<u8>> {
    let mut b = Vec::new();
    let mut reader = BufReader::new(s.take(max));
    reader.read_until(b'\n', &mut b).await.map_err(|_| DENY)?;
    require(b.pop() == Some(b'\n') && reader.buffer().is_empty())?;
    Ok(b)
}
fn dispatch(state: &State, data: &[u8]) -> Res<Vec<u8>> {
    let d: Value = serde_json::from_slice(data).map_err(|_| DENY)?;
    let result = state
        .lock()
        .unwrap()
        .owner(d, now())
        .unwrap_or_else(|e| json!({"error":e}));
    serde_json::to_vec(&result).map_err(|_| DENY)
}
async fn owner(mut s: UnixStream, state: State) -> Res<()> {
    let mut reply = dispatch(&state, &line(&mut s, 4097).await?)?;
    reply.push(b'\n');
    s.write_all(&reply).await.map_err(|_| DENY)
}

async fn socket_admin(state: State) -> Res<()> {
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
    };
    let socket = var("CONTROL", "/control/rr.sock");
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        require(meta.file_type().is_socket())?;
        fs::remove_file(&socket).map_err(|_| "socket")?;
    }
    let admin = UnixListener::bind(&socket).map_err(|_| "socket")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).map_err(|_| "permissions")?;
    let owners = Arc::new(tokio::sync::Semaphore::new(16));
    loop {
        let (s, _) = admin.accept().await.map_err(|_| "admin accept")?;
        if let Ok(p) = owners.clone().try_acquire_owned() {
            let state = state.clone();
            tokio::spawn(async move {
                let _p = p;
                let _ = timeout(Duration::from_secs(4), owner(s, state)).await;
            });
        }
    }
}

async fn coordinator(standalone: bool) -> Res<()> {
    use std::{fs, os::unix::fs::DirBuilderExt};
    let policy: registry::Policy = serde_json::from_slice(
        &fs::read(var(
            "POLICY",
            if standalone {
                "policy.json"
            } else {
                "/run/rr/policy.json"
            },
        ))
        .map_err(|_| "missing policy.json")?,
    )
    .map_err(|_| "policy")?;
    let dir = var("STATE", if standalone { "state" } else { "/state" });
    if standalone {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "state directory")?;
    }
    let bind: Ipv4Addr = var("WORKER_BIND", &policy.relay.ip.to_string())
        .parse()
        .map_err(|_| "bind")?;
    require(bind == policy.relay.ip || (!standalone && bind.is_unspecified()))?;
    let workers = TcpListener::bind((bind, 41830))
        .await
        .map_err(|_| "cannot bind relay.ip on TCP 41830")?;
    let lab = Lab::new(policy, Path::new(&dir))?;
    let state = Arc::new(Mutex::new(lab));
    let admin = async {
        if standalone {
            web::serve(Some(state.clone())).await
        } else {
            socket_admin(state.clone()).await
        }
    };
    tokio::pin!(admin);
    let clients = Arc::new(tokio::sync::Semaphore::new(36));
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _=tick.tick()=>state.lock().unwrap().sweep(now()),
            result=&mut admin=>return result,
            Ok((s,addr))=workers.accept()=>{
                if let (std::net::IpAddr::V4(ip),Ok(p))=(addr.ip(),clients.clone().try_acquire_owned()){
                    let state=state.clone();
                    tokio::spawn(async move{let _p=p;let _=timeout(Duration::from_millis(6500),worker::accept(s,ip,state)).await;});
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res<()> {
    match env::args().nth(1).as_deref() {
        None | Some("serve") => coordinator(true).await,
        Some("coordinator") => coordinator(false).await,
        Some("web") => web::serve(None).await,
        Some("health") => web::health().await,
        _ => Err("Use serve (default), coordinator, web or health"),
    }
}
#[cfg(test)]
mod tests;
