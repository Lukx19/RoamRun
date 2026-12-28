use crate::*;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    header::HeaderMap,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    fs,
    net::{IpAddr, SocketAddr},
};
use subtle::ConstantTimeEq;

struct Gate {
    local: Option<State>,
    origin: String,
    host: String,
    proxy: Option<IpAddr>,
    basic: bool,
    worker_join: bool,
    expected: [u8; 32],
}
impl Gate {
    fn new(origin: String, proxy: Option<IpAddr>, mode: &str, secret: &str) -> Res<Self> {
        let uri = origin.parse::<hyper::Uri>().map_err(|_| "origin")?;
        let host = uri.authority().ok_or("origin")?.to_string();
        let scheme = uri.scheme_str().ok_or("origin")?;
        require(
            origin == format!("{scheme}://{host}")
                && !host.contains('@')
                && (scheme == "https"
                    || (scheme == "http" && matches!(uri.host(), Some("localhost" | "127.0.0.1")))),
        )?;
        let secret = secret
            .strip_suffix('\n')
            .unwrap_or(secret)
            .trim_end_matches('\r');
        require(
            (16..=256).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic()),
        )?;
        let auth = match mode {
            "basic" => format!("Basic {}", B64.encode(format!("admin:{secret}"))),
            "bearer" if proxy.is_some() && scheme == "https" && secret.len() >= 32 => {
                format!("Bearer {secret}")
            }
            _ => return Err("auth config"),
        };
        Ok(Self {
            local: None,
            origin,
            host,
            proxy,
            basic: mode == "basic",
            worker_join: false,
            expected: Sha256::digest(auth).into(),
        })
    }
    fn check_transport(&self, h: &HeaderMap, ip: IpAddr) -> Result<(), u16> {
        let single = |k: &'static str| {
            let mut all = h.get_all(k).iter();
            let v = all.next()?.to_str().ok()?;
            all.next().is_none().then_some(v)
        };
        if single("host") != Some(&self.host)
            || self
                .proxy
                .is_some_and(|p| ip != p || single("x-forwarded-proto") != Some("https"))
            || (h.contains_key("origin") && single("origin") != Some(&self.origin))
            || [
                "proxy-authorization",
                "transfer-encoding",
                "expect",
                "upgrade",
                "content-encoding",
            ]
            .iter()
            .any(|k| h.contains_key(*k))
        {
            return Err(403);
        }
        Ok(())
    }
    fn check(&self, h: &HeaderMap, ip: IpAddr, post: bool) -> Result<(), u16> {
        self.check_transport(h, ip)?;
        let single = |k: &'static str| {
            let mut all = h.get_all(k).iter();
            let v = all.next()?.to_str().ok()?;
            all.next().is_none().then_some(v)
        };
        let supplied: [u8; 32] = Sha256::digest(single("authorization").unwrap_or_default()).into();
        if !bool::from(self.expected.ct_eq(&supplied)) {
            return Err(401);
        }
        if post
            && (single("origin") != Some(&self.origin)
                || single("content-type") != Some("application/json")
                || single("x-roamrun") != Some("1")
                || (h.contains_key("sec-fetch-site")
                    && single("sec-fetch-site") != Some("same-origin")))
        {
            return Err(403);
        }
        Ok(())
    }
}
type Reply = Response<Full<Bytes>>;
fn reply(status: u16, kind: &str, data: impl Into<Bytes>) -> Reply {
    Response::builder().status(status).header("content-type",format!("{kind}; charset=utf-8"))
        .header("cache-control","private, no-store, max-age=0")
        .header("x-content-type-options","nosniff").header("x-frame-options","DENY")
        .header("referrer-policy","no-referrer").header("cross-origin-opener-policy","same-origin")
        .header("cross-origin-resource-policy","same-origin")
        .header("permissions-policy","camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        .header("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        .body(Full::new(data.into())).unwrap()
}
async fn rpc(local: Option<&State>, data: &[u8]) -> Res<Vec<u8>> {
    if let Some(state) = local {
        return dispatch(state, data);
    }
    let mut socket = UnixStream::connect(var("CONTROL", "/control/rr.sock"))
        .await
        .map_err(|_| DENY)?;
    socket.write_all(data).await.map_err(|_| DENY)?;
    socket.write_all(b"\n").await.map_err(|_| DENY)?;
    line(&mut socket, 65536).await
}
async fn handle(req: Request<Incoming>, ip: IpAddr, gate: &Gate) -> Result<Reply, u16> {
    let post = req.method() == "POST";
    // Only the fixed discovery document is accessible without dashboard
    // credentials. No caller-supplied data is forwarded over the admin socket.
    if gate.worker_join && req.method() == "GET" && req.uri() == "/.well-known/roamrun" {
        gate.check_transport(req.headers(), ip)?;
        if req
            .headers()
            .get("content-length")
            .is_some_and(|n| n != "0")
            || req.headers().contains_key("origin")
        {
            return Err(403);
        }
        let raw = rpc(gate.local.as_ref(), br#"{"action":"discovery"}"#)
            .await
            .map_err(|_| 503u16)?;
        #[derive(serde::Deserialize, serde::Serialize)]
        #[serde(deny_unknown_fields)]
        struct Discovery {
            server: Ipv4Addr,
            key: String,
        }
        let d: Discovery = serde_json::from_slice(&raw).map_err(|_| 503u16)?;
        verify_key(&d.key).map_err(|_| 503u16)?;
        return Ok(reply(
            200,
            "application/json",
            serde_json::to_vec(&d).map_err(|_| 503u16)?,
        ));
    }
    gate.check(req.headers(), ip, post)?;
    if req.uri().query().is_some() || req.uri().authority().is_some() {
        return Err(403);
    }
    let path = req.uri().path();
    if matches!(req.method().as_str(), "GET" | "HEAD") {
        return match path {
            "/" => Ok(reply(
                200,
                "text/html",
                include_str!("../public/index.html"),
            )),
            "/style.css" => Ok(reply(200, "text/css", include_str!("../public/style.css"))),
            "/app.js" => Ok(reply(
                200,
                "text/javascript",
                include_str!("../public/app.js"),
            )),
            _ => Err(404),
        };
    }
    let download = path == "/installer";
    if !post || (!download && path != "/api") {
        return Err(403);
    }
    let n = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .unwrap_or_default();
    if !(2..=4096).contains(&n) {
        return Err(413);
    }
    let data = Limited::new(req.into_body(), 4096)
        .collect()
        .await
        .map_err(|_| 400u16)?
        .to_bytes();
    if data.len() != n || data.contains(&b'\n') || serde_json::from_slice::<Value>(&data).is_err() {
        return Err(400);
    }
    if download {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DownloadRequest {
            name: String,
            target: String,
        }
        let choice: DownloadRequest = serde_json::from_slice(&data).map_err(|_| 400u16)?;
        let d = json!({"action":"profile","name":choice.name}).to_string();
        let config: Value = serde_json::from_slice(
            &rpc(gate.local.as_ref(), d.as_bytes())
                .await
                .map_err(|_| 503u16)?,
        )
        .map_err(|_| 503u16)?;
        if config.get("error").is_some() {
            return Err(409);
        }
        let bytes = installer::archive(&choice.target, config, &gate.origin, gate.local.is_some())
            .await
            .map_err(|e| if e == "busy" { 429u16 } else { 503u16 })?;
        let mut result = reply(200, "application/zip", bytes);
        result.headers_mut().insert(
            "content-disposition",
            "attachment; filename=\"RoamRun.zip\"".parse().unwrap(),
        );
        return Ok(result);
    }
    let body = rpc(gate.local.as_ref(), &data).await.map_err(|_| 503u16)?;
    let v: Value = serde_json::from_slice(&body).map_err(|_| 503u16)?;
    Ok(reply(
        if v.get("error").is_some() { 409 } else { 200 },
        "application/json",
        body,
    ))
}
fn bind() -> Res<SocketAddr> {
    var("WEB_BIND", "0.0.0.0:38444")
        .parse()
        .map_err(|_| "address")
}
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

// A configured but empty or unreadable source must never fall back to another.
fn setting(name: &str, fallback: Option<&str>) -> Res<String> {
    let raw = env::var_os(name);
    let path = env::var_os(format!("{name}_FILE"));
    let legacy = if name == "DASHBOARD_SECRET" {
        env::var_os("AUTH_FILE")
    } else {
        None
    };
    if path.is_some() && legacy.is_some() {
        return Err("multiple file sources");
    }
    let value = match (raw, path.or(legacy)) {
        (Some(_), Some(_)) => return Err("choose a value or its _FILE setting"),
        (Some(s), None) => s.into_string().map_err(|_| "invalid value")?,
        (None, path) => {
            let file = path
                .or_else(|| fallback.map(Into::into))
                .ok_or("missing value or _FILE setting")?;
            fs::read_to_string(file).map_err(|_| "cannot read configured file")?
        }
    };
    require(!value.trim().is_empty())?;
    Ok(value)
}

fn tls() -> Res<TlsAcceptor> {
    let chain = setting("TLS_CERT", None)?;
    let certs = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "certificate chain")?;
    let key = PrivateKeyDer::from_pem_slice(setting("TLS_KEY", None)?.as_bytes())
        .map_err(|_| "invalid TLS key")?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| "invalid certificate or key")?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn serve(local: Option<State>) -> Res<()> {
    let proxy = env::var("TRUSTED_PROXY")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|ip| ip.parse())
        .transpose()
        .map_err(|_| "proxy")?;
    let single = local.is_some();
    let secret = setting(
        "DASHBOARD_SECRET",
        (!single).then_some("/run/secrets/dashboard"),
    )?;
    let origin = var("ORIGIN", if single { "http://127.0.0.1:38444" } else { "" });
    let mut gate = Gate::new(origin, proxy, &var("AUTH_MODE", "basic"), &secret)?;
    gate.worker_join = var("WORKER_JOIN", "0") == "1";
    require(!gate.worker_join || gate.origin.starts_with("https://"))?;
    let (address, acceptor) = if let Some(state) = local {
        let relay = state.lock().unwrap().policy.relay.ip;
        gate.local = Some(state);
        require(proxy.is_none() && gate.basic)?;
        if gate.origin.starts_with("https://") {
            (SocketAddr::from((relay, 38444)), Some(tls()?))
        } else {
            require(matches!(
                gate.origin.as_str(),
                "http://127.0.0.1:38444" | "http://localhost:38444"
            ))?;
            (SocketAddr::from((Ipv4Addr::LOCALHOST, 38444)), None)
        }
    } else {
        (bind()?, None)
    };
    let listener = TcpListener::bind(address)
        .await
        .map_err(|_| "web listener")?;
    if single {
        eprintln!("RoamRun ready at {}", gate.origin);
    }
    let gate = Arc::new(gate);
    let slots = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let (s, peer) = listener.accept().await.map_err(|_| "accept")?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let gate = gate.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(tls) = acceptor {
                if let Ok(Ok(stream)) = timeout(Duration::from_secs(8), tls.accept(s)).await {
                    connection(stream, peer, gate).await;
                }
            } else {
                connection(s, peer, gate).await;
            }
        });
    }
}
async fn connection<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(
    s: S,
    peer: SocketAddr,
    gate: Arc<Gate>,
) {
    let http = service_fn(move |req| {
        let gate = gate.clone();
        async move {
            let res = timeout(Duration::from_secs(8), handle(req, peer.ip(), &gate))
                .await
                .unwrap_or(Err(408))
                .unwrap_or_else(|status| {
                    let mut r = reply(status, "application/json", "{}");
                    if status == 401 && gate.basic {
                        r.headers_mut().insert(
                            "www-authenticate",
                            "Basic realm=\"RoamRun\"".parse().unwrap(),
                        );
                    }
                    r
                });
            Ok::<_, Infallible>(res)
        }
    });
    let _ = timeout(
        Duration::from_secs(60),
        http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(16384)
            .serve_connection(TokioIo::new(s), http),
    )
    .await;
}

pub async fn health() -> Res<()> {
    timeout(Duration::from_secs(3), async {
        if env::var("ORIGIN").is_ok() {
            TcpStream::connect((Ipv4Addr::LOCALHOST, bind()?.port()))
                .await
                .map_err(|_| "web")?;
        }
        let b = rpc(None, br#"{"action":"status"}"#).await?;
        let status: Value = serde_json::from_slice(&b).map_err(|_| "status")?;
        require(status["computers"].is_array())
    })
    .await
    .map_err(|_| "timeout")?
}
use tokio::net::TcpStream;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authentication_is_required_for_every_resource() {
        let origin = "https://lab.invalid";
        let ip = "127.0.0.1".parse().unwrap();
        let secret = "x".repeat(32);
        assert!(Gate::new(origin.into(), None, "basic", "").is_err());
        assert!(Gate::new(origin.into(), None, "bearer", &secret).is_err());
        assert!(Gate::new("http://lab.invalid".into(), None, "basic", &secret).is_err());
        for mode in ["basic", "bearer"] {
            let g = Gate::new(origin.into(), Some(ip), mode, &secret).unwrap();
            let mut h = HeaderMap::new();
            h.insert("host", "lab.invalid".parse().unwrap());
            h.insert("x-forwarded-proto", "https".parse().unwrap());
            h.insert("remote-user", "admin".parse().unwrap());
            assert_eq!(g.check(&h, ip, false), Err(401));
            let auth = if mode == "basic" {
                format!("Basic {}", B64.encode(format!("admin:{secret}")))
            } else {
                format!("Bearer {secret}")
            };
            h.insert("authorization", auth.parse().unwrap());
            assert!(g.check(&h, ip, false).is_ok());
            assert_eq!(g.check(&h, ip, true), Err(403));
            h.insert("content-type", "application/json".parse().unwrap());
            h.insert("origin", origin.parse().unwrap());
            h.insert("x-roamrun", "1".parse().unwrap());
            assert!(g.check(&h, ip, true).is_ok());
            assert_eq!(g.check(&h, "127.0.0.2".parse().unwrap(), true), Err(403));
            h.append("authorization", auth.parse().unwrap());
            assert_eq!(g.check(&h, ip, true), Err(401));
        }
    }
}
