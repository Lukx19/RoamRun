//! One local iPhone connection to the authenticated owner's outbound socket.
//! No address or port supplied by the remote offer is ever dialed.
use crate::{lines::Offer, pairing_offer, rendezvous, wire, worker, zerotier::Route};
use std::net::Ipv4Addr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub fn run(
    z: &Route,
    link: &wire::Wire,
    local: Ipv4Addr,
    phone: Ipv4Addr,
    offer: &Offer,
    seconds: u64,
) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let watcher = link
        .watch(stop.clone(), move |word| {
            let _ = tx.try_send(word);
            false
        })
        .ok_or("no control watcher")?;
    let result = rt.block_on(async {
        let mut stopped = crate::stops()?;
        let listener = TcpListener::bind((local, 0)).await.map_err(|_| {
            worker::stage("listener-failed");
            "cannot listen on Wi-Fi"
        })?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let advert = pairing_offer::publish(local, port, offer)?;
        worker::ready();
        let mut guard = tokio::time::interval(Duration::from_secs(2));
        let deadline = tokio::time::sleep(Duration::from_secs(seconds.min(300)));
        tokio::pin!(deadline);
        let relay = relay_one(z, listener, phone);
        tokio::pin!(relay);
        let mut ended = false;
        let result = loop {
            tokio::select! {
                biased;
                _=stopped.changed()=>break Err("introduction stopped".into()),
                _=&mut deadline=>break Err("introduction expired".into()),
                incoming=rx.recv()=>break match incoming.flatten().map(|s|wire::said(&s)){
                    Some(wire::Said::Done(true))=>Ok(()),
                    Some(wire::Said::Failed(why))=>Err(crate::kept_nothing(&why)),
                    _=>Err("control closed".into())
                },
                _=guard.tick()=>{
                    if z.check().is_err() || z.lan()!=Ok(local) {
                        worker::stage("route-failed");
                        break Err("phone LAN changed".into());
                    }
                }
                result=&mut relay, if !ended=>{
                    if let Err(why)=result { break Err(why); }
                    // Only the owner can attest that it verified and saved the pairing.
                    ended=true;
                }
            }
        };
        advert.withdraw().await;
        result
    });
    stop.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    result
}

async fn relay_one(z: &Route, listener: TcpListener, phone: Ipv4Addr) -> Result<(), String> {
    let mut warned = false;
    let mut device = loop {
        let (s, addr) = listener.accept().await.map_err(|e| e.to_string())?;
        if addr.ip() == phone {
            break s;
        }
        if !warned {
            worker::stage("wrong-source");
            warned = true;
        }
    };
    drop(listener);
    z.check()?;
    // join is synchronous and bounded by the authentication timeout.
    let stream = rendezvous::forward(z).inspect_err(|_| worker::stage("relay-failed"))?;
    stream.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut upstream = TcpStream::from_std(stream).map_err(|e| e.to_string())?;
    let _ = device.set_nodelay(true);
    // An empty connection must not keep the reverse listener waiting forever.
    if !matches!(
        tokio::time::timeout(Duration::from_secs(25), device.peek(&mut [0])).await,
        Ok(Ok(1))
    ) {
        return Ok(());
    }
    tokio::io::copy_bidirectional(&mut device, &mut upstream)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}
