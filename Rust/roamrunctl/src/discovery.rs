//! Discovery-only Bonjour advertisement. mdns-sd filters off-subnet A records.
//! Publish the authenticated offer with the configured relay's private IPv4.
//! No TCP port is opened here. iOS chooses whether to route the SRV target.
use crate::{announce, lines, wire, zerotier::Route, HOST_SERVICE};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

fn name(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in text.trim_end_matches('.').split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

fn packet(offer: &lines::Offer, target: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let service = format!("{HOST_SERVICE}.local.");
    let id = &offer.txt["identifier"];
    let instance = format!("{id}.{service}");
    let alias = announce::host(id);
    let mut out = vec![0, 0, 0x84, 0, 0, 0, 0, 4, 0, 0, 0, 0];
    let mut record = |owner: &str, kind: u16, data: &[u8]| {
        out.extend(name(owner));
        out.extend(kind.to_be_bytes());
        let class: u16 = if kind == 12 { 1 } else { 0x8001 };
        out.extend(class.to_be_bytes());
        out.extend(ttl.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    };
    record(&service, 12, &name(&instance));
    let mut srv = vec![0; 4];
    srv.extend(offer.port.to_be_bytes());
    srv.extend(name(&alias));
    record(&instance, 33, &srv);
    let mut txt = Vec::new();
    // lines::offer has checked all seven keys, lengths and character sets.
    for (key, value) in &offer.txt {
        let field = format!("{key}={value}");
        txt.push(field.len() as u8);
        txt.extend(field.bytes());
    }
    record(&instance, 16, &txt);
    record(&alias, 1, &target.octets());
    out
}

fn send(socket: &UdpSocket, data: &[u8]) -> Result<(), String> {
    socket
        .send_to(data, (Ipv4Addr::new(224, 0, 0, 251), 5353))
        .map_err(|e| format!("Bonjour advertisement failed: {e}"))?;
    Ok(())
}

pub fn publish(
    z: &Route,
    link: &mut wire::Wire,
    local: Ipv4Addr,
    relay: Ipv4Addr,
    offer: &lines::Offer,
    seconds: u64,
) -> Result<(), String> {
    let socket = roamrun_device::safe::bonjour_sender(local)
        .map_err(|e| format!("cannot use the local Bonjour socket: {e}"))?;
    let advert = packet(offer, relay, 12);
    let goodbye = packet(offer, relay, 0);
    let stop = Arc::new(AtomicBool::new(false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let watcher = link
        .watch(stop.clone(), move |word| {
            let _ = tx.try_send(word);
            false
        })
        .ok_or("no control watcher")?;
    let result=rt.block_on(async{
        let mut stopped=crate::stops()?;
        let deadline=tokio::time::sleep(Duration::from_secs(seconds.min(300)));
        tokio::pin!(deadline);
        let mut last=None::<Instant>;
        loop{
            tokio::select!{
                biased;
                _=stopped.changed()=>return Err("discovery stopped".into()),
                _=&mut deadline=>return Err("discovery expired".into()),
                incoming=rx.recv()=>return match incoming.flatten().map(|s|wire::said(&s)){
                    Some(wire::Said::Done(true))=>Ok(()),
                    Some(wire::Said::Failed(why))=>Err(crate::kept_nothing(&why)),
                    _=>Err("control closed. Check the host before another attempt".into())
                },
                _=tokio::time::sleep(last.map_or(Duration::ZERO,|when|Duration::from_secs(4).saturating_sub(when.elapsed())))=>{
                    z.check()?;
                    if z.lan()?!=local{return Err("phone LAN changed".into())}
                    send(&socket,&advert)?;
                    if last.is_none(){crate::worker::ready();note!("Advertising {}. Select it in Developer Mode and enter the code shown on the host.",offer.txt["name"]);}
                    last=Some(Instant::now());
                }
            }
        }
    });
    let _ = send(&socket, &goodbye);
    stop.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    let _ = send(&socket, &goodbye);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_private_rendezvous_is_advertised() {
        let id = "6B29FC40-CA47-1067-B31D-00DD010662DA";
        let txt = [
            ("identifier", id),
            ("authTag", "dGFn"),
            ("model", "Mac17,7"),
            ("name", "desk"),
            ("flags", "1"),
            ("ver", "24"),
            ("minVer", "17"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let offer = lines::Offer {
            port: wire::PORT,
            txt,
            v: 1,
        };
        let relay = Ipv4Addr::new(10, 12, 0, 50);
        for ttl in [0u32, 12] {
            let record = packet(&offer, relay, ttl);
            assert!(record.len() < 1300);
            let mut data = &record[12..];
            let service = format!("{HOST_SERVICE}.local.");
            let instance = format!("{id}.{service}");
            let alias = announce::host(id);
            for (owner, kind) in [
                (&service, 12u16),
                (&instance, 33),
                (&instance, 16),
                (&alias, 1),
            ] {
                let header = data.strip_prefix(name(owner).as_slice()).unwrap();
                assert_eq!(header[..2], kind.to_be_bytes());
                assert_eq!(header[4..8], ttl.to_be_bytes());
                let n = u16::from_be_bytes([header[8], header[9]]) as usize;
                let (payload, rest) = header[10..].split_at(n);
                match kind {
                    12 => assert_eq!(payload, name(&instance)),
                    33 => {
                        assert_eq!(payload[4..6], wire::PORT.to_be_bytes());
                        assert_eq!(payload[6..], name(&alias));
                    }
                    16 => assert!(payload.windows(9).any(|p| p == b"name=desk")),
                    _ => assert_eq!(payload, relay.octets()),
                }
                data = rest;
            }
            assert!(data.is_empty());
        }
    }
}
