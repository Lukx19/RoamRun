//! `roamrunctl pair control --with <machine>`: this machine comes to hold a pairing of its own with a
//! device it isn't near. The machine named sits on the device's Wi‑Fi and introduces it (`roamrunctl pair
//! introduce --host <this one>`, `roamrun pair introduce`, or the Introducer app); what the two say is
//! what a Mac's `roamrun pair control --with` says.

use std::net::{Ipv4Addr, TcpListener};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use roamrun_device::safe::Pairing;

use crate::lines::{self, Offer};
use crate::tailscale::{self, short};
use crate::wire::{self, Wire};
use crate::{device, secret};

/// How long the machine that introduces is waited for, and then the pairing itself.
const CONNECT: Duration = Duration::from_secs(600);
const PAIRING: Duration = Duration::from_secs(420);
const LINE: Duration = Duration::from_secs(30);
/// How often the device may come and not pair (a wrong code) before this gives up.
const TRIES: u32 = 5;

/// How a try at pairing ended, where it didn't pair.
enum Stopped {
    /// The device came and didn't pair, and nothing was kept: the other machine's command ends on that and is run again.
    Again(String),
    For(String),
}
/// What the device is told this machine is: one it lists a pairing under.
// A Mac's model, as the library's own calls give; a device shows the name, not this.
const MODEL: &str = "Mac17,7";

/// What tells this machine from another, whatever either is named: the same each time, so that
/// pairing again replaces the device's record of it.
fn host_id() -> Result<String, String> {
    let path = device::folder()?.with_file_name("host-id");
    if let Ok(id) = std::fs::read_to_string(&path) {
        if lines::is_uuid(id.trim()) { return Ok(id.trim().to_string()); }
    }
    let id = uuid()?;
    match device::own_whole(&path, id.as_bytes()) {
        Ok(()) => Ok(id),
        // Another command made it just now, whole: its id is this machine's. What isn't one is made anew.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match std::fs::read_to_string(&path) {
            Ok(theirs) if lines::is_uuid(theirs.trim()) => Ok(theirs.trim().to_string()),
            _ => {
                let _ = std::fs::remove_file(&path);
                device::own_whole(&path, id.as_bytes()).map(|()| id).map_err(|e| format!("{}: {e}", path.display()))
            }
        },
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| format!("no random source: {e}"))?;
    Ok(b)
}

fn uuid() -> Result<String, String> {
    let mut b: [u8; 16] = random()?;
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

/// A device's name as a file's here.
pub fn filed(name: &str) -> String {
    let filed: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
    // Not led by what a command reads as an option, or hides as a file.
    let filed = filed.trim_start_matches(['-', '.']);
    if filed.is_empty() { "device".into() } else { filed.into() }
}

/// The other machine's word for why it ended, as a sentence.
fn why_ended(word: &str) -> &'static str {
    match word {
        "deadline" => "the device wasn't paired in its time",
        "unreachable" => "it couldn't reach this machine's pairing port (Tailscale's rules, or a firewall here)",
        "offer-refused" => "it couldn't take this machine's offer",
        "address-lost" => "it lost its address on the device's network",
        "stopped" => "it was stopped there",
        _ => "its own terminal says why",
    }
}

/// What the Introducer app sends for the device's Tailscale name, which it can't learn: the device is the one asking.
const ITSELF: &str = "this-device.invalid";

/// The Tailscale name of the device a line names, sent by the machine named `with`.
fn device_named<'a>(peer: &'a str, with: &'a str) -> &'a str {
    if peer == ITSELF { with } else { peer }
}

/// A listener's line for a connection the device may have made: not one turned away for another address.
fn from_the_device(line: &str) -> bool {
    line.starts_with("a connection from ") && !line.contains(", turned away")
}

/// What the device answered, where it did just as this was given up: a pairing it made isn't dropped.
fn late(told: &mpsc::Receiver<Told>) -> Option<String> {
    let mut made = None;
    for told in told.try_iter() {
        match told {
            Told::Line(line) => say(&format!("Pairing: {line}")),
            Told::Answer(answer) if device::said(answer.clone()).is_ok() => made = Some(answer),
            _ => {}
        }
    }
    made
}

/// What is told of a pairing that is waited for, as it happens.
enum Told {
    /// For the person: what comes to the listener. Without it, a device that can't reach this machine and one that fails look alike.
    Line(String),
    Code(String),
    Answer(String),
}

fn dashboard_mode(mut pairing: Pairing) -> Arc<Pairing> {
    if crate::worker::dashboard_pairing() { pairing.single_attempt(); }
    Arc::new(pairing)
}

// The pairing engine produces these two terminal errors only before it has
// generated a PIN. Never infer safe retry from a process failure or timeout.
fn report_before_pin(answer: &str) {
    use roamrun_device::safe::{BEFORE_PIN_CLOSED, BEFORE_PIN_TIMEOUT};
    if !crate::worker::dashboard_pairing() { return; }
    let Ok(result) = serde_json::from_str::<serde_json::Value>(answer) else { return };
    if result["ok"] != false { return; }
    match result["error"].as_str() {
        Some(BEFORE_PIN_CLOSED) => crate::worker::stage("before-pin-closed"),
        Some(BEFORE_PIN_TIMEOUT) => crate::worker::stage("before-pin-timeout"),
        _ => {}
    }
}

/// Waits for the device on a thread of its own. It only tells: a terminal that takes no output mustn't hold it up.
fn waiting(pairing: &Arc<Pairing>) -> (mpsc::Receiver<Told>, std::thread::JoinHandle<()>) {
    let (tell, told) = mpsc::channel();
    let pairing = pairing.clone();
    let waits = std::thread::spawn(move || {
        let answer = pairing.accept(|digits| { let _ = tell.send(Told::Code(digits.to_string())); },
                                    |line| { let _ = tell.send(Told::Line(line.to_string())); });
        let _ = tell.send(Told::Answer(answer));
    });
    (told, waits)
}

// Not eprintln!: it panics once the terminal is gone, and what is announced must still be taken back.
fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// What the library says it listens with, as the offer the other machine announces.
pub fn offer(advert: &str) -> Result<String, String> {
    let said: serde_json::Value = serde_json::from_str(advert).map_err(|_| "the pairing's own announcement wasn't readable")?;
    let port = said["port"].as_u64().and_then(|p| u16::try_from(p).ok()).ok_or("the pairing listens on no port")?;
    let txt = said["txt"].as_object().ok_or("the pairing announces nothing")?
        .iter().filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string()))).collect();
    let line = lines::offer_line(&Offer { port, txt, v: 1 });
    // As the other machine will read it: an offer that doesn't read as one isn't sent.
    lines::offer(&line).map(|_| line).map_err(|why| format!("this machine's own offer doesn't read as one ({why})"))
}

pub fn run(with: &str, name: Option<String>, sealed: bool, network: crate::zerotier::Options) -> Result<String, String> {
    let zt = network.load(crate::zerotier::Role::Host)?;
    let (own, dns, other) = match &zt {
        Some(z) => (z.own().ip, z.own().name.clone(), z.peer(with)?),
        None => {
            let status = tailscale::status()?;
            let own: Ipv4Addr = status.this.ips.iter().find_map(|a| a.parse().ok()).ok_or("this machine has no IPv4 address on the tailnet")?;
            let other = tailscale::known(&status, with)?;
            (own, status.this.dns_name, other)
        }
    };
    let me = short(&dns).to_string();
    let replacement = if network.replace {
        let route = zt.as_ref().filter(|z| z.relay().is_some()).ok_or("replacement requires a dashboard session")?;
        if sealed || name.as_deref() != Some(route.phone_name()) { return Err("invalid replacement target".into()); }
        Some(device::Replacement::prepare(route.phone_name(), route.phone())?)
    } else {
        if let Some(name) = &name { device::free(name)?; }
        None
    };
    // Before the device is asked anything: a pairing made and then not kept would leave it paired with nothing here.
    let passphrase = if sealed { Some(secret::passphrase("the pairing", true)?) } else { None };
    let host = host_id()?;
    let shown = lines::announced_name(&dns).ok_or("this machine's Tailscale name can't be shown on a device: rename it there")?;
    if let Some(z) = zt.as_ref().filter(|z| z.relay().is_some()) {
        // Outbound only. An unavailable rendezvous must never fall back to
        // binding either of the legacy pairing ports on this computer.
        note!("Waiting for the discovery computer through the private rendezvous.");
        let mut link = crate::rendezvous::control(z, true)?;
        z.secure(&mut link)?;
        if link.read(LINE)? != "offer?" { return Err("expected an introduction".into()) }
        let said;
        let line = if network.forward {
            link.send("forward?")?;
            None
        } else {
            link.send("device?")?;
            said = link.read(LINE)?;
            Some(said.strip_prefix("device ").ok_or("expected device metadata")?)
        };
        return paired(link, with, &me, own, other.ip, line, name, passphrase.as_deref(), &host, &shown, Some(z), replacement.as_ref())
            .map_err(|why| match why { Stopped::Again(s) | Stopped::For(s) => s });
    }
    let listener = TcpListener::bind((own, wire::PORT)).map_err(|e| if e.kind() == std::io::ErrorKind::AddrInUse {
        "something on this machine already waits for a pairing (RoamRun's app, or another roamrunctl): end that first".to_string()
    } else { format!("can't listen on {own}: {e}") })?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    if zt.is_some() {
        note!("Waiting up to 10 minutes for the signed ZeroTier introduction from {with}. The code will appear only here.");
    } else {
        note!("Waiting for {with}, 10 minutes at most; only it is answered.\n  Where {with} is a machine on the device's Wi‑Fi, there:  roamrunctl pair introduce --host {me} --to <the device's Tailscale name>\n    (a Mac with RoamRun:  roamrun pair introduce --host {me} --to <device>)\n  Where {with} is the device itself, on it:  the RoamRun Introducer app, far Mac “{me}”, Introduce");
    }
    let mut until = Instant::now() + CONNECT;
    let mut tried = 0;
    let mut failed = 0;
    loop {
        if Instant::now() >= until { return Err(format!("{with} didn't come in 10 minutes: nothing was paired")); }
        let (stream, from) = match roamrun_device::taken_one(listener.accept(), &mut failed) {
            Ok(Some(came)) => came,
            Ok(None) => { std::thread::sleep(Duration::from_millis(200)); continue }
            Err(e) => return Err(format!("can't take a connection: {e}")),
        };
        // Whoever connects is held to being the machine named, by address and by Tailscale's own id for it.
        if from.ip() != std::net::IpAddr::V4(other.ip) { note!("Turned away a connection from {}: it isn't {with}.", from.ip()); continue }
        if zt.is_none() && !tailscale::status().and_then(|now| tailscale::known(&now, with)).is_ok_and(|now| now.is(&other)) {
            note!("Turned away a connection: Tailscale couldn't say just then that it is {with}.");
            continue;
        }
        stream.set_nonblocking(false).map_err(|e| e.to_string())?;
        let Some(mut link) = Wire::over(stream) else { continue };
        if let Some(z) = &zt {
            z.check()?;
            if z.secure(&mut link).is_err() { note!("Rejected unauthenticated introduction."); continue }
        }
        let first = link.read(LINE);
        if first.as_deref() != Ok("offer?") {
            // What only a Mac does (standing in for a device that is picked): said, and waited on again.
            if first.is_ok_and(|said| said.starts_with("pairable ")) { let _ = link.send("ended failed"); }
            continue;
        }
        if link.send("device?").is_err() { continue }
        let Ok(said) = link.read(LINE) else { continue };
        let Some(line) = said.strip_prefix("device ") else { continue };
        match paired(link, with, &me, own, other.ip, Some(line), name.clone(), passphrase.as_deref(), &host, &shown, zt.as_ref(), None) {
            Ok(said) => return Ok(said),
            Err(Stopped::Again(why)) if zt.is_none() && tried + 1 < TRIES => {
                tried += 1;
                until = Instant::now() + CONNECT;
                note!("{why}\nStill waiting for {with}: run its command again (10 minutes at most).");
            }
            Err(Stopped::Again(why)) | Err(Stopped::For(why)) => return Err(why),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paired(mut link: Wire, with: &str, me: &str, own: Ipv4Addr, only: Ipv4Addr, line: Option<&str>, name: Option<String>, passphrase: Option<&str>, host: &str, shown: &str, zt: Option<&crate::zerotier::Route>, replacement: Option<&device::Replacement>) -> Result<String, Stopped> {
    let refuse = |link: &mut Wire, how: &str, why: String| -> Result<String, Stopped> { let _ = link.send(&format!("result failed {how}")); Err(Stopped::For(why)) };
    // A dashboard introduction already has a pinned device. A fresh phone
    // need not advertise a service or have a previous pairing to get this far.
    let (peer, alias, port) = match line {
        Some(line) => match lines::device(line) {
            Ok(d) => (d.peer, d.name, d.port),
            Err(_) => return refuse(&mut link, "failed", format!("{with} sent something that isn't a device")),
        },
        None => {
            let z = zt.filter(|z| z.relay().is_some()).ok_or_else(|| Stopped::For("missing relay".into()))?;
            (z.phone_name().to_owned(), z.phone_name().to_owned(), device::PORTS.start)
        }
    };
    // Resolve only against local policy. Never take a device IP from the introducer.
    let asked = device_named(&peer, with);
    let there = match zt {
        Some(z) => z.check().and_then(|()| z.device(&peer)).map_err(Stopped::For)?,
        None => match tailscale::status().and_then(|now| tailscale::known(&now, asked)) {
            Ok(there) => there,
            Err(why) => return refuse(&mut link, "failed", format!("the device {with} names ({asked}) isn't on this machine's tailnet: {why}")),
        },
    };
    // The app sends the name its owner gave the device; a file here is named as Tailscale names it.
    let name = name.unwrap_or_else(|| if peer == ITSELF { filed(short(&there.dns)) } else { filed(&alias) });
    // "exists" where the name is taken; a name that can't be one here isn't that.
    let check = match replacement {
        Some(old) => old.check(&name, there.ip),
        None => device::free(&name),
    };
    if let Err(why) = check { return refuse(&mut link, if why.contains("saved here already") { "exists" } else { "failed" }, why); }
    let via_relay = zt.filter(|z| z.relay().is_some());
    let transport = match via_relay {
        Some(z) => {
            let socket = crate::rendezvous::outbound(z).map_err(Stopped::For)?;
            Pairing::from_outbound(shown, MODEL, host, socket)
        }
        None => {
            let socket = TcpListener::bind((own, 0)).map_err(|e| Stopped::For(format!("can't listen on {own}: {e}")))?;
            Pairing::listen_on(shown, MODEL, host, socket, &only.to_string())
        }
    };
    let (pairing, advert) = match transport {
        Ok(listening) => listening,
        Err(why) => return refuse(&mut link, "failed", format!("couldn't listen for the device: {why}")),
    };
    let offer = match offer(&advert) { Ok(offer) => offer, Err(why) => return refuse(&mut link, "failed", why) };
    let attempt = uuid().map_err(Stopped::For)?;
    link.send(&format!("offer {offer}")).and_then(|()| link.send(&format!("attempt {attempt}"))).map_err(Stopped::For)?;
    if via_relay.is_some() {
        note!("{with} has the discovery offer. Both computers connected outbound.");
    } else {
        note!("{with} carries the pairing connection to TCP port {} here.", lines::offer(&offer).map_err(Stopped::For)?.port);
    }
    note!("On the device choose Settings › Privacy & Security › Developer Mode › “{shown}”. Enter the code shown here.");
    let pairing = dashboard_mode(pairing);
    let (told, waits) = waiting(&pairing);
    let until = Instant::now() + PAIRING;
    let answer = loop {
        match told.recv_timeout(Duration::from_millis(200)) {
            // The code: shown here, and sent to where the device is.
            Ok(Told::Code(digits)) => {
                if !crate::worker::display(&digits) { note!("Code: {digits}"); }
                if zt.is_none() { let _ = link.send(&format!("code {digits}")); }
            }
            Ok(Told::Line(line)) => { note!("Pairing: {line}"); continue }
            Ok(Told::Answer(answer)) => break Ok(answer),
            Err(_) => {}
        }
        if Instant::now() >= until { break Err("no pairing was made in 7 minutes".to_string()) }
        match link.read(Duration::from_millis(100)) {
            Ok(said) if said.starts_with("ended ") => break Err(format!("{with} ended it: {}", why_ended(&said[6..]))),
            Err(why) if why == wire::CLOSED => break Err(format!("{with} went away")),
            _ => {}
        }
    };
    if answer.is_err() { pairing.cancel(); }
    let _ = waits.join();
    let answer = match answer.or_else(|why| late(&told).ok_or(why)) {
        Ok(answer) => answer,
        Err(why) => return refuse(&mut link, "failed", format!("{why}: nothing was kept. Run both commands again")),
    };
    report_before_pin(&answer);
    let made = match device::said(answer) {
        Ok(made) => made,
        Err(why) => {
            let _ = link.send("result failed not-paired");
            return Err(Stopped::Again(format!("The device didn't pair ({why}): nothing was kept. If “{shown}” is in the device's list all the same, remove it there.")));
        }
    };
    let Some(key) = made["pairing"].as_str() else { return refuse(&mut link, "failed", "the pairing came without its key".into()) };
    // Tried before it is kept, over the tailnet as it will be used: one that doesn't open the device isn't kept.
    if let Some(z) = zt { z.check().map_err(Stopped::For)?; }
    crate::worker::stage("verifying");
    note!("The device paired. Checking the direct connection before saving it: leave this running.");
    let result = match replacement {
        Some(old) => old.keep(&name, there.ip, port, key),
        None => device::keep(&name, there.ip, port, key, passphrase),
    };
    match result {
        Ok(kept) => {
            let _ = link.send("result done on");
            Ok(format!("Paired with {} as “{shown}”, and it connects. {kept}\nTo withdraw it: `roamrunctl devices remove {name}`, and remove “{shown}” on the device, in that list.", alias))
        }
        Err(why) => refuse(&mut link, "not-kept", format!("paired, but not kept here ({why}): remove “{shown}” on the device, in that list, and run both commands again (this machine is {me})")),
    }
}

/// `roamrunctl pair control --to <device>`: a device on this machine's own Wi‑Fi, paired here and now. This
/// machine announces itself there, the device is picked on its own screen, and the code shows here.
pub fn here(to: &str, name: Option<String>, sealed: bool, network: crate::zerotier::Options) -> Result<String, String> {
    let zt = network.load(crate::zerotier::Role::Local)?;
    let (device, dns) = match &zt {
        Some(z) => (z.device(to)?, z.own().name.clone()),
        None => {
            let status = tailscale::status()?;
            (tailscale::peer(&status, to)?, status.this.dns_name)
        }
    };
    let me = short(&dns).to_string();
    // The device finds this machine by what is announced on the Wi‑Fi both are on, and is known there by its address.
    let lan = device.lan.ok_or_else(|| format!("Tailscale doesn't reach {} directly on a network this machine is on (relayed, or over IPv6): to pair here the device has to be on this machine's Wi‑Fi. From elsewhere: roamrunctl pair control --with <a machine on its Wi‑Fi>", device.dns))?;
    let local = match crate::lan_ip(lan, zt.as_ref().map(|z| z.lan()).transpose()?) {
        Ok((local, _)) => local,
        Err(_) => return Err(format!("this machine has no address on {}'s network: to pair here it has to be on the device's Wi‑Fi. From elsewhere: roamrunctl pair control --with <a machine on its Wi‑Fi>", device.dns)),
    };
    let name = name.unwrap_or_else(|| filed(short(&device.dns)));
    let replacement = if network.replace {
        Some(device::Replacement::prepare(&name, device.ip)?)
    } else {
        device::free(&name)?;
        None
    };
    // Before the device is asked anything: a pairing made and then not kept would leave it paired with nothing here.
    let passphrase = if sealed { Some(secret::passphrase("the pairing", true)?) } else { None };
    let host = host_id()?;
    let shown = lines::announced_name(&dns).ok_or("this machine's Tailscale name can't be shown on a device: rename it there")?;
    let socket = TcpListener::bind((local, 0)).inspect_err(|_| crate::worker::stage("listener-failed")).map_err(|e| format!("can't listen on {local}: {e}"))?;
    let (pairing, advert) = Pairing::listen_on(&shown, MODEL, &host, socket, &lan.to_string()).map_err(|why| format!("couldn't listen for the device: {why}"))?;
    let read = lines::offer(&offer(&advert)?)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let announcement = crate::pairing_offer::publish(local, read.port, &read)?;
    crate::worker::ready();
    say(&format!("Announced “{shown}” on {local} (TCP port {}, which {lan} has to be let in on); only {} is taken. On the device: Settings › Privacy & Security › Developer Mode › “{shown}”, and type the code that shows here. 7 minutes at most; Ctrl-C gives up.", read.port, device.dns));
    let pairing = dashboard_mode(pairing);
    let (told, waits) = waiting(&pairing);
    let until = Instant::now() + PAIRING;
    let mut came = false;
    let mut rejected = false;
    let answer = runtime.block_on(async {
        // Ctrl-C, and a closed terminal or a dropped ssh session too.
        let answer = match crate::stops() {
            Err(why) => Err(why),
            Ok(mut stopped) => loop {
                match told.try_recv() {
                    Ok(Told::Code(digits)) => {
                        if !crate::worker::display(&digits) { say(&format!("Code: {digits}")); }
                    }
                    Ok(Told::Line(line)) => {
                        if !came && !rejected && line.contains(", turned away: only ") {
                            rejected = true;
                            crate::worker::stage("wrong-source");
                        }
                        if !came && from_the_device(&line) { came = true; crate::worker::contact(); }
                        say(&format!("Pairing: {line}"));
                        continue;
                    }
                    Ok(Told::Answer(answer)) => break Ok(answer),
                    Err(_) => {}
                }
                if Instant::now() >= until { break Err("no pairing was made in 7 minutes".to_string()) }
                tokio::select! {
                    _ = stopped.changed() => break Err("stopped".to_string()),
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            },
        };
        // Taken off the Wi‑Fi however it ended: left there, the device would go on offering to pair with it.
        announcement.withdraw().await;
        answer
    });
    if answer.is_err() { pairing.cancel(); }
    let _ = waits.join();
    let answer = answer.or_else(|why| late(&told).ok_or(why))
        .map_err(|why| if why.starts_with("no pairing") && !came {
            format!("{why}: nothing was kept. If the device showed “{shown}” and nothing came of picking it: this machine's firewall may keep the device ({lan}) from TCP port {} here", read.port)
        } else { format!("{why}: nothing was kept") })?;
    report_before_pin(&answer);
    let made = device::said(answer).map_err(|why| format!("the device didn't pair ({why}): nothing was kept. If “{shown}” is in the device's list all the same, remove it there. Run this again"))?;
    let key = made["pairing"].as_str().ok_or("the pairing came without its key")?;
    // Tried before it is kept, over the tailnet as it will be used.
    if let Some(z) = zt { z.check()?; }
    crate::worker::stage("verifying");
    say("The device paired. Checking the direct connection before saving it: leave this running.");
    let result = if crate::worker::dashboard_pairing() {
        device::keep_wifi(&name, device.ip, lan, key, replacement.as_ref())
    } else {
        device::keep(&name, device.ip, 49152, key, passphrase.as_deref())
    };
    match result {
        Ok(kept) => Ok(format!("Paired with {} as “{shown}”, and it connects. {kept}\nTo withdraw it: `roamrunctl devices remove {name}`, and remove “{shown}” on the device, in that list.", device.dns)),
        Err(why) => Err(format!("paired, but not kept here ({why}): remove “{shown}” on the device, in that list, and run this again (this machine is {me})")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_listened_with_reads_as_an_offer() {
        let advert = r#"{"port":50123,"identifier":"0F0E0D0C-0B0A-4908-8706-050403020100","txt":{"identifier":"0F0E0D0C-0B0A-4908-8706-050403020100","authTag":"dGFn","model":"Mac17,7","name":"box","flags":"1","ver":"24","minVer":"17"}}"#;
        let line = offer(advert).unwrap();
        let read = lines::offer(&line).unwrap();
        assert_eq!((read.port, read.txt["name"].as_str()), (50123, "box"));
        assert!(offer("{}").is_err() && offer("not json").is_err());
        assert!(offer(r#"{"port":1,"txt":{"name":"only"}}"#).is_err());
    }

    #[test]
    fn an_id_is_one_and_a_name_is_a_files() {
        let id = uuid().unwrap();
        assert!(lines::is_uuid(&id) && id != uuid().unwrap());
        assert_eq!(filed("Taro's iPhone 15"), "Taro-s-iPhone-15");
        // Not a name a command would read as an option.
        assert_eq!((filed("太郎のiPhone"), filed("太郎")), ("iPhone".to_string(), "device".to_string()));
        // Nor one a folder hides.
        assert_eq!((filed(".hidden"), filed("..")), ("hidden".to_string(), "device".to_string()));
        // This machine's id is made once, and is that from then on.
        let id = host_id().unwrap();
        assert!(lines::is_uuid(&id) && host_id().unwrap() == id);
    }

    /// Both ways of pairing wait here: a connection that ends before a code, and one turned away, are said while the wait goes on.
    #[test]
    fn what_comes_to_the_listener_is_said() {
        for (only, word) in [("127.0.0.1", "(0 bytes read, 0 written): it closed the connection"), ("192.0.2.1", ", turned away: only 192.0.2.1 is answered")] {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = socket.local_addr().unwrap();
            let (pairing, _) = Pairing::listen_on("test", MODEL, "test-host", socket, only).unwrap();
            let pairing = dashboard_mode(pairing);
            let (told, waits) = waiting(&pairing);
            let next = || match told.recv_timeout(Duration::from_secs(10)).unwrap() { Told::Line(line) => line, _ => panic!("the wait goes on") };
            assert_eq!(next(), format!("listening on {at}"));
            drop(std::net::TcpStream::connect(at).unwrap());
            let mut line = next();
            assert!(line.starts_with("a connection from 127.0.0.1:"), "{line}");
            assert_eq!(from_the_device(&line), only == "127.0.0.1", "{line}");
            assert!(!from_the_device("a connection couldn't be taken (Too many open files); more that can't aren't logged"));
            if only == "127.0.0.1" { line = next(); }
            assert!(line.ends_with(word), "{line}");
            pairing.cancel();
            assert!(matches!(told.recv_timeout(Duration::from_secs(10)).unwrap(), Told::Answer(answer) if answer.contains("cancelled")));
            waits.join().unwrap();
        }
    }

    #[test]
    fn the_app_on_the_device_is_the_device() {
        assert_eq!(device_named("this-device.invalid", "my-iphone"), "my-iphone");
        assert_eq!(device_named("my-ipad.tail.ts.net", "my-pc"), "my-ipad.tail.ts.net");
    }
}
