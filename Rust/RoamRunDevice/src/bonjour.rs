//! Native macOS pairing advertisements. Keep the DNS-SD reference and the
//! callback context on the registering thread until the offer is withdrawn.
use std::ffi::{c_char, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::ptr;
use uuid::Uuid;

const NO_AUTO_RENAME: u32 = 0x8;
const UNIQUE: u32 = 0x20;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;
type Record = *mut c_void;
type RecordReply = unsafe extern "C" fn(Service, Record, u32, i32, *mut c_void);

type Service = *mut c_void;
type Reply = unsafe extern "C" fn(
    Service,
    u32,
    i32,
    *const c_char,
    *const c_char,
    *const c_char,
    *mut c_void,
);

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[link(name = "System")]
unsafe extern "C" {
    fn if_nametoindex(name: *const c_char) -> u32;
    fn poll(fds: *mut PollFd, count: u32, timeout_ms: i32) -> i32;
    fn DNSServiceCreateConnection(service: *mut Service) -> i32;
    fn DNSServiceRegisterRecord(
        service: Service,
        record: *mut Record,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: u16,
        class: u16,
        len: u16,
        data: *const c_void,
        ttl: u32,
        reply: RecordReply,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRegister(
        service: *mut Service,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: *const c_char,
        domain: *const c_char,
        host: *const c_char,
        port: u16,
        len: u16,
        txt: *const c_void,
        reply: Reply,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: Service) -> i32;
    fn DNSServiceProcessResult(service: Service) -> i32;
    fn DNSServiceRefDeallocate(service: Service);
}

struct Registration {
    expected: CString,
    confirmed: bool,
}

unsafe extern "C" fn registered(
    _: Service,
    _: u32,
    error: i32,
    name: *const c_char,
    _: *const c_char,
    _: *const c_char,
    context: *mut c_void,
) {
    // SAFETY: only called synchronously by DNSServiceProcessResult while
    // Registration is alive. The reply strings are borrowed for this call.
    let state = unsafe { &mut *context.cast::<Registration>() };
    state.confirmed = error == 0
        && !name.is_null()
        && unsafe { CStr::from_ptr(name) } == state.expected.as_c_str();
}

unsafe extern "C" fn address_registered(
    _: Service,
    _: Record,
    _: u32,
    error: i32,
    context: *mut c_void,
) {
    // SAFETY: the connection owns this boxed context until deallocation.
    let state = unsafe { &mut *context.cast::<Registration>() };
    state.confirmed = error == 0;
}

struct Registered {
    service: Service,
    state: Box<Registration>,
}

impl Registered {
    fn confirm(&mut self) -> Result<(), String> {
        // SAFETY: this thread is the sole reader. ProcessResult delivers the
        // reply synchronously, with the box still at its original address.
        unsafe {
            let mut fd = PollFd {
                fd: DNSServiceRefSockFD(self.service),
                events: 1,
                revents: 0,
            };
            if fd.fd < 0
                || poll(&mut fd, 1, 5000) != 1
                || fd.revents & 1 == 0
                || DNSServiceProcessResult(self.service) != 0
                || !self.state.confirmed
            {
                return Err("macOS did not confirm the requested Bonjour record".into());
            }
        }
        Ok(())
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        // SAFETY: each reference is uniquely owned here. Closing the address
        // connection also withdraws the A record registered on it.
        unsafe { DNSServiceRefDeallocate(self.service) }
    }
}

// Drop the service before withdrawing its address, including on cancellation.
pub struct Advertisement {
    _offer: Registered,
    _address: Registered,
}

fn address_name() -> CString {
    // The Mac's default hostname can resolve to IPv6 or another interface.
    // Use a fresh name per offer so a cached answer can't outlive a LAN change.
    CString::new(format!("rr-intro-{}.local.", Uuid::new_v4().simple())).unwrap()
}

fn register_address(index: u32, local: Ipv4Addr) -> Result<Registered, String> {
    if index == 0
        || local.is_unspecified()
        || local.is_multicast()
        || local.is_loopback()
        || local.is_broadcast()
    {
        return Err("missing Wi-Fi IPv4 address".into());
    }
    let mut service = ptr::null_mut();
    let mut record = ptr::null_mut();
    let state = Box::new(Registration {
        expected: address_name(),
        confirmed: false,
    });
    let octets = local.octets();
    // SAFETY: DNS-SD copies the four network-order bytes before returning.
    // The connection stays alive for the lifetime of the service registration.
    unsafe {
        if DNSServiceCreateConnection(&mut service) != 0 {
            return Err("cannot open a Bonjour connection".into());
        }
        let mut address = Registered { service, state };
        let context = ptr::from_mut(address.state.as_mut()).cast();
        if DNSServiceRegisterRecord(
            service,
            &mut record,
            UNIQUE,
            index,
            address.state.expected.as_ptr(),
            DNS_TYPE_A,
            DNS_CLASS_IN,
            4,
            octets.as_ptr().cast(),
            30,
            address_registered,
            context,
        ) != 0
        {
            return Err("macOS refused the Wi-Fi address record".into());
        }
        address.confirm()?;
        Ok(address)
    }
}

pub fn advertise(
    interface: &str,
    local: Ipv4Addr,
    identifier: &str,
    port: u16,
    fields: &std::collections::BTreeMap<String, String>,
) -> Result<Advertisement, String> {
    let interface = CString::new(interface).map_err(|_| "invalid interface")?;
    let mut state = Box::new(Registration {
        expected: CString::new(identifier).map_err(|_| "invalid identifier")?,
        confirmed: false,
    });
    let mut txt = Vec::new();
    for (key, value) in fields {
        let field = format!("{key}={value}");
        txt.push(u8::try_from(field.len()).map_err(|_| "oversized TXT field")?);
        txt.extend_from_slice(field.as_bytes());
    }
    let len = u16::try_from(txt.len()).map_err(|_| "oversized TXT record")?;
    // SAFETY: the C strings and TXT buffer live through registration. DNS-SD
    // retains only the callback and its stable boxed context. Index 0 would
    // advertise across interfaces, so never fall back to it.
    unsafe {
        let index = if_nametoindex(interface.as_ptr());
        if index == 0 || port == 0 {
            return Err("missing Bonjour interface or port".into());
        }
        let address = register_address(index, local)?;
        let mut service = ptr::null_mut();
        let err = DNSServiceRegister(
            &mut service,
            NO_AUTO_RENAME,
            index,
            state.expected.as_ptr(),
            c"_remotepairing-pairable-host._tcp".as_ptr(),
            c"local.".as_ptr(),
            address.state.expected.as_ptr(),
            port.to_be(),
            len,
            txt.as_ptr().cast(),
            registered,
            ptr::from_mut(state.as_mut()).cast(),
        );
        if err != 0 {
            return Err("macOS refused Bonjour registration".into());
        }
        let mut offer = Registered { service, state };
        offer.confirm()?;
        Ok(Advertisement {
            _offer: offer,
            _address: address,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_names_are_fresh_local_labels() {
        let first = address_name();
        assert_ne!(first, address_name());
        let name = first.to_str().unwrap();
        assert!(name.starts_with("rr-intro-") && name.ends_with(".local."));
        assert!(name.split('.').next().unwrap().len() <= 63);
    }

    #[test]
    fn reject_unscoped_addresses_before_opening_dns_sd() {
        assert!(register_address(0, Ipv4Addr::new(192, 0, 2, 1)).is_err());
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(224, 0, 0, 251),
        ] {
            assert!(register_address(1, ip).is_err());
        }
    }

    #[test]
    fn address_callback_must_succeed() {
        let mut state = Registration {
            expected: address_name(),
            confirmed: false,
        };
        let context = ptr::from_mut(&mut state).cast();
        for error in [0, -65548] {
            // SAFETY: the callback only uses this local context. No DNS-SD call.
            unsafe {
                address_registered(ptr::null_mut(), ptr::null_mut(), 0, error, context);
            }
            assert_eq!(state.confirmed, error == 0);
        }
    }
}
