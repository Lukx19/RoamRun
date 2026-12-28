//! Native macOS pairing advertisements. Keep the DNS-SD reference and the
//! callback context on the registering thread until the offer is withdrawn.
use std::ffi::{c_char, c_void, CStr, CString};
use std::ptr;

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

pub struct Advertisement {
    service: Service,
    state: Box<Registration>,
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        // SAFETY: only successfully registered references are owned here.
        unsafe { DNSServiceRefDeallocate(self.service) }
    }
}

pub fn advertise(
    interface: &str,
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
        let mut service = ptr::null_mut();
        let err = DNSServiceRegister(
            &mut service,
            8,
            index,
            state.expected.as_ptr(),
            c"_remotepairing-pairable-host._tcp".as_ptr(),
            c"local.".as_ptr(),
            ptr::null(),
            port.to_be(),
            len,
            txt.as_ptr().cast(),
            registered,
            ptr::from_mut(state.as_mut()).cast(),
        );
        if err != 0 {
            return Err("macOS refused Bonjour registration".into());
        }
        let advert = Advertisement { service, state };
        let mut fd = PollFd {
            fd: DNSServiceRefSockFD(service),
            events: 1,
            revents: 0,
        };
        if fd.fd < 0
            || poll(&mut fd, 1, 5000) != 1
            || fd.revents & 1 == 0
            || DNSServiceProcessResult(service) != 0
            || !advert.state.confirmed
        {
            return Err("macOS did not confirm the requested Bonjour name".into());
        }
        Ok(advert)
    }
}
