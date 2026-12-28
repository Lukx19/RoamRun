//! A local Wi-Fi offer, held only for the lifetime of one pairing attempt.
use crate::lines::Offer;
use std::net::Ipv4Addr;

#[cfg(target_os = "macos")]
type Registration = roamrun_device::bonjour::Advertisement;
#[cfg(not(target_os = "macos"))]
type Registration = crate::announce::Announcement;

pub struct Advertisement(Registration);

pub fn publish(local: Ipv4Addr, port: u16, offer: &Offer) -> Result<Advertisement, String> {
    let identifier = offer.txt.get("identifier").ok_or("missing identifier")?;
    #[cfg(target_os = "macos")]
    let registration = {
        let interface = if_addrs::get_if_addrs()
            .map_err(|_| "cannot read interfaces")?
            .into_iter()
            .find(|i| i.is_oper_up() && i.ip() == std::net::IpAddr::V4(local))
            .ok_or("local interface unavailable")?;
        roamrun_device::bonjour::advertise(&interface.name, local, identifier, port, &offer.txt)
    };
    #[cfg(not(target_os = "macos"))]
    let registration = crate::announce::start(
        &format!("{}.local.", crate::HOST_SERVICE),
        identifier,
        local,
        port,
        &offer.txt,
    );
    registration
        .inspect_err(|_| crate::worker::stage("bonjour-failed"))
        .map(Advertisement)
}

impl Advertisement {
    pub async fn withdraw(self) {
        #[cfg(target_os = "macos")]
        drop(self.0);
        #[cfg(not(target_os = "macos"))]
        {
            if !self.0.unregister().await {
                note!("The announcement may linger on this network for a while.");
            }
            self.0.shutdown().await;
        }
    }
}
