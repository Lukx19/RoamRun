//! Ephemeral device codes. Only a signed poll from a configured address can
//! request a code. Only an authenticated dashboard can review and approve it.
use crate::*;
use rand::Rng;
use std::collections::{HashMap, VecDeque};
use subtle::ConstantTimeEq;

struct Pending {
    public: String,
    request: String,
    platform: String,
    pin: String,
    ticket: String,
    until: u64,
    last: u64,
}
#[derive(Default)]
pub struct Codes {
    pending: HashMap<String, Pending>,
    misses: VecDeque<u64>,
}
impl Codes {
    pub fn sweep(&mut self, t: u64) {
        self.pending
            .retain(|_, p| t < p.until && t.abs_diff(p.last) < 15000);
        self.misses.retain(|when| t.abs_diff(*when) < 300000);
    }
    pub fn waiting(&self, name: &str) -> bool {
        self.pending.contains_key(name)
    }
    pub fn remove(&mut self, name: &str) {
        self.pending.remove(name);
    }
    pub fn display(
        &mut self,
        name: &str,
        public: &str,
        request: &str,
        platform: &str,
        t: u64,
    ) -> Res<String> {
        require(URL.decode(request).is_ok_and(|v| v.len() == 24))?;
        if let Some(p) = self.pending.get_mut(name) {
            require(p.public == public && p.request == request)?;
            p.last = t;
            return Ok(p.pin.clone());
        }
        let pin = loop {
            let value = format!("{:06}", rand::rngs::OsRng.gen_range(0..1_000_000));
            if !self.pending.values().any(|p| p.pin == value) {
                break value;
            }
        };
        self.pending.insert(
            name.into(),
            Pending {
                public: public.into(),
                request: request.into(),
                platform: platform.into(),
                pin: pin.clone(),
                ticket: String::new(),
                until: t + 300000,
                last: t,
            },
        );
        Ok(pin)
    }
    fn review(&mut self, pin: &str, t: u64) -> Res<Value> {
        if self.misses.len() >= 5 {
            return Err("rate-limited");
        }
        require(pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()))?;
        let Some((name, p)) = self
            .pending
            .iter_mut()
            .find(|(_, p)| bool::from(p.pin.as_bytes().ct_eq(pin.as_bytes())))
        else {
            self.misses.push_back(t);
            return Err("invalid-code");
        };
        // A preview never changes trust. Another preview invalidates the old approval ticket.
        p.ticket = URL.encode(rand::random::<[u8; 24]>());
        let fingerprint = URL.encode(&Sha256::digest(decode::<32>(&p.public)?)[..12]);
        Ok(
            json!({"name":name,"platform":p.platform,"ticket":p.ticket,"fingerprint":fingerprint,"until":p.until}),
        )
    }
}
impl Lab {
    pub fn review_code(&mut self, req: &Value, t: u64) -> Res<Value> {
        self.codes.review(field(req, "pin")?, t)
    }
    pub fn confirm_code(&mut self, req: &Value) -> Res<()> {
        let name = field(req, "name")?;
        let p = self.codes.pending.get(name).ok_or("invalid-code")?;
        let ticket = field(req, "ticket")?;
        require(
            !p.ticket.is_empty()
                && bool::from(p.ticket.as_bytes().ct_eq(ticket.as_bytes()))
                && !self.store.db.accounts.contains_key(name)
                && !self.store.db.accounts.values().any(|key| key == &p.public),
        )?;
        self.store.change(|db| {
            db.accounts.insert(name.into(), p.public.clone());
        });
        self.codes.remove(name);
        self.invites.remove(name);
        Ok(())
    }
}
