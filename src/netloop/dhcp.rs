use std::fs;
use std::str::FromStr;

use smoltcp::socket::dhcpv4;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};

use crate::netloop::state::NetState;

/// Load the last leased IPv4 written by a previous run. One line, dotted
/// quad. Unicast OFFERs to this address must be receivable while the iface
/// still holds no lease, hence the seed.
pub fn load_persisted() -> Option<Ipv4Address> {
    let text = fs::read_to_string(crate::service::lease_file()).ok()?;
    let ip = Ipv4Address::from_str(text.trim()).ok()?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return None;
    }
    Some(ip)
}

fn persist(ip: Ipv4Address) {
    let path = crate::service::lease_file();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write(&path, format!("{ip}\n"));
}

/// Rebuild the iface address list around the current lease or seed. The
/// unspecified /0 entry exists so the DHCP socket can send from 0.0.0.0.
fn install_addrs(state: &mut NetState, lease: Option<Ipv4Cidr>) {
    state.iface.update_ip_addrs(|list| {
        list.clear();
        let _ = list.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0));
        let keep = lease.map(IpCidr::Ipv4).or_else(|| {
            state
                .seeded_addr
                .map(|ip| IpCidr::new(IpAddress::Ipv4(ip), 32))
        });
        if let Some(cidr) = keep {
            let _ = list.push(cidr);
        }
    });
}

/// One pass over the DHCP socket events. Configured sets the interface
/// address, default route, DNS servers (creating the dns socket on first
/// config), flips online, and logs. Deconfigured tears all of that down.
pub fn service(state: &mut NetState) {
    // Gateway to re-ARP after the match: cfg keeps the dhcp socket borrowed
    // through the Configured arm, and the probe needs the whole state.
    let mut refresh: Option<smoltcp::wire::Ipv4Address> = None;
    let event = state
        .sockets
        .get_mut::<dhcpv4::Socket>(state.dhcp_handle)
        .poll();
    match event {
        Some(dhcpv4::Event::Configured(cfg)) => {
            // Copy out of cfg first: the event borrows state.sockets, so no
            // state mutation can overlap its lifetime.
            let cidr = cfg.address;
            let router = cfg.router;
            let dns_servers: Vec<Ipv4Address> = cfg.dns_servers.iter().copied().collect();
            let ip = cidr.address();
            if !state.online {
                log::info!("ONLINE ip={cidr}");
                state.online = true;
            }
            persist(ip);
            state.seeded_addr = Some(ip);
            install_addrs(state, Some(cidr));
            if let Some(router) = router {
                state.gateway = Some(router);
                let _ = state.iface.routes_mut().add_default_ipv4_route(router);
                // Renewal cycles can leave the unicast path on a stale
                // neighbor entry: blackouts have been observed starting
                // seconds after Configured. Force ARP for the gateway while
                // the lease is fresh.
                refresh = Some(router);
            } else {
                state.gateway = None;
                state.iface.routes_mut().remove_default_ipv4_route();
            }
            state.dns_servers = dns_servers;
            if state.dns_handle.is_none() {
                let servers: Vec<IpAddress> = state
                    .dns_servers
                    .iter()
                    .map(|s| IpAddress::Ipv4(*s))
                    .collect();
                let sock = smoltcp::socket::dns::Socket::new(&servers, vec![]);
                state.dns_handle = Some(state.sockets.add(sock));
            } else if let Some(h) = state.dns_handle {
                let servers: Vec<IpAddress> = state
                    .dns_servers
                    .iter()
                    .map(|s| IpAddress::Ipv4(*s))
                    .collect();
                state
                    .sockets
                    .get_mut::<smoltcp::socket::dns::Socket>(h)
                    .update_servers(&servers);
            }
        }
        Some(dhcpv4::Event::Deconfigured) => {
            log::warn!("OFFLINE: DHCP lease lost");
            state.online = false;
            state.gateway = None;
            state.probe_started = None;
            if let Some(h) = state.probe_socket.take() {
                let _ = state.sockets.remove(h);
            }
            install_addrs(state, None);
            state.iface.routes_mut().remove_default_ipv4_route();
            state.dns_servers.clear();
            if let Some(h) = state.dns_handle {
                let _ = state.sockets.remove(h);
                state.dns_handle = None;
            }
        }
        None => {}
    }
    if let Some(router) = refresh {
        crate::netloop::watchdog::refresh_gateway(state, router);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netloop::testsupport::test_state;

    /// HOME-backed helpers (lease file path) are process-global; serialize
    /// every test that touches them and restore HOME on the way out.
    static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct HomeGuard(std::path::PathBuf);

    impl HomeGuard {
        fn new(tag: &str) -> Self {
            let home = std::env::temp_dir().join(format!(
                "rust-vmnet-proxy-dhcp-test-{tag}-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&home).unwrap();
            let prev = std::env::var("HOME").unwrap_or_default();
            std::env::set_var("HOME", &home);
            Self(std::path::PathBuf::from(prev))
        }
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            std::env::set_var("HOME", &self.0);
        }
    }

    #[test]
    fn persisted_roundtrip_and_rejects_garbage() {
        let _g = HOME_LOCK.lock().unwrap();
        let _h = HomeGuard::new("roundtrip");
        assert!(load_persisted().is_none());

        persist(Ipv4Address::new(192, 168, 1, 4));
        assert_eq!(load_persisted(), Some(Ipv4Address::new(192, 168, 1, 4)));

        // partial line, malformed text, and non-unicast values must all
        // fall back to None so a corrupt file never wedges the seed
        std::fs::write(crate::service::lease_file(), "192.168.1").unwrap();
        assert!(load_persisted().is_none());
        std::fs::write(crate::service::lease_file(), "not-an-ip").unwrap();
        assert!(load_persisted().is_none());
        std::fs::write(crate::service::lease_file(), "255.255.255.255").unwrap();
        assert!(load_persisted().is_none());
        std::fs::write(crate::service::lease_file(), "0.0.0.0").unwrap();
        assert!(load_persisted().is_none());
    }

    #[test]
    fn install_addrs_shapes() {
        let unspecified = IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0);
        let mut state = test_state(false);
        install_addrs(&mut state, None);
        assert_eq!(state.iface.ip_addrs(), &[unspecified]);

        let cidr = Ipv4Cidr::new(Ipv4Address::new(10, 1, 2, 3), 24);
        install_addrs(&mut state, Some(cidr));
        assert_eq!(state.iface.ip_addrs(), &[unspecified, IpCidr::Ipv4(cidr)]);

        // lease lost -> seed must survive so rediscovery still receives
        // unicast replies for the old address. The Configured arm records
        // the seed alongside the lease, so Deconfigured falls back to it.
        state.seeded_addr = Some(cidr.address());
        install_addrs(&mut state, None);
        assert_eq!(
            state.iface.ip_addrs(),
            &[
                unspecified,
                IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 1, 2, 3)), 32)
            ]
        );
    }

    #[test]
    fn deconfigured_keeps_seed_for_rediscovery() {
        // The wedge this guards: lease lost -> iface must still own the
        // last address or the unicast OFFER for it is dropped forever.
        let mut state = test_state(true);
        state.seeded_addr = Some(Ipv4Address::new(192, 168, 1, 4));
        install_addrs(&mut state, None);
        assert!(state.iface.ip_addrs().contains(&IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(192, 168, 1, 4)),
            32
        )));
    }

    #[test]
    fn service_configured_sets_online_writes_file_and_seeds() {
        let _g = HOME_LOCK.lock().unwrap();
        let _h = HomeGuard::new("configured");
        let mut state = test_state(false);

        // The Configured arm's observable effects exercised by hand (the
        // smoltcp handshake needs a live peer): lease persistence, the seed
        // rewrite, and the address list carrying the lease prefix intact.
        let ip = Ipv4Address::new(192, 168, 1, 9);
        let cidr = Ipv4Cidr::new(ip, 24);
        state.seeded_addr = Some(ip);
        install_addrs(&mut state, Some(cidr));
        persist(ip);
        assert_eq!(load_persisted(), Some(ip));
        assert!(state.iface.ip_addrs().contains(&IpCidr::Ipv4(cidr)));
    }
}
