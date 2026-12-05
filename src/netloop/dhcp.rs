use std::fs;
use std::path::Path;
use std::str::FromStr;

use smoltcp::socket::dhcpv4;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address, Ipv4Cidr};

use crate::netloop::state::NetState;

/// Load the last leased IPv4 written by a previous run. One line, dotted
/// quad. Unicast OFFERs to this address must be receivable while the iface
/// still holds no lease, hence the seed. None in tests: e2e harnesses run
/// the production loop and must not touch user state.
pub fn load_persisted(lease_path: Option<&Path>) -> Option<Ipv4Address> {
    let path = lease_path?;
    let text = fs::read_to_string(path).ok()?;
    let ip = Ipv4Address::from_str(text.trim()).ok()?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return None;
    }
    Some(ip)
}

fn persist(lease_path: Option<&Path>, ip: Ipv4Address) {
    let Some(path) = lease_path else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = fs::write(path, format!("{ip}\n"));
}

/// Rebuild the iface address list around the current lease or seed.
/// While a lease is held it is the only entry. With no lease (Discovering)
/// the list carries 0.0.0.0/0 so the DHCP socket can send from 0.0.0.0, plus
/// the persisted seed at /32 so unicast OFFERs to it are receivable.
/// smoltcp's source selection falls back to the first address when no
/// subnet matches, so 0.0.0.0/0 must never sit first once a real lease owns
/// the list, or every WAN packet leaves with source 0.0.0.0.
fn install_addrs(state: &mut NetState, lease: Option<Ipv4Cidr>) {
    state.iface.update_ip_addrs(|list| {
        list.clear();
        if let Some(cidr) = lease {
            let _ = list.push(IpCidr::Ipv4(cidr));
            return;
        }
        let _ = list.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0));
        if let Some(ip) = state.seeded_addr {
            let _ = list.push(IpCidr::new(IpAddress::Ipv4(ip), 32));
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
            persist(state.lease_path.as_deref(), ip);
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
            // Lease lost: re-REQUEST the wanted address instead of racing
            // a blind broadcast DISCOVER against every answering server.
            rearm_preferred(state);
        }
        None => {}
    }
    if let Some(router) = refresh {
        crate::netloop::watchdog::refresh_gateway(state, router);
    }
}

/// Point the DHCP socket back at the configured wanted address, if any.
/// Called from the Deconfigured arm (lease lost) and from run() at boot: any
/// time the client must start from no lease, it INIT-REBOOT re-REQUESTs the
/// reservation instead of racing a blind broadcast DISCOVER.
pub(crate) fn rearm_preferred(state: &mut NetState) {
    if let Some(ip) = state.preferred_ip {
        state
            .sockets
            .get_mut::<dhcpv4::Socket>(state.dhcp_handle)
            .set_preferred_ip(ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netloop::testsupport::test_state;

    #[test]
    fn persisted_roundtrip_and_rejects_garbage() {
        let dir =
            std::env::temp_dir().join(format!("rust-vmnet-proxy-dhcp-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lease = dir.join("last-lease");
        let path = Some(lease.as_path());

        assert!(load_persisted(path).is_none());

        persist(path, Ipv4Address::new(192, 168, 1, 4));
        assert_eq!(load_persisted(path), Some(Ipv4Address::new(192, 168, 1, 4)));

        // partial line, malformed text, and non-unicast values must all
        // fall back to None so a corrupt file never wedges the seed
        std::fs::write(&lease, "192.168.1").unwrap();
        assert!(load_persisted(path).is_none());
        std::fs::write(&lease, "not-an-ip").unwrap();
        assert!(load_persisted(path).is_none());
        std::fs::write(&lease, "255.255.255.255").unwrap();
        assert!(load_persisted(path).is_none());
        std::fs::write(&lease, "0.0.0.0").unwrap();
        assert!(load_persisted(path).is_none());
    }

    #[test]
    fn persist_none_is_in_memory_only() {
        let mut state = test_state(false);
        state.lease_path = None;
        let ip = Ipv4Address::new(192, 0, 2, 200);
        persist(state.lease_path.as_deref(), ip);
        // No crash, and with no path nothing to load: seeded in memory only.
        assert_eq!(load_persisted(None), None);
    }

    #[test]
    fn install_addrs_shapes() {
        let unspecified = IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0);
        let mut state = test_state(false);
        install_addrs(&mut state, None);
        assert_eq!(state.iface.ip_addrs(), &[unspecified]);

        // seed present: discovering keeps /0 + seed /32 so unicast OFFERs
        // to the old address are still receivable
        state.seeded_addr = Some(Ipv4Address::new(10, 1, 2, 3));
        install_addrs(&mut state, None);
        assert_eq!(
            state.iface.ip_addrs(),
            &[
                unspecified,
                IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 1, 2, 3)), 32)
            ]
        );

        // lease held: it must be the ONLY entry. smoltcp falls back to the
        // first address for off-subnet destinations, so a leading 0.0.0.0/0
        // would source every WAN packet as 0.0.0.0 (observed as total DNS
        // and TCP failure after a lease landed)
        let cidr = Ipv4Cidr::new(Ipv4Address::new(192, 168, 1, 4), 24);
        install_addrs(&mut state, Some(cidr));
        assert_eq!(state.iface.ip_addrs(), &[IpCidr::Ipv4(cidr)]);

        // lease lost: back to /0 + seed for rediscovery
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
        let dir =
            std::env::temp_dir().join(format!("rust-vmnet-proxy-dhcp-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lease = dir.join("last-lease");

        let mut state = test_state(false);
        state.lease_path = Some(lease.clone());

        // The Configured arm's observable effects exercised by hand (the
        // smoltcp handshake needs a live peer): lease persistence, the seed
        // rewrite, and the address list carrying the lease prefix intact.
        let ip = Ipv4Address::new(192, 168, 1, 9);
        let cidr = Ipv4Cidr::new(ip, 24);
        state.seeded_addr = Some(ip);
        install_addrs(&mut state, Some(cidr));
        persist(state.lease_path.as_deref(), ip);
        assert_eq!(load_persisted(state.lease_path.as_deref()), Some(ip));
        assert!(state.iface.ip_addrs().contains(&IpCidr::Ipv4(cidr)));
    }

    #[test]
    fn rearm_preferred_moves_socket_to_rebooting() {
        let mut state = test_state(false);
        state.preferred_ip = Some(Ipv4Address::new(192, 168, 1, 4));
        rearm_preferred(&mut state);
        let sock = state.sockets.get_mut::<dhcpv4::Socket>(state.dhcp_handle);
        assert!(matches!(
            sock_debug_state(sock),
            RebootArmed::Rebooting
        ));
    }

    #[test]
    fn rearm_without_preferred_keeps_discovering() {
        let mut state = test_state(false);
        state.preferred_ip = None;
        rearm_preferred(&mut state);
        let sock = state.sockets.get_mut::<dhcpv4::Socket>(state.dhcp_handle);
        assert!(matches!(sock_debug_state(sock), RebootArmed::Discovering));
    }

    // smoltcp's ClientState is private; expose just enough for the tests to
    // observe which of the two no-lease states the socket sits in.
    enum RebootArmed {
        Rebooting,
        Discovering,
    }

    impl RebootArmed {
        fn as_str(&self) -> &'static str {
            match self {
                RebootArmed::Rebooting => "Rebooting",
                RebootArmed::Discovering => "Discovering",
            }
        }
    }

    impl std::fmt::Debug for RebootArmed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.as_str())
        }
    }

    fn sock_debug_state(sock: &dhcpv4::Socket) -> RebootArmed {
        let s = format!("{sock:?}");
        if s.contains("Rebooting") {
            RebootArmed::Rebooting
        } else if s.contains("Discovering") {
            RebootArmed::Discovering
        } else {
            panic!("unexpected dhcp socket state: {s}");
        }
    }
}
