//! Conversion from the `netdev` crate into our platform-agnostic types.
//!
//! This module also holds the interface enumeration and home-router lookup
//! shared by all `netdev`-capable platforms (linux, android, bsd, macos,
//! windows).
//!
//! This is the only module that depends on `netdev`. Everything it produces is
//! expressed in terms of the types defined in [`crate::interfaces`].

use std::net::IpAddr;

use netdev::interface::types::InterfaceType;

use super::{Interface, IpNet, Ipv6AddrFlags, State};
use crate::ip::{LocalAddresses, is_link_local, is_private, is_private_v6};

const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
/// The point-to-point flag, as every platform but Windows numbers it.
const IFF_POINTOPOINT: u32 = 0x10;
/// The type Linux gives an interface with no link-layer header (`ARPHRD_NONE`),
/// which netdev has no name for.
const ARPHRD_NONE: u32 = 0xFFFE;

/// The platform whose way of telling a tunnel interface applies, see
/// [`is_tunnel`]. A parameter rather than a `cfg`, so every platform's rules
/// are tested on any host: outside the tests only the host's own is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
enum TunnelRules {
    /// Linux and Android: a tun device, WireGuard and the IP-in-IP tunnels all
    /// set the point-to-point flag. An XFRM (IPsec) interface does not, and is
    /// known by its type alone: `ARPHRD_NONE`, an interface with no link-layer
    /// header, which the others mostly report as well. An Android app may not
    /// read the type.
    Linux,
    /// macOS, iOS and tvOS: by name. The point-to-point flag is on the
    /// cellular interface as well, and the type netdev reports says how an
    /// interface is used (wired, Wi-Fi, cellular), not what it is.
    Apple,
    /// Windows: by type. Wintun and WireGuardNT adapters and OpenVPN's DCO
    /// one are "proprietary virtual"; the built-in VPN client is PPP.
    Windows,
    /// The other BSDs and illumos: the type, or the point-to-point flag.
    Other,
}

impl TunnelRules {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const HOST: Self = Self::Linux;
    #[cfg(target_vendor = "apple")]
    const HOST: Self = Self::Apple;
    #[cfg(target_os = "windows")]
    const HOST: Self = Self::Windows;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "windows"
    )))]
    const HOST: Self = Self::Other;
}

/// Reports whether an interface is a layer-3 tunnel (see
/// [`Interface::is_tunnel`]), from its type, flags and name as `netdev` gives
/// them on the platform `rules` names.
fn is_tunnel(rules: TunnelRules, if_type: InterfaceType, flags: u32, name: &str) -> bool {
    // A cellular modem is a point-to-point link too, and it is the uplink.
    if matches!(
        if_type,
        InterfaceType::Loopback
            | InterfaceType::Wwan
            | InterfaceType::Wwanpp
            | InterfaceType::Wwanpp2
            | InterfaceType::Wman
    ) {
        return false;
    }
    let typed = matches!(if_type, InterfaceType::Tunnel | InterfaceType::Ppp);
    let point_to_point = flags & IFF_POINTOPOINT != 0;
    match rules {
        TunnelRules::Linux => {
            // 464XLAT's IPv4 side is a tun device (and netdev calls it a
            // tunnel by its name), but it carries the network's own IPv4.
            if name.starts_with("clat") || name.starts_with("v4-") {
                return false;
            }
            typed || point_to_point || if_type == InterfaceType::UnknownWithValue(ARPHRD_NONE)
        }
        TunnelRules::Apple => {
            typed
                || ["utun", "ipsec", "ppp", "tun"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        }
        TunnelRules::Windows => typed || if_type == InterfaceType::ProprietaryVirtual,
        TunnelRules::Other => typed || point_to_point,
    }
}

/// Converts netdev's IPv6 address flags into our mirrored [`Ipv6AddrFlags`].
///
/// This is a free function rather than a `From` impl on purpose: a public
/// `From<netdev::...>` would re-expose the `netdev` type in our public API,
/// which is exactly what the [`Ipv6AddrFlags`] mirror exists to avoid.
fn to_ipv6_addr_flags(flags: netdev::interface::ipv6_addr_flags::Ipv6AddrFlags) -> Ipv6AddrFlags {
    Ipv6AddrFlags {
        deprecated: flags.deprecated,
        temporary: flags.temporary,
        tentative: flags.tentative,
        duplicated: flags.duplicated,
        permanent: flags.permanent,
    }
}

/// Converts a [`netdev::Interface`] into our platform-agnostic [`Interface`].
///
/// Addresses are sorted (IPv4 first, then IPv6, each by address) so that
/// comparisons between successive snapshots are stable.
fn to_interface(iface: netdev::Interface) -> Interface {
    // netdev keeps these three IPv6 arrays parallel, one entry per address.
    // The zip below relies on that; assert it so a netdev change that breaks
    // the invariant surfaces in tests rather than silently dropping addresses.
    debug_assert_eq!(iface.ipv6.len(), iface.ipv6_scope_ids.len());
    debug_assert_eq!(iface.ipv6.len(), iface.ipv6_addr_flags.len());

    let mut v4: Vec<IpNet> = iface.ipv4.iter().copied().map(IpNet::V4).collect();
    let mut v6: Vec<IpNet> = iface
        .ipv6
        .iter()
        .copied()
        .zip(iface.ipv6_scope_ids.iter().copied())
        .zip(iface.ipv6_addr_flags.iter().copied())
        .map(|((net, scope_id), flags)| IpNet::V6 {
            net,
            scope_id,
            flags: to_ipv6_addr_flags(flags),
        })
        .collect();

    // Sort each family by address so successive snapshots compare equal, then
    // concatenate as IPv4-first.
    v4.sort_by_key(IpNet::addr);
    v6.sort_by_key(IpNet::addr);
    let mut addrs = v4;
    addrs.append(&mut v6);

    Interface {
        is_tunnel: is_tunnel(TunnelRules::HOST, iface.if_type, iface.flags, &iface.name),
        name: iface.name,
        index: iface.index,
        flags: iface.flags,
        mac_addr: iface.mac_addr.as_ref().map(|a| a.octets()),
        addrs,
    }
}

/// Enumerates the machine's network interfaces and assembles the [`State`].
pub(super) async fn get_state() -> State {
    let raw = netdev::interface::get_interfaces();
    let local_addresses = local_addresses(&raw);

    let mut interfaces = std::collections::HashMap::new();
    let mut have_v6 = false;
    let mut have_v4 = false;

    for raw in raw {
        let iface = to_interface(raw);
        if iface.is_up() {
            for pfx in iface.addrs() {
                let addr = pfx.addr();
                if addr.is_loopback() {
                    continue;
                }
                have_v6 |= is_usable_v6(&addr);
                have_v4 |= is_usable_v4(&addr);
            }
        }
        interfaces.insert(iface.name().to_string(), iface);
    }

    let default_route_interface = super::default_route_interface().await;

    State {
        interfaces,
        local_addresses,
        have_v4,
        have_v6,
        is_expensive: false,
        default_route_interface,
        last_unsuspend: None,
    }
}

/// The shared home-router lookup for linux, android and windows.
///
/// BSD platforms do not use this as `netdev` cannot yet determine their default
/// gateway, so they provide their own implementation.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
pub(super) fn home_router() -> Option<super::HomeRouter> {
    let gateway = netdev::get_default_gateway().ok()?;
    let gateway = gateway
        .ipv4
        .iter()
        .copied()
        .map(IpAddr::V4)
        .chain(gateway.ipv6.iter().copied().map(IpAddr::V6))
        .next()?;

    Some(super::HomeRouter {
        gateway,
        my_ip: local_ip(),
    })
}

/// Reports whether `ip` is a usable IPv4 address which should have Internet connectivity.
///
/// Globally routable and private IPv4 addresses are always usable, and link-local
/// 169.254.x.x addresses are in some environments.
fn is_usable_v4(ip: &IpAddr) -> bool {
    ip.is_ipv4() && !ip.is_loopback()
}

/// Reports whether `ip` is a usable IPv6 address which should have Internet connectivity.
///
/// Globally routable IPv6 addresses are always usable, and Unique Local Addresses
/// (fc00::/7) are in some environments used with address translation.
///
/// We consider all 2000::/3 addresses to be routable, which is the interpretation of
/// <https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xhtml>
/// as well.  However this probably includes some addresses which should not be routed,
/// e.g. documentation addresses.  See also
/// <https://doc.rust-lang.org/std/net/struct.Ipv6Addr.html#method.is_global> for an
/// alternative implementation which is both stricter and laxer in some regards.
fn is_usable_v6(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(ip) => {
            // V6 Global1 2000::/3
            let mask: u16 = 0b1110_0000_0000_0000;
            let base: u16 = 0x2000;
            let segment1 = ip.segments()[0];
            if (base & mask) == (segment1 & mask) {
                return true;
            }

            is_private_v6(ip)
        }
        IpAddr::V4(_) => false,
    }
}

/// The local IP address of this machine, as reported by `netdev`.
pub(super) fn local_ip() -> Option<IpAddr> {
    netdev::net::ip::get_local_ipaddr()
}

const fn is_up(interface: &netdev::Interface) -> bool {
    interface.flags & IFF_UP != 0
}

const fn is_loopback(interface: &netdev::Interface) -> bool {
    interface.flags & IFF_LOOPBACK != 0
}

/// Builds the machine's [`LocalAddresses`] from a raw `netdev` interface list.
///
/// If there are no regular addresses it falls back to IPv4 link-local or IPv6
/// unique-local addresses, because we know of environments where these are used
/// with NAT to provide connectivity.
fn local_addresses(ifaces: &[netdev::Interface]) -> LocalAddresses {
    let mut loopback = Vec::new();
    let mut regular4 = Vec::new();
    let mut regular6 = Vec::new();
    let mut linklocal4 = Vec::new();
    let mut ula6 = Vec::new();

    for iface in ifaces {
        if !is_up(iface) {
            // Skip down interfaces
            continue;
        }
        let ifc_is_loopback = is_loopback(iface);
        let addrs = iface
            .ipv4
            .iter()
            .map(|a| IpAddr::V4(a.addr()))
            .chain(iface.ipv6.iter().map(|a| IpAddr::V6(a.addr())));

        for ip in addrs {
            let ip = ip.to_canonical();

            if ip.is_loopback() || ifc_is_loopback {
                loopback.push(ip);
            } else if is_link_local(ip) {
                if ip.is_ipv4() {
                    linklocal4.push(ip);
                }

                // We know of no cases where the IPv6 fe80:: addresses
                // are used to provide WAN connectivity. It is also very
                // common for users to have no IPv6 WAN connectivity,
                // but their OS supports IPv6 so they have an fe80::
                // address. We don't want to report all of those
                // IPv6 LL to Control.
            } else if ip.is_ipv6() && is_private(&ip) {
                // Google Cloud Run uses NAT with IPv6 Unique
                // Local Addresses to provide IPv6 connectivity.
                ula6.push(ip);
            } else if ip.is_ipv4() {
                regular4.push(ip);
            } else {
                regular6.push(ip);
            }
        }
    }

    if regular4.is_empty() && regular6.is_empty() {
        // if we have no usable IP addresses then be willing to accept
        // addresses we otherwise wouldn't, like:
        //   + 169.254.x.x (AWS Lambda uses NAT with these)
        //   + IPv6 ULA (Google Cloud Run uses these with address translation)
        regular4 = linklocal4;
        regular6 = ula6;
    }
    let mut regular = regular4;
    regular.extend(regular6);

    regular.sort();
    loopback.sort();

    LocalAddresses { loopback, regular }
}

impl LocalAddresses {
    /// Returns the machine's IP addresses.
    ///
    /// If there are no regular addresses it will return any IPv4 link-local or
    /// IPv6 unique-local addresses, because we know of environments where these
    /// are used with NAT to provide connectivity.
    pub fn new() -> Self {
        local_addresses(&netdev::interface::get_interfaces())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn test_local_addresses() {
        let addrs = LocalAddresses::new();
        dbg!(&addrs);
        assert!(!addrs.loopback.is_empty());
        assert!(!addrs.regular.is_empty());
    }

    #[test]
    fn test_is_tunnel() {
        use InterfaceType as T;
        use TunnelRules::*;

        const UP: u32 = 0x1;
        const P2P: u32 = UP | IFF_POINTOPOINT;

        // Linux: tailscale0, wg0 and tun0 report no usable type, only the flag.
        assert!(is_tunnel(Linux, T::Unknown, P2P, "tailscale0"));
        assert!(is_tunnel(Linux, T::UnknownWithValue(65534), P2P, "wg0"));
        assert!(is_tunnel(Linux, T::Tunnel, UP, "tunl0"));
        assert!(is_tunnel(Linux, T::Ppp, P2P, "ppp0"));
        // An XFRM (IPsec) interface: no link-layer header, and no flag but NOARP.
        assert!(is_tunnel(Linux, T::UnknownWithValue(65534), UP | 0x80, "xfrm0"));
        assert!(!is_tunnel(Linux, T::Unknown, UP | 0x80, "dummy0"));
        assert!(!is_tunnel(Linux, T::Ethernet, UP, "eth0"));
        assert!(!is_tunnel(Linux, T::Wireless80211, UP, "wlan0"));
        assert!(!is_tunnel(Linux, T::Bridge, UP, "docker0"));
        // A tap device (ZeroTier) looks like Ethernet.
        assert!(!is_tunnel(Linux, T::Ethernet, UP, "ztabcdef01"));
        // Cellular: point-to-point, and the uplink.
        assert!(!is_tunnel(Linux, T::Wwan, P2P, "wwan0"));
        assert!(!is_tunnel(Linux, T::Wwanpp, P2P, "rmnet_data0"));
        // Android: netdev names the type from the interface name.
        assert!(is_tunnel(Linux, T::Tunnel, P2P, "tun0"));
        assert!(is_tunnel(Linux, T::Tunnel, UP, "ipsec0"));
        assert!(!is_tunnel(Linux, T::Tunnel, P2P, "v4-wlan0"));
        assert!(!is_tunnel(Linux, T::Tunnel, P2P, "clat4"));
        assert!(!is_tunnel(Linux, T::Loopback, UP, "lo"));

        // Apple: by name, whatever the functional type says.
        assert!(is_tunnel(Apple, T::Tunnel, P2P, "utun4"));
        assert!(is_tunnel(Apple, T::Unknown, P2P, "ipsec0"));
        assert!(is_tunnel(Apple, T::Unknown, P2P, "ppp0"));
        assert!(is_tunnel(Apple, T::Ethernet, UP, "utun7"));
        assert!(!is_tunnel(Apple, T::Ethernet, UP, "en0"));
        assert!(!is_tunnel(Apple, T::Wireless80211, UP, "en1"));
        assert!(!is_tunnel(Apple, T::PeerToPeerWireless, UP, "awdl0"));
        assert!(!is_tunnel(Apple, T::Bridge, UP, "bridge100"));
        // The cellular interface: point-to-point, both ways netdev can type it.
        assert!(!is_tunnel(Apple, T::Wwanpp, P2P, "pdp_ip0"));
        assert!(!is_tunnel(Apple, T::Unknown, P2P, "pdp_ip0"));

        // Windows: by type.
        assert!(is_tunnel(Windows, T::ProprietaryVirtual, UP, "{wintun}"));
        assert!(is_tunnel(Windows, T::Ppp, UP, "{vpn}"));
        assert!(is_tunnel(Windows, T::Tunnel, UP, "{teredo}"));
        assert!(!is_tunnel(Windows, T::Ethernet, UP, "{ethernet}"));
        assert!(!is_tunnel(Windows, T::Wireless80211, UP, "{wifi}"));
        assert!(!is_tunnel(Windows, T::Wwanpp, UP, "{cellular}"));
        assert!(!is_tunnel(Windows, T::Loopback, UP, "{loopback}"));

        assert!(is_tunnel(Other, T::Unknown, P2P, "tun0"));
        assert!(!is_tunnel(Other, T::Ethernet, UP, "em0"));
    }

    /// The interface this host reaches the internet through is not a tunnel
    /// on the machines the tests run on, and the loopback never is.
    #[test]
    fn test_host_interfaces_are_classified() {
        for iface in netdev::interface::get_interfaces() {
            let tunnel = is_tunnel(TunnelRules::HOST, iface.if_type, iface.flags, &iface.name);
            println!(
                "{} type={:?} flags={:#x} tunnel={tunnel}",
                iface.name, iface.if_type, iface.flags
            );
            if is_loopback(&iface) {
                assert!(!tunnel, "{} is the loopback", iface.name);
            }
        }
    }

    #[test]
    fn test_is_usable_v6() {
        let loopback = Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0x1);
        assert!(!is_usable_v6(&loopback.into()));

        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xcbc9, 0x6aff, 0x5b07, 0x4a9e);
        assert!(!is_usable_v6(&link_local.into()));

        let relay_use1 = Ipv6Addr::new(0x2a01, 0x4ff, 0xf0, 0xc4a1, 0, 0, 0, 0x1);
        assert!(is_usable_v6(&relay_use1.into()));

        let random_2603 = Ipv6Addr::new(0x2603, 0x3ff, 0xf1, 0xc3aa, 0x1, 0x2, 0x3, 0x1);
        assert!(is_usable_v6(&random_2603.into()));
    }
}
