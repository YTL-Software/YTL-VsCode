//! Special IP ranges classification for the Info card.
//!
//! Covers: loopback, RFC1918, CGNAT, link-local, multicast,
//! IPv6 ULA / link-local / multicast, and cloud IMDS
//! (reuses `CLOUD_METADATA_V4` / `CLOUD_METADATA_V6` from `security_helpers`).

use crate::locales::Locale;
use crate::security_helpers::{CLOUD_METADATA_V4, CLOUD_METADATA_V6, imds_standard_for_v4};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `(title, msg)` with placeholders already substituted.
///
/// Returns `None` if the IP does not belong to any special range
/// (regular public address).
pub fn classify(ip: &IpAddr, locale: &Locale) -> Option<(String, String)> {
    match ip {
        IpAddr::V4(v4) => classify_v4(*v4, locale),
        IpAddr::V6(v6) => classify_v6(*v6, locale),
    }
}

fn classify_v4(ip: Ipv4Addr, locale: &Locale) -> Option<(String, String)> {
    let ip_str = ip.to_string();
    let o = ip.octets();

    // 1. Cloud IMDS / orchestrators
    if let Some((_, target)) = CLOUD_METADATA_V4.iter().find(|(addr, _)| *addr == o) {
        let msg = locale
            .info_ip_imds_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", target, 1)
            .replacen("{}", imds_standard_for_v4(o), 1);
        return Some((locale.info_ip_imds.clone(), msg));
    }

    // 1.5. IETF Protocol Assignments — globally reachable anycast (RFC 7723 / RFC 8155)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        if let Some(desc) = match o[3] {
            9 => Some("Port Control Protocol Anycast, RFC 7723"),
            10 => Some("TURN Anycast, RFC 8155"),
            _ => None,
        } {
            let title = locale.info_anycast_protocol.replacen("{}", &ip_str, 1);
            let detail = format!("{} ({})", ip_str, desc);
            let msg = locale.info_anycast_protocol_msg.replacen("{}", &detail, 1);
            return Some((title, msg));
        }
    }

    // 2. Loopback (127.0.0.0/8)
    if ip.is_loopback() {
        let msg = locale
            .info_ip_loopback_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "127.0.0.0/8", 1)
            .replacen("{}", "RFC 1122 §3.2.1.3", 1);
        return Some((locale.info_ip_loopback.clone(), msg));
    }

    // 3. RFC 1918 (Class A / B / C)
    let rfc1918 = if o[0] == 10 {
        Some(&locale.info_ip_rfc1918_a)
    } else if o[0] == 172 && (16..=31).contains(&o[1]) {
        Some(&locale.info_ip_rfc1918_b)
    } else if o[0] == 192 && o[1] == 168 {
        Some(&locale.info_ip_rfc1918_c)
    } else {
        None
    };
    if let Some(desc) = rfc1918 {
        let msg = locale
            .info_ip_private_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", desc, 1)
            .replacen("{}", "RFC 1918", 1);
        return Some((locale.info_ip_private.clone(), msg));
    }

    // 4. CGNAT / Shared Address Space (100.64.0.0/10, RFC 6598)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        let msg = locale
            .info_ip_cgnat_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "100.64.0.0/10 (CGNAT — Shared Address Space)", 1)
            .replacen("{}", "RFC 6598", 1);
        return Some((locale.info_ip_cgnat.clone(), msg));
    }

    // 5. Link-Local / APIPA (169.254.0.0/16, RFC 3927)
    if o[0] == 169 && o[1] == 254 {
        let title = locale
            .info_ip_link_local
            .replacen("{}", "169.254.0.0/16", 1);
        let desc = match (o[2], o[3]) {
            (169, 123) => "169.254.0.0/16 (AWS Time Sync Service, NTP)",
            (169, 249..=252) => "169.254.0.0/16 (AWS VPC reserved, adjacent to IMDS)",
            (169, 253) => "169.254.0.0/16 (AWS Amazon DNS Server / Route 53 Resolver)",
            _ => "169.254.0.0/16 (Link-Local / APIPA)",
        };
        let msg = locale
            .info_ip_link_local_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", desc, 1)
            .replacen("{}", "RFC 3927", 1);
        return Some((title, msg));
    }

    // 6. Multicast (224.0.0.0/4, RFC 5771)
    if (224..=239).contains(&o[0]) {
        let title = locale.info_ip_multicast.replacen("{}", "224.0.0.0/4", 1);
        let msg = locale
            .info_ip_multicast_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "224.0.0.0/4 (Multicast)", 1)
            .replacen("{}", "RFC 5771", 1);
        return Some((title, msg));
    }

    // 7. Limited Broadcast (255.255.255.255)
    if ip == Ipv4Addr::BROADCAST {
        let title = locale
            .info_ip_broadcast
            .replacen("{}", "255.255.255.255", 1);
        let msg = locale
            .info_ip_broadcast_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "255.255.255.255 (Limited Broadcast)", 1)
            .replacen("{}", "RFC 919 §7", 1);
        return Some((title, msg));
    }
    None
}

fn classify_v6(ip: Ipv6Addr, locale: &Locale) -> Option<(String, String)> {
    let ip_str = ip.to_string();

    // 1. Cloud IPv6 IMDS (AWS fd00:ec2::254) — строго ДО общей проверки ULA!
    if let Some((_, target)) = CLOUD_METADATA_V6.iter().find(|(addr, _)| *addr == ip) {
        let msg = locale
            .info_ip_imds_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", target, 1)
            .replacen("{}", "RFC 4193 (Unique Local Address fc00::/7)", 1);
        return Some((locale.info_ip_imds.clone(), msg));
    }

    // 2. Loopback (::1/128)
    if ip.is_loopback() {
        let msg = locale
            .info_ip_loopback_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "::1/128", 1)
            .replacen("{}", "RFC 4291 §2.5.3", 1);
        return Some((locale.info_ip_loopback.clone(), msg));
    }

    // 3. Unique Local Address (fc00::/7, RFC 4193)
    if ip.is_unique_local() {
        let msg = locale
            .info_ip_private_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "fc00::/7 (Unique Local Address — ULA)", 1)
            .replacen("{}", "RFC 4193", 1);
        return Some((locale.info_ip_private.clone(), msg));
    }

    // 4. Multicast (ff00::/8, RFC 4291 §2.7)
    if ip.is_multicast() {
        let title = locale.info_ip_multicast.replacen("{}", "ff00::/8", 1);
        let msg = locale
            .info_ip_multicast_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "ff00::/8 (Multicast)", 1)
            .replacen("{}", "RFC 4291 §2.7", 1);
        return Some((title, msg));
    }

    // 5. Link-Local (fe80::/10, RFC 4291 §2.5.6)
    if ip.is_unicast_link_local() {
        let title = locale.info_ip_link_local.replacen("{}", "fe80::/10", 1);
        let msg = locale
            .info_ip_link_local_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", "fe80::/10 (Link-Local)", 1)
            .replacen("{}", "RFC 4291 §2.5.6", 1);
        return Some((title, msg));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> Locale {
        crate::locales::load_locale("en")
    }

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn loopback() {
        assert!(classify(&v4("127.0.0.1"), &loc()).is_some());
        assert!(classify(&v6("::1"), &loc()).is_some());
    }

    #[test]
    fn rfc1918() {
        assert!(classify(&v4("10.0.0.1"), &loc()).is_some());
        assert!(classify(&v4("172.16.0.1"), &loc()).is_some());
        assert!(classify(&v4("172.31.255.255"), &loc()).is_some());
        assert!(classify(&v4("192.168.1.1"), &loc()).is_some());
        assert!(classify(&v4("172.32.0.1"), &loc()).is_none());
    }

    #[test]
    fn cgnat() {
        assert!(classify(&v4("100.64.0.1"), &loc()).is_some());
        assert!(classify(&v4("100.127.255.255"), &loc()).is_some());
        assert!(classify(&v4("100.63.0.1"), &loc()).is_none());
    }

    #[test]
    fn link_local() {
        assert!(classify(&v4("169.254.1.1"), &loc()).is_some());
        assert!(classify(&v6("fe80::1"), &loc()).is_some());
    }

    #[test]
    fn multicast() {
        assert!(classify(&v4("224.0.0.1"), &loc()).is_some());
        assert!(classify(&v4("239.255.255.255"), &loc()).is_some());
        assert!(classify(&v6("ff02::1"), &loc()).is_some());
    }

    #[test]
    fn broadcast() {
        assert!(classify(&v4("255.255.255.255"), &loc()).is_some());
    }

    #[test]
    fn imds() {
        assert!(classify(&v4("169.254.169.254"), &loc()).is_some());
        assert!(classify(&v6("fd00:ec2::254"), &loc()).is_some());
    }

    #[test]
    fn ula() {
        assert!(classify(&v6("fd00::1"), &loc()).is_some());
        assert!(classify(&v6("fc00::1"), &loc()).is_some());
    }

    #[test]
    fn public_ip_returns_none() {
        assert!(classify(&v4("8.8.8.8"), &loc()).is_none());
        assert!(classify(&v4("1.1.1.1"), &loc()).is_none());
        assert!(classify(&v6("2001:4860:4860::8888"), &loc()).is_none());
    }

    #[test]
    fn imds_before_link_local() {
        let (title, _) = classify(&v4("169.254.169.254"), &loc()).unwrap();
        assert!(title.contains("Metadata") || title.contains("IMDS"));
    }
}
