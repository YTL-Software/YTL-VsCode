mod data;
mod special;

pub use data::{DnsEntry, get_public_dns};

use crate::locales::Locale;
use crate::validators::ValidationError;
use std::net::IpAddr;

pub fn check_ip_info(ip: &str, locale: &Locale) -> Option<ValidationError> {
    let parsed_ip = normalize_ip(ip.parse().ok()?);
    let ip_str = parsed_ip.to_string();

    if let Some(dns) = get_public_dns().iter().find(|d| d.addr == parsed_ip) {
        let title = locale.info_ip_dns.replacen("{}", dns.provider, 1);
        let msg = locale
            .info_ip_dns_msg
            .replacen("{}", &ip_str, 1)
            .replacen("{}", dns.provider, 1)
            .replacen("{}", dns.note, 1);
        return Some(ValidationError::new(&title, &msg));
    }

    if let Some((title, msg)) = special::classify(&parsed_ip, locale) {
        return Some(ValidationError::new(&title, &msg));
    }

    None
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}
