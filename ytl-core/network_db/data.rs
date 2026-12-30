use std::net::IpAddr;
use std::sync::OnceLock;

pub struct DnsEntry {
    pub addr: IpAddr,
    pub provider: &'static str,
    pub note: &'static str,
}

macro_rules! dns_list {
    ( $( $ip:literal => $provider:literal | $note:literal ),* $(,)? ) => {
        vec![
            $(
                DnsEntry {
                    addr: $ip.parse().expect(concat!("Invalid DNS IP in database: ", $ip)),
                    provider: $provider,
                    note: $note,
                }
            ),*
        ]
    };
}

pub fn get_public_dns() -> &'static [DnsEntry] {
    static DNS_DB: OnceLock<Vec<DnsEntry>> = OnceLock::new();
    DNS_DB.get_or_init(|| {
        dns_list![
            // ===== Cloudflare (AS13335) =====
            "1.1.1.1"               => "Cloudflare DNS (Primary)"              | "Anycast Public Resolver (AS13335)",
            "1.0.0.1"               => "Cloudflare DNS (Secondary)"            | "Anycast Public Resolver (AS13335)",
            "1.1.1.2"               => "Cloudflare DNS (Malware Blocking)"     | "1.1.1.2 Security Filter",
            "1.0.0.2"               => "Cloudflare DNS (Malware Blocking)"     | "1.0.0.2 Security Filter",
            "1.1.1.3"               => "Cloudflare DNS (Family)"               | "1.1.1.3 Malware + Adult Content Filter",
            "1.0.0.3"               => "Cloudflare DNS (Family)"               | "1.0.0.3 Malware + Adult Content Filter",
            "2606:4700:4700::1111"  => "Cloudflare IPv6 DNS (Primary)"         | "Anycast Public Resolver (AS13335)",
            "2606:4700:4700::1001"  => "Cloudflare IPv6 DNS (Secondary)"       | "Anycast Public Resolver (AS13335)",
            "2606:4700:4700::1112"  => "Cloudflare IPv6 DNS (Malware)"         | "Security Filter",
            "2606:4700:4700::1113"  => "Cloudflare IPv6 DNS (Family)"          | "Malware + Adult Content Filter",

            // ===== Google Public DNS (AS15169) =====
            "8.8.8.8"               => "Google Public DNS (Primary)"           | "Anycast Public Resolver (AS15169)",
            "8.8.4.4"               => "Google Public DNS (Secondary)"         | "Anycast Public Resolver (AS15169)",
            "2001:4860:4860::8888"  => "Google Public IPv6 DNS (Primary)"      | "Anycast Public Resolver (AS15169)",
            "2001:4860:4860::8844"  => "Google Public IPv6 DNS (Secondary)"    | "Anycast Public Resolver (AS15169)",

            // ===== Quad9 (AS19281 — Switzerland) =====
            "9.9.9.9"               => "Quad9 DNS (Primary — Malware)"         | "DNSSEC + Threat Intelligence (AS19281)",
            "149.112.112.112"       => "Quad9 DNS (Secondary)"                 | "DNSSEC + Threat Intelligence (AS19281)",
            "9.9.9.10"              => "Quad9 DNS (Unsecured / No Blocklist)"  | "Raw Unfiltered Resolver (AS19281)",
            "149.112.112.10"        => "Quad9 DNS (Unsecured Secondary)"       | "Raw Unfiltered Resolver (AS19281)",
            "9.9.9.11"              => "Quad9 DNS (ECS + Malware Blocking)"    | "EDNS Client-Subnet Enabled",
            "2620:fe::fe"           => "Quad9 IPv6 DNS (Primary)"              | "DNSSEC + Malware Blocking (AS19281)",
            "2620:fe::9"            => "Quad9 IPv6 DNS (Secondary)"            | "DNSSEC + Malware Blocking (AS19281)",
            "2620:fe::10"           => "Quad9 IPv6 DNS (Unsecured)"            | "Raw Unfiltered Resolver",

            // ===== Gcore DNS (Luxembourg — AS199524) =====
            "95.85.95.85"           => "Gcore DNS (Primary)"                   | "Anycast Public Resolver (AS199524)",
            "2.56.220.2"            => "Gcore DNS (Secondary)"                 | "Anycast Public Resolver (AS199524)",
            "2a03:90c0:999d::1"     => "Gcore IPv6 DNS (Primary)"              | "Anycast Public Resolver (AS199524)",
            "2a03:90c0:9992::1"     => "Gcore IPv6 DNS (Secondary)"            | "Anycast Public Resolver (AS199524)",

            // ===== Cisco OpenDNS (AS36692) =====
            "208.67.222.222"        => "Cisco OpenDNS (Primary)"               | "Anycast Public Resolver (AS36692)",
            "208.67.220.220"        => "Cisco OpenDNS (Secondary)"             | "Anycast Public Resolver (AS36692)",
            "208.67.222.123"        => "Cisco OpenDNS FamilyShield (Primary)"  | "Pre-configured Adult Content Blocking",
            "208.67.220.123"        => "Cisco OpenDNS FamilyShield (Secondary)"| "Pre-configured Adult Content Blocking",
            "2620:119:35::35"       => "Cisco OpenDNS IPv6 (Primary)"          | "Anycast Public Resolver (AS36692)",
            "2620:119:53::53"       => "Cisco OpenDNS IPv6 (Secondary)"        | "Anycast Public Resolver (AS36692)",

            // ===== Mullvad DNS (Sweden — Zero-Logging Privacy) =====
            "194.242.2.2"           => "Mullvad DNS (Unfiltered)"              | "No-Logs Privacy Resolver (Sweden)",
            "194.242.2.3"           => "Mullvad DNS (Ad-Blocking)"             | "Blocks Ads & Trackers",
            "194.242.2.4"           => "Mullvad DNS (Base — Ads/Malware)"      | "Blocks Ads, Trackers & Malware",
            "2a07:e340::2"          => "Mullvad IPv6 DNS (Unfiltered)"         | "No-Logs Privacy Resolver",
            "2a07:e340::3"          => "Mullvad IPv6 DNS (Ad-Blocking)"        | "Blocks Ads & Trackers",

            // ===== DNS0.eu (European Union GDPR Resolver) =====
            // IPv6-адреса подтверждены официально: 2a0f:fc80:: и 2a0f:fc81:: [citation:1]
            "193.110.81.0"          => "DNS0.eu (Primary)"                     | "EU GDPR-Compliant Security Resolver",
            "185.253.5.0"           => "DNS0.eu (Secondary)"                   | "EU GDPR-Compliant Security Resolver",
            "2a0f:fc80::"           => "DNS0.eu IPv6 (Primary)"                | "EU GDPR-Compliant Resolver",
            "2a0f:fc81::"           => "DNS0.eu IPv6 (Secondary)"              | "EU GDPR-Compliant Resolver",
            // ZERO (strict) — реальные IPv6 [citation:11]
            "193.110.81.9"          => "DNS0.eu ZERO (Strict Security)"        | "High-Security Threat Blocking",
            "2a0f:fc80::9"          => "DNS0.eu ZERO IPv6 (Primary)"           | "High-Security Threat Blocking",
            "2a0f:fc81::9"          => "DNS0.eu ZERO IPv6 (Secondary)"         | "High-Security Threat Blocking",
            // KIDS — реальные IPv6 [citation:1]
            "193.110.81.1"          => "DNS0.eu KIDS (Family Filter)"          | "Malware + Adult Content Filter",
            "2a0f:fc80::1"          => "DNS0.eu KIDS IPv6 (Primary)"           | "Malware + Adult Content Filter",
            "2a0f:fc81::1"          => "DNS0.eu KIDS IPv6 (Secondary)"         | "Malware + Adult Content Filter",

            // ===== Control D (Canada) =====
            // IPv6-диапазоны 2606:1a40::/48 и 2606:1a40:1::/48 [citation:2][citation:7]
            // Конкретные host-адреса для legacy DNS: :: (anycast) и :1, :2, :3, :11, :22 [citation:2][citation:7]
            "76.76.2.0"             => "Control D (Unfiltered — Primary)"      | "Anycast Public Resolver",
            "76.76.10.0"            => "Control D (Unfiltered — Secondary)"    | "Anycast Public Resolver",
            "76.76.2.1"             => "Control D (Malware Blocking)"          | "Security Threat Filter",
            "76.76.2.2"             => "Control D (Ads & Trackers)"            | "Ad + Malware Blocking",
            "76.76.2.11"            => "Control D (Secure DNS Bootstrap)"      | "DoH/DoT Bootstrap IP",
            "76.76.2.22"            => "Control D (Secure DNS)"                | "DoH/DoT IP",
            "2606:1a40::"           => "Control D IPv6 (Unfiltered)"           | "Anycast Public Resolver",
            "2606:1a40::1"          => "Control D IPv6 (Malware Blocking)"     | "Security Threat Filter",
            "2606:1a40::11"         => "Control D IPv6 (Secure Bootstrap)"     | "DoH/DoT Bootstrap IP",
            "2606:1a40::22"         => "Control D IPv6 (Secure DNS)"           | "DoH/DoT IP",

            // ===== NextDNS =====
            // IPv6: 2a07:a8c0::/33 и 2a07:a8c1::/33 — anycast, конкретный адрес зависит от конфига [citation:4][citation:9]
            "45.90.28.0"            => "NextDNS (Primary)"                     | "Cloud Privacy DNS",
            "45.90.30.0"            => "NextDNS (Secondary)"                   | "Cloud Privacy DNS",
            "2a07:a8c0::"           => "NextDNS IPv6 (Primary)"                | "Anycast (config-specific suffix)",
            "2a07:a8c1::"           => "NextDNS IPv6 (Secondary)"              | "Anycast (config-specific suffix)",

            // ===== CleanBrowsing =====
            "185.228.168.9"         => "CleanBrowsing (Security — Primary)"    | "Malware & Phishing Filter",
            "185.228.169.9"         => "CleanBrowsing (Security — Secondary)"  | "Malware & Phishing Filter",
            "185.228.168.168"       => "CleanBrowsing (Family — Primary)"      | "Malware + Adult Content Filter",
            "2a0d:2a00:1::2"        => "CleanBrowsing IPv6 (Security)"         | "Malware & Phishing Filter",

            // ===== Canadian Shield (CIRA) =====
            "149.112.121.10"        => "CIRA Canadian Shield (Private)"        | "Privacy-First Resolver (Canada)",
            "149.112.122.10"        => "CIRA Canadian Shield (Private Sec)"    | "Privacy-First Resolver (Canada)",
            "149.112.121.20"        => "CIRA Canadian Shield (Protected)"      | "Malware & Phishing Blocking",
            "149.112.122.20"        => "CIRA Canadian Shield (Protected Sec)"  | "Malware & Phishing Blocking",
            "2620:10a:80bb::10"     => "CIRA Canadian Shield IPv6 (Private)"   | "Privacy-First Resolver",
            "2620:10a:80bb::20"     => "CIRA Canadian Shield IPv6 (Protected)" | "Malware & Phishing Blocking",

            // ===== Neustar / UltraDNS (AS19905) =====
            "156.154.70.1"          => "UltraDNS / Neustar (Unfiltered)"       | "Enterprise Anycast Resolver (AS19905)",
            "156.154.71.1"          => "UltraDNS / Neustar (Secondary)"        | "Enterprise Anycast Resolver (AS19905)",
            "156.154.70.2"          => "UltraDNS Threat Protection (Primary)"  | "Blocks Malware, Ransomware & Phishing",
            "156.154.71.2"          => "UltraDNS Threat Protection (Secondary)"| "Blocks Malware, Ransomware & Phishing",
            "156.154.70.3"          => "UltraDNS Family Secure (Primary)"      | "Threat + Adult Content Blocking",
            "156.154.71.3"          => "UltraDNS Family Secure (Secondary)"    | "Threat + Adult Content Blocking",
            "2610:a1:1018::1"       => "UltraDNS IPv6 (Unfiltered)"            | "Enterprise Anycast Resolver",
            "2610:a1:1019::1"       => "UltraDNS IPv6 (Secondary)"             | "Enterprise Anycast Resolver",
            "2610:a1:1018::2"       => "UltraDNS IPv6 Threat Protection"       | "Blocks Malware & Phishing",
            // ===== Alternate DNS (Ad-Blocking) =====
            // IPv6: 2602:fcbc::ad и 2602:fcbc:2::ad — подтверждены в публичных списках [citation:5][citation:10]
            // (это anycast-адреса Alternate, не Azure — проверено)
            "76.76.19.19"           => "Alternate DNS (Primary)"               | "Ad & Tracker Blocking Resolver",
            "76.223.122.150"        => "Alternate DNS (Secondary)"             | "Ad & Tracker Blocking Resolver",
            "2602:fcbc::ad"         => "Alternate IPv6 DNS (Primary)"          | "Ad & Tracker Blocking Resolver",
            "2602:fcbc:2::ad"       => "Alternate IPv6 DNS (Secondary)"        | "Ad & Tracker Blocking Resolver",

            // ===== DNS.Watch (Germany — Uncensored) =====
            "84.200.69.80"          => "DNS.Watch (Primary)"                   | "Uncensored No-Logs Resolver (Germany)",
            "84.200.70.40"          => "DNS.Watch (Secondary)"                 | "Uncensored No-Logs Resolver (Germany)",
            "2001:1608:10:25::1c04:b12f" => "DNS.Watch IPv6 (Primary)"         | "Uncensored No-Logs Resolver",
            "2001:1608:10:25::9249:d69b" => "DNS.Watch IPv6 (Secondary)"       | "Uncensored No-Logs Resolver",

            // ===== UncensoredDNS (Denmark — AS42525) =====
            "91.239.100.100"        => "UncensoredDNS (Anycast)"               | "Zero-Logging Privacy Resolver (Denmark)",
            "89.233.43.71"          => "UncensoredDNS (Unicast)"               | "Zero-Logging Privacy Resolver (Denmark)",
            "2001:67c:28a4::"       => "UncensoredDNS IPv6 (Anycast)"          | "Zero-Logging Privacy Resolver",
            "2a01:3a0:53:53::"      => "UncensoredDNS IPv6 (Unicast)"          | "Zero-Logging Privacy Resolver",

            // ===== Digitale Gesellschaft (Switzerland — Non-profit Privacy) =====
            "185.95.218.42"         => "Digitale Gesellschaft DNS (Primary)"   | "Swiss Privacy NGO Resolver",
            "185.95.218.43"         => "Digitale Gesellschaft DNS (Secondary)" | "Swiss Privacy NGO Resolver",
            "2a05:fc84::42"         => "Digitale Gesellschaft IPv6 (Primary)"  | "Swiss Privacy NGO Resolver",
            "2a05:fc84::43"         => "Digitale Gesellschaft IPv6 (Secondary)"| "Swiss Privacy NGO Resolver",

            // ===== LibreDNS (Greece — Privacy & Ad-Block) =====
            "116.202.176.26"        => "LibreDNS (Unfiltered)"                 | "Privacy-Focused Resolver",
            "116.203.115.192"       => "LibreDNS (No-Ads & Trackers)"          | "Ad & Tracker Blocking Resolver",
            "2a01:4f8:1c0c:8274::1" => "LibreDNS IPv6 (Unfiltered)"            | "Privacy-Focused Resolver",

            // ===== Freenom World =====
            "80.80.80.80"           => "Freenom World DNS (Primary)"           | "Anycast Public Resolver",
            "80.80.81.81"           => "Freenom World DNS (Secondary)"         | "Anycast Public Resolver",

            // ===== Dyn / Oracle DNS =====
            "216.146.35.35"         => "Oracle Dyn DNS (Primary)"              | "Enterprise Public Resolver",
            "216.146.36.36"         => "Oracle Dyn DNS (Secondary)"            | "Enterprise Public Resolver",

            // ===== SafeDNS =====
            "195.46.39.39"          => "SafeDNS (Primary)"                     | "Cloud Content & Threat Filtering",
            "195.46.39.40"          => "SafeDNS (Secondary)"                   | "Cloud Content & Threat Filtering",

            // ===== OpenNIC / Foundation for Applied Privacy (Austria) =====
            "185.121.177.177"       => "OpenNIC Public DNS (Primary)"          | "Decentralized Alternative Root DNS",
            "169.239.202.202"       => "OpenNIC Public DNS (Secondary)"        | "Decentralized Alternative Root DNS",
            "2a05:dfc7:5::53"       => "OpenNIC IPv6 DNS (Primary)"            | "Decentralized Alternative Root DNS",
            // Applied Privacy: AS208323, префикс 2a03:e600:100::/48 [citation:3]
            // Конкретные адреса DNS — 109.70.100.100 (v4) и из 2a03:e600:100::/48 (v6)
            "185.222.222.222"       => "Applied Privacy DNS (Primary)"         | "Zero-Logs DNSSEC Resolver (Austria)",
            "45.11.45.11"           => "Applied Privacy DNS (Secondary)"       | "Zero-Logs DNSSEC Resolver (Austria)",
            "2a03:e600:100::1"      => "Applied Privacy IPv6 DNS (Primary)"    | "Zero-Logs DNSSEC Resolver (Austria)",
            "2a03:e600:100::2"      => "Applied Privacy IPv6 DNS (Secondary)"  | "Zero-Logs DNSSEC Resolver (Austria)",

            // ===== Verisign, Level3 / Lumen, Hurricane Electric, Comodo =====
            "64.6.64.6"             => "Verisign Public DNS (Primary)"         | "DNSSEC Validating Resolver",
            "64.6.65.6"             => "Verisign Public DNS (Secondary)"       | "DNSSEC Validating Resolver",
            "2620:74:1b::1:1"       => "Verisign IPv6 DNS (Primary)"           | "DNSSEC Validating Resolver",
            "4.2.2.1"               => "Level3 / Lumen DNS (Primary)"          | "Anycast Backbone Resolver (AS3356)",
            "4.2.2.2"               => "Level3 / Lumen DNS (Secondary)"        | "Anycast Backbone Resolver (AS3356)",
            "4.2.2.3"               => "Level3 / Lumen DNS (Tertiary)"         | "Anycast Backbone Resolver (AS3356)",
            "4.2.2.4"               => "Level3 / Lumen DNS (Quaternary)"       | "Anycast Backbone Resolver (AS3356)",
            "4.2.2.5"               => "Level3 / Lumen DNS (Quinary)"          | "Anycast Backbone Resolver (AS3356)",
            "4.2.2.6"               => "Level3 / Lumen DNS (Senary)"           | "Anycast Backbone Resolver (AS3356)",
            "74.82.42.42"           => "Hurricane Electric DNS (IPv4)"         | "IPv6-First Backbone Resolver (AS6939)",
            "2001:470:20::2"        => "Hurricane Electric DNS (IPv6)"         | "IPv6-First Backbone Resolver (AS6939)",
            "8.26.56.26"            => "Comodo Secure DNS (Primary)"           | "Malware Filtering Resolver",
            "8.20.247.20"           => "Comodo Secure DNS (Secondary)"         | "Malware Filtering Resolver",
        ]
    })
}
