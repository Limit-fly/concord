use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;

static SUFFIXES: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| include_str!("domains.txt").lines().collect());

pub(crate) fn matches(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let lower;
    let mut suffix = if host.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = host.to_ascii_lowercase();
        &lower[..]
    } else {
        host
    };
    loop {
        if SUFFIXES.contains(suffix) {
            return true;
        }
        let Some((_, tail)) = suffix.split_once('.') else {
            return false;
        };
        suffix = tail;
    }
}

fn address_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_bits(),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

static RANGES: LazyLock<Vec<(u128, u128)>> = LazyLock::new(|| {
    include_str!("ranges.txt")
        .lines()
        .map(|cidr| {
            let (network, prefix) = cidr.split_once('/').expect("Google CIDR");
            let ip: IpAddr = network.parse().expect("Google network");
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            let width = bits - prefix.parse::<u32>().expect("Google prefix");
            let first = address_key(ip);
            (first, first | ((1u128 << width) - 1))
        })
        .collect()
});

pub(crate) fn service_ip(ip: IpAddr) -> bool {
    let ip = address_key(ip);
    let index = RANGES.partition_point(|&(_, last)| last < ip);
    RANGES.get(index).is_some_and(|&(first, _)| first <= ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_domains() {
        for host in [
            "google.com",
            "wWw.GoOgLe.Co.UK.",
            "google.cn",
            "accounts.google.com",
            "gemini.google.com",
            "www.youtube.com",
            "youtu.be",
            "rr1.googlevideo.com",
            "lh3.googleusercontent.com",
            "gstatic.com",
            "maps.googleapis.com",
            "mail.google.com",
            "gmail.com",
            "foo.firebaseapp.com",
            "foo.run.app",
            "ai.google",
            "www.recaptcha.net",
            "dns.google",
            "g.co",
            "goo.gl",
        ] {
            assert!(matches(host), "{host}");
        }
        for host in [
            "",
            "notgoogle.com",
            "google.com.example.net",
            "youtube.com.cn.example",
            "local",
            "example.org",
        ] {
            assert!(!matches(host), "{host}");
        }
        for suffix in SUFFIXES.iter() {
            assert!(matches(suffix));
            assert!(matches(&format!("test.{suffix}")));
        }
    }

    #[test]
    fn google_service_networks() {
        assert!(RANGES.windows(2).all(|pair| pair[0].1 < pair[1].0));
        assert!(service_ip("142.250.72.14".parse().unwrap()));
        assert!(service_ip("2607:f8b0:4005:805::200e".parse().unwrap()));
        assert!(!service_ip("34.1.208.1".parse().unwrap()));
        assert!(!service_ip("198.18.0.1".parse().unwrap()));
        for ip in [
            "8.8.8.8",
            "8.8.4.4",
            "::ffff:8.8.8.8",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ] {
            assert!(service_ip(ip.parse().unwrap()));
        }
        assert!(!service_ip("1.1.1.1".parse().unwrap()));
    }
}
