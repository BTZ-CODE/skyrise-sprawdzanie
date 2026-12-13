use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{CLOUDFLARE, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;

use crate::privacy;
use crate::schema::{DnsLookupResult, DnsLookupStatus, DnsRecordSet, HostsEntry, SrvRecord};

const DNS_TIMEOUT: Duration = Duration::from_secs(3);

pub fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let host = trimmed.split(':').next().unwrap_or(&trimmed);
    host.trim_end_matches('.').to_string()
}

pub async fn resolve_system(domain: &str) -> DnsLookupResult {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return DnsLookupResult::default();
    }

    let mut builder = match Resolver::builder_tokio() {
        Ok(b) => b,
        Err(e) => {
            return DnsLookupResult {
                status: DnsLookupStatus::Error,
                records: DnsRecordSet::default(),
                error: Some(format!("Nie udało się utworzyć resolvera systemowego: {e}")),
            };
        }
    };
    builder.options_mut().timeout = DNS_TIMEOUT;
    builder.options_mut().attempts = 1;

    let resolver = match builder.build() {
        Ok(r) => r,
        Err(e) => {
            return DnsLookupResult {
                status: DnsLookupStatus::Error,
                records: DnsRecordSet::default(),
                error: Some(format!("Błąd inicjalizacji DNS: {e}")),
            };
        }
    };

    run_lookup(&resolver, &domain).await
}

pub async fn resolve_public(domain: &str) -> DnsLookupResult {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return DnsLookupResult::default();
    }

    let mut builder = Resolver::builder_with_config(
        ResolverConfig::udp_and_tcp(&CLOUDFLARE),
        TokioRuntimeProvider::default(),
    );
    builder.options_mut().timeout = DNS_TIMEOUT;
    builder.options_mut().attempts = 1;

    let resolver = match builder.build() {
        Ok(r) => r,
        Err(e) => {
            return DnsLookupResult {
                status: DnsLookupStatus::Unavailable,
                records: DnsRecordSet::default(),
                error: Some(format!("Brak dostępu do 1.1.1.1: {e}")),
            };
        }
    };

    run_lookup(&resolver, &domain).await
}

async fn run_lookup(resolver: &Resolver<TokioRuntimeProvider>, domain: &str) -> DnsLookupResult {
    let fut = async {
        let mut records = DnsRecordSet::default();
        let mut a_set = BTreeSet::new();
        let mut aaaa_set = BTreeSet::new();
        let mut hosts_to_resolve = BTreeSet::new();
        hosts_to_resolve.insert(domain.to_string());

        let srv_name = format!("_minecraft._tcp.{domain}.");
        if let Ok(srv_res) = resolver.srv_lookup(&srv_name).await {
            for rec in srv_res.answers() {
                if let RData::SRV(r) = &rec.data {
                    let target = r
                        .target
                        .to_utf8()
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    if !target.is_empty() {
                        hosts_to_resolve.insert(target.clone());
                    }
                    records.srv.push(SrvRecord {
                        target,
                        port: r.port,
                        priority: r.priority,
                        weight: r.weight,
                    });
                }
            }
        }

        let mut any_success = !records.srv.is_empty();
        let mut last_err: Option<String> = None;

        for host in hosts_to_resolve {
            match resolver.ipv4_lookup(&host).await {
                Ok(ips) => {
                    any_success = true;
                    for rec in ips.answers() {
                        if let RData::A(ip) = &rec.data {
                            a_set.insert(ip.0.to_string());
                        }
                    }
                }
                Err(e) => {
                    if !e.is_no_records_found() {
                        last_err = Some(e.to_string());
                    }
                }
            }

            if let Ok(ips) = resolver.ipv6_lookup(&host).await {
                any_success = true;
                for rec in ips.answers() {
                    if let RData::AAAA(ip) = &rec.data {
                        aaaa_set.insert(ip.0.to_string());
                    }
                }
            }
        }

        records.a = a_set.into_iter().collect();
        records.aaaa = aaaa_set.into_iter().collect();

        if any_success {
            DnsLookupResult {
                status: DnsLookupStatus::Ok,
                records,
                error: None,
            }
        } else {
            DnsLookupResult {
                status: DnsLookupStatus::Unavailable,
                records,
                error: last_err,
            }
        }
    };

    match tokio::time::timeout(DNS_TIMEOUT + Duration::from_secs(1), fut).await {
        Ok(res) => res,
        Err(_) => DnsLookupResult {
            status: DnsLookupStatus::Unavailable,
            records: DnsRecordSet::default(),
            error: Some("Timeout zapytania DNS".to_string()),
        },
    }
}

pub fn read_system_hosts(
    target_domain: &str,
    srv_targets: &[String],
) -> Result<Vec<HostsEntry>, String> {
    let path = system_hosts_path();
    privacy::assert_safe_read_path(path).map_err(|e| e.to_string())?;
    let content =
        fs::read_to_string(path).map_err(|e| format!("Nie udało się przeczytać hosts: {e}"))?;
    Ok(parse_hosts_for_domain(&content, target_domain, srv_targets))
}

fn system_hosts_path() -> &'static Path {
    if cfg!(windows) {
        Path::new(r"C:\Windows\System32\drivers\etc\hosts")
    } else {
        Path::new("/etc/hosts")
    }
}

pub fn parse_hosts_for_domain(
    content: &str,
    target_domain: &str,
    srv_targets: &[String],
) -> Vec<HostsEntry> {
    let target = normalize_domain(target_domain);
    if target.is_empty() {
        return Vec::new();
    }

    let base_domain = extract_base_domain(&target);
    let normalized_srv: Vec<String> = srv_targets
        .iter()
        .map(|s| normalize_domain(s))
        .filter(|s| !s.is_empty())
        .collect();

    let mut matches = Vec::new();

    for line in content.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }

        let mut parts = stripped.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };

        let matched_hosts: Vec<String> = parts
            .map(normalize_domain)
            .filter(|host| {
                if host.is_empty() {
                    return false;
                }
                if host == &target || normalized_srv.iter().any(|s| s == host) {
                    return true;
                }
                if let Some(base) = base_domain {
                    return host == base || host.ends_with(&format!(".{base}"));
                }
                false
            })
            .collect();

        if !matched_hosts.is_empty() {
            matches.push(HostsEntry {
                ip: ip.to_string(),
                hostnames: matched_hosts,
            });
        }
    }

    matches
}

fn extract_base_domain(domain: &str) -> Option<&str> {
    let mut dot_indices = domain.rmatch_indices('.');
    let _last = dot_indices.next()?;
    match dot_indices.next() {
        Some((idx, _)) => Some(&domain[idx + 1..]),
        None => Some(domain),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_domains_and_ports() {
        assert_eq!(
            normalize_domain(" Play.Example.PL.:25565 "),
            "play.example.pl"
        );
        assert_eq!(normalize_domain("mc.server.net."), "mc.server.net");
    }

    #[test]
    fn parses_hosts_matching_target_srv_and_subdomains() {
        let sample = r#"
            # komentarz
            127.0.0.1 localhost
            127.0.0.1   play.example.pl mc.example.pl # spoof
            ::1         edge1.proxy.net
            10.0.0.5    unrelated.org
            192.168.1.9 example.pl.
        "#;

        let res =
            parse_hosts_for_domain(sample, "play.example.pl", &["edge1.proxy.net".to_string()]);

        assert_eq!(res.len(), 3);
        assert_eq!(
            res[0],
            HostsEntry {
                ip: "127.0.0.1".to_string(),
                hostnames: vec!["play.example.pl".to_string(), "mc.example.pl".to_string()],
            }
        );
        assert_eq!(
            res[1],
            HostsEntry {
                ip: "::1".to_string(),
                hostnames: vec!["edge1.proxy.net".to_string()],
            }
        );
        assert_eq!(
            res[2],
            HostsEntry {
                ip: "192.168.1.9".to_string(),
                hostnames: vec!["example.pl".to_string()],
            }
        );
    }

    #[test]
    fn ignores_commented_out_entries() {
        let sample = "# 127.0.0.1 play.example.pl\n   # ::1 play.example.pl";
        assert!(parse_hosts_for_domain(sample, "play.example.pl", &[]).is_empty());
    }
}
