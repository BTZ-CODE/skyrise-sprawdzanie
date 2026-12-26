use std::collections::{HashMap, HashSet};

use crate::schema::TcpConnectionEntry;

fn conn_key(c: &TcpConnectionEntry) -> (u32, &str, u16, &str, u16) {
    (
        c.pid,
        c.local_addr.as_str(),
        c.local_port,
        c.remote_addr.as_str(),
        c.remote_port,
    )
}

pub fn find_retained_connections(
    t0: &[TcpConnectionEntry],
    t1: &[TcpConnectionEntry],
) -> Vec<TcpConnectionEntry> {
    let t0_established: HashSet<(u32, &str, u16, &str, u16)> = t0
        .iter()
        .filter(|c| c.state == "ESTABLISHED")
        .map(conn_key)
        .collect();

    t1.iter()
        .filter(|c| c.state == "ESTABLISHED" && t0_established.contains(&conn_key(c)))
        .cloned()
        .collect()
}

pub fn find_non443_established(
    t0: &[TcpConnectionEntry],
    t1: &[TcpConnectionEntry],
    primary_pid: Option<u32>,
) -> Vec<TcpConnectionEntry> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for c in t0.iter().chain(t1.iter()) {
        if c.state != "ESTABLISHED" || c.remote_port == 443 {
            continue;
        }
        if primary_pid.is_some_and(|p| p == c.pid) {
            continue;
        }
        let key = conn_key(c);
        if seen.insert(key) {
            out.push(c.clone());
        }
    }

    out
}

pub fn pick_primary_candidate_pid(
    retained: &[TcpConnectionEntry],
    known_target_ips: &HashSet<String>,
) -> Option<u32> {
    if !known_target_ips.is_empty()
        && let Some(conn) = retained
            .iter()
            .find(|c| c.remote_port != 443 && known_target_ips.contains(&c.remote_addr))
    {
        return Some(conn.pid);
    }
    None
}

pub fn attach_resolved_domains(
    conns: &mut [TcpConnectionEntry],
    ip_to_domains: &HashMap<String, Vec<String>>,
) {
    if ip_to_domains.is_empty() {
        return;
    }
    for conn in conns {
        if let Some(domains) = ip_to_domains.get(&conn.remote_addr) {
            conn.resolved_domains = domains.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(pid: u32, lport: u16, raddr: &str, rport: u16, state: &str) -> TcpConnectionEntry {
        TcpConnectionEntry {
            pid,
            local_addr: "192.168.1.10".to_string(),
            local_port: lport,
            remote_addr: raddr.to_string(),
            remote_port: rport,
            state: state.to_string(),
            resolved_domains: Vec::new(),
        }
    }

    #[test]
    fn retains_only_same_established_connection_across_t0_and_t1() {
        let t0 = vec![
            conn(100, 50001, "185.1.2.3", 25565, "ESTABLISHED"),
            conn(200, 50002, "51.9.8.7", 25565, "ESTABLISHED"),
            conn(300, 50003, "1.1.1.1", 443, "CLOSE_WAIT"),
        ];
        let t1 = vec![
            conn(100, 50001, "185.1.2.3", 25565, "ESTABLISHED"),
            conn(200, 50099, "51.9.8.7", 25565, "ESTABLISHED"),
            conn(300, 50003, "1.1.1.1", 443, "ESTABLISHED"),
        ];

        let retained = find_retained_connections(&t0, &t1);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].pid, 100);
        assert_eq!(retained[0].local_port, 50001);
    }

    #[test]
    fn different_local_addresses_are_not_the_same_connection() {
        let first = conn(1, 1234, "192.0.2.1", 25565, "ESTABLISHED");
        let mut second = first.clone();
        second.local_addr = "192.168.1.11".to_string();
        assert!(find_retained_connections(&[first], &[second]).is_empty());
    }

    #[test]
    fn collects_other_java_non443_connections_excluding_primary() {
        let t0 = vec![
            conn(100, 50001, "185.1.2.3", 25565, "ESTABLISHED"),
            conn(200, 50002, "51.9.8.7", 25565, "ESTABLISHED"),
            conn(200, 50003, "104.16.0.1", 443, "ESTABLISHED"),
        ];
        let t1 = t0.clone();

        let target_ips: HashSet<String> = ["185.1.2.3".to_string()].into_iter().collect();
        let retained = find_retained_connections(&t0, &t1);
        let primary = pick_primary_candidate_pid(&retained, &target_ips);
        assert_eq!(primary, Some(100));

        let other = find_non443_established(&t0, &t1, primary);
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].pid, 200);
        assert_eq!(other[0].remote_addr, "51.9.8.7");
    }

    #[test]
    fn attaches_resolved_domains_by_remote_addr() {
        let mut retained = vec![
            conn(100, 50001, "104.16.0.1", 443, "ESTABLISHED"),
            conn(100, 50002, "185.1.2.3", 25565, "ESTABLISHED"),
        ];
        let mut map = HashMap::new();
        map.insert(
            "104.16.0.1".to_string(),
            vec!["api.example.com".to_string()],
        );

        attach_resolved_domains(&mut retained, &map);
        assert_eq!(retained[0].resolved_domains, vec!["api.example.com"]);
        assert!(retained[1].resolved_domains.is_empty());
    }
}
