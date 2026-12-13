use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use crate::schema::{NetworkInterfaceEntry, TcpConnectionEntry};

pub fn snapshot_tcp_connections(
    filter_pids: Option<&HashSet<u32>>,
) -> Result<Vec<TcpConnectionEntry>, String> {
    let inode_map = match filter_pids {
        Some(pids) if !pids.is_empty() => map_socket_inodes_for_pids(pids),
        Some(_) => return Ok(Vec::new()),
        None => map_all_socket_inodes(),
    };

    if inode_map.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    if let Ok(v4) = fs::read_to_string("/proc/net/tcp") {
        out.extend(parse_proc_net_tcp(&v4, false, &inode_map));
    }
    if let Ok(v6) = fs::read_to_string("/proc/net/tcp6") {
        out.extend(parse_proc_net_tcp(&v6, true, &inode_map));
    }
    Ok(out)
}

fn map_socket_inodes_for_pids(pids: &HashSet<u32>) -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    for &pid in pids {
        collect_pid_socket_inodes(pid, &mut map);
    }
    map
}

fn map_all_socket_inodes() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        if let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        {
            collect_pid_socket_inodes(pid, &mut map);
        }
    }
    map
}

fn collect_pid_socket_inodes(pid: u32, out: &mut HashMap<u64, u32>) {
    let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
    let Ok(entries) = fs::read_dir(fd_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(s) = target.to_str()
            && let Some(inode) = parse_socket_inode_link(s)
        {
            out.insert(inode, pid);
        }
    }
}

pub fn parse_socket_inode_link(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

pub fn parse_proc_net_tcp(
    content: &str,
    is_v6: bool,
    inode_to_pid: &HashMap<u64, u32>,
) -> Vec<TcpConnectionEntry> {
    let mut out = Vec::new();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        let Some(&pid) = inode_to_pid.get(&inode) else {
            continue;
        };

        let Some((local_addr, local_port)) = parse_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_hex_endpoint(cols[2], is_v6) else {
            continue;
        };
        let state = linux_tcp_state_name(cols[3]).to_string();

        out.push(TcpConnectionEntry {
            pid,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            resolved_domains: Vec::new(),
        });
    }

    out
}

pub fn parse_hex_endpoint(raw: &str, is_v6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    let ip = if is_v6 {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let addr = Ipv6Addr::from(bytes);
        match addr.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => addr.to_string(),
        }
    } else {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        Ipv4Addr::from(word.to_le_bytes()).to_string()
    };

    Some((ip, port))
}

fn linux_tcp_state_name(hex_state: &str) -> &'static str {
    match hex_state {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSED",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" | "0a" => "LISTEN",
        "0B" | "0b" => "CLOSING",
        _ => "UNKNOWN",
    }
}

pub fn list_network_interfaces() -> Result<Vec<NetworkInterfaceEntry>, String> {
    let v4_route = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v6_route = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let default_ifaces = parse_default_route_ifaces(&v4_route, &v6_route);

    let entries = fs::read_dir("/sys/class/net")
        .map_err(|e| format!("Brak dostępu do /sys/class/net: {e}"))?;

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let path = entry.path();
        let oper = fs::read_to_string(path.join("operstate"))
            .unwrap_or_else(|_| "unknown".to_string())
            .trim()
            .to_ascii_lowercase();

        let type_num = fs::read_to_string(path.join("type"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);

        let interface_type = match type_num {
            1 => {
                if path.join("wireless").exists() {
                    "wifi"
                } else {
                    "ethernet"
                }
            }
            512 => "ppp",
            768 | 769 | 776 | 778 | 65534 => "tunnel",
            _ => "other",
        }
        .to_string();

        // Interfejsy WireGuard/TUN często raportują operstate="unknown" mimo działającego ruchu (flags IFF_UP).
        let flags_up = fs::read_to_string(path.join("flags"))
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
            .is_some_and(|f| (f & 0x1) != 0);

        let status = if oper == "up" || (oper == "unknown" && flags_up) {
            "up".to_string()
        } else {
            oper
        };

        let is_up = status == "up";
        out.push(NetworkInterfaceEntry {
            has_default_route: is_up && default_ifaces.contains(&name),
            name,
            description: String::new(),
            interface_type,
            status,
        });
    }

    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn parse_default_route_ifaces(v4_route: &str, v6_route: &str) -> HashSet<String> {
    let mut ifaces = HashSet::new();

    for line in v4_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        if (flags & 0x1) != 0 && cols[1] == "00000000" && cols[7] == "00000000" {
            ifaces.insert(cols[0].to_string());
        }
    }

    for line in v6_route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        if (flags & 0x1) != 0 && cols[0] == "00000000000000000000000000000000" && cols[1] == "00" {
            ifaces.insert(cols[9].to_string());
        }
    }

    ifaces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_and_tcp6_including_ipv4_mapped() {
        let tcp4 = concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 0A01A8C0:D36A 2A0A19B9:63DD 01 00000000:00000000 00:00000000 00000000  1000        0 555111 1 0\n"
        );
        let tcp6 = concat!(
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 0000000000000000FFFF00000A01A8C0:D36B 0000000000000000FFFF00002A0A19B9:63DD 01 00000000:00000000 00:00000000 00000000  1000        0 555222 1 0\n",
            "   1: 00000000000000000000000001000000:01BB B80D0120000000000000000001000000:63DD 01 00000000:00000000 00:00000000 00000000  1000        0 555333 1 0\n"
        );

        let mut inodes = HashMap::new();
        inodes.insert(555111u64, 14820u32);
        inodes.insert(555222u64, 14820u32);
        inodes.insert(555333u64, 14820u32);

        let r4 = parse_proc_net_tcp(tcp4, false, &inodes);
        assert_eq!(r4.len(), 1);
        assert_eq!(r4[0].local_addr, "192.168.1.10");
        assert_eq!(r4[0].local_port, 0xD36A);
        assert_eq!(r4[0].remote_addr, "185.25.10.42");
        assert_eq!(r4[0].remote_port, 25565);
        assert_eq!(r4[0].state, "ESTABLISHED");

        let r6 = parse_proc_net_tcp(tcp6, true, &inodes);
        assert_eq!(r6.len(), 2);
        assert_eq!(r6[0].local_addr, "192.168.1.10");
        assert_eq!(r6[0].remote_addr, "185.25.10.42");
        assert_eq!(r6[0].remote_port, 25565);
        assert_eq!(r6[1].local_addr, "::1");
        assert_eq!(r6[1].remote_addr, "2001:db8::1");
    }

    #[test]
    fn parses_default_routes_v4_and_v6() {
        let v4 = concat!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        );
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 wg0\n";

        let ifaces = parse_default_route_ifaces(v4, v6);
        assert!(ifaces.contains("eth0"));
        assert!(ifaces.contains("wg0"));
        assert_eq!(ifaces.len(), 2);
    }

    #[test]
    fn parses_socket_inode_symlink() {
        assert_eq!(parse_socket_inode_link("socket:[1234567]"), Some(1234567));
        assert_eq!(parse_socket_inode_link("pipe:[1234567]"), None);
    }
}
