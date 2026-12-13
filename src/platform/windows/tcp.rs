use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetExtendedTcpTable, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::Ndis::{IF_OPER_STATUS, IfOperStatusUp};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::core::PWSTR;

use crate::schema::{NetworkInterfaceEntry, TcpConnectionEntry};

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

pub fn snapshot_tcp_connections(
    filter_pids: Option<&HashSet<u32>>,
) -> Result<Vec<TcpConnectionEntry>, String> {
    let mut conns = Vec::new();
    conns.extend(get_tcp_v4(filter_pids)?);
    conns.extend(get_tcp_v6(filter_pids)?);
    Ok(conns)
}

fn get_tcp_v4(filter_pids: Option<&HashSet<u32>>) -> Result<Vec<TcpConnectionEntry>, String> {
    let mut size = 0u32;
    let _ = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; size as usize];
    for _ in 0..4 {
        let rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == NO_ERROR.0 {
            return Ok(parse_tcp_v4_table(&buf, filter_pids));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetExtendedTcpTable(IPv4) kod {rc}"));
    }

    Err("GetExtendedTcpTable(IPv4): przekroczono próby realokacji".to_string())
}

fn parse_tcp_v4_table(buf: &[u8], filter_pids: Option<&HashSet<u32>>) -> Vec<TcpConnectionEntry> {
    if buf.len() < size_of::<u32>() {
        return Vec::new();
    }
    let count = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
    let rows_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
    let max_rows = buf.len().saturating_sub(rows_offset) / row_size;
    let n = count.min(max_rows);

    let mut out = Vec::new();
    for i in 0..n {
        let ptr =
            unsafe { buf.as_ptr().add(rows_offset + i * row_size) as *const MIB_TCPROW_OWNER_PID };
        let row = unsafe { std::ptr::read_unaligned(ptr) };

        if let Some(pids) = filter_pids
            && !pids.contains(&row.dwOwningPid)
        {
            continue;
        }

        out.push(TcpConnectionEntry {
            pid: row.dwOwningPid,
            local_addr: ipv4_from_raw(row.dwLocalAddr),
            local_port: tcp_port_from_raw(row.dwLocalPort),
            remote_addr: ipv4_from_raw(row.dwRemoteAddr),
            remote_port: tcp_port_from_raw(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
            resolved_domains: Vec::new(),
        });
    }

    out
}

fn get_tcp_v6(filter_pids: Option<&HashSet<u32>>) -> Result<Vec<TcpConnectionEntry>, String> {
    let mut size = 0u32;
    let _ = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; size as usize];
    for _ in 0..4 {
        let rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == NO_ERROR.0 {
            return Ok(parse_tcp_v6_table(&buf, filter_pids));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetExtendedTcpTable(IPv6) kod {rc}"));
    }

    Err("GetExtendedTcpTable(IPv6): przekroczono próby realokacji".to_string())
}

fn parse_tcp_v6_table(buf: &[u8], filter_pids: Option<&HashSet<u32>>) -> Vec<TcpConnectionEntry> {
    if buf.len() < size_of::<u32>() {
        return Vec::new();
    }
    let count = u32::from_ne_bytes(buf[..4].try_into().unwrap()) as usize;
    let rows_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
    let max_rows = buf.len().saturating_sub(rows_offset) / row_size;
    let n = count.min(max_rows);

    let mut out = Vec::new();
    for i in 0..n {
        let ptr =
            unsafe { buf.as_ptr().add(rows_offset + i * row_size) as *const MIB_TCP6ROW_OWNER_PID };
        let row = unsafe { std::ptr::read_unaligned(ptr) };

        if let Some(pids) = filter_pids
            && !pids.contains(&row.dwOwningPid)
        {
            continue;
        }

        out.push(TcpConnectionEntry {
            pid: row.dwOwningPid,
            local_addr: ipv6_or_mapped_from_bytes(row.ucLocalAddr),
            local_port: tcp_port_from_raw(row.dwLocalPort),
            remote_addr: ipv6_or_mapped_from_bytes(row.ucRemoteAddr),
            remote_port: tcp_port_from_raw(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
            resolved_domains: Vec::new(),
        });
    }

    out
}

pub fn list_network_interfaces() -> Result<Vec<NetworkInterfaceEntry>, String> {
    let default_route_luids = default_route_interface_luids();

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let mut buf = vec![0u8; size as usize];

    let rc = loop {
        let res = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if res == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        break res;
    };

    if rc != NO_ERROR.0 {
        return Err(format!("GetAdaptersAddresses kod {rc}"));
    }

    let mut out = Vec::new();
    let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

    while !curr.is_null() {
        let adapter = unsafe { &*curr };
        if adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
            let name = pwstr_to_string(adapter.FriendlyName);
            let description = pwstr_to_string(adapter.Description);
            let status = oper_status_name(adapter.OperStatus).to_string();
            let luid_val = unsafe { adapter.Luid.Value };

            let is_up = status == "up";
            out.push(NetworkInterfaceEntry {
                name,
                description,
                interface_type: if_type_name(adapter.IfType).to_string(),
                status,
                has_default_route: is_up && default_route_luids.contains(&luid_val),
            });
        }
        curr = adapter.Next;
    }

    Ok(out)
}

fn default_route_interface_luids() -> HashSet<u64> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        return HashSet::new();
    }

    let mut luids = HashSet::new();
    let count = unsafe { (*table).NumEntries as usize };
    let rows_ptr = unsafe { std::ptr::addr_of!((*table).Table) as *const MIB_IPFORWARD_ROW2 };
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

    for row in rows {
        if row.DestinationPrefix.PrefixLength == 0 {
            let luid_val = unsafe { row.InterfaceLuid.Value };
            luids.insert(luid_val);
        }
    }

    unsafe { FreeMibTable(table as *const c_void) };
    luids
}

fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { ptr.to_string().unwrap_or_default() }
}

pub fn tcp_port_from_raw(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

pub fn ipv4_from_raw(raw: u32) -> String {
    Ipv4Addr::from(raw.to_ne_bytes()).to_string()
}

pub fn ipv6_or_mapped_from_bytes(bytes: [u8; 16]) -> String {
    let addr = Ipv6Addr::from(bytes);
    match addr.to_ipv4_mapped() {
        Some(v4) => v4.to_string(),
        None => addr.to_string(),
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn oper_status_name(status: IF_OPER_STATUS) -> &'static str {
    if status == IfOperStatusUp {
        "up"
    } else {
        match status.0 {
            2 => "down",
            3 => "testing",
            5 => "dormant",
            6 => "not_present",
            7 => "lower_layer_down",
            _ => "unknown",
        }
    }
}

fn if_type_name(if_type: u32) -> &'static str {
    match if_type {
        6 => "ethernet",
        23 => "ppp",
        24 => "loopback",
        53 => "prop_virtual",
        71 => "wifi",
        131 => "tunnel",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_network_order_ports() {
        let raw_25565 = (25565u16.to_be() as u32) | 0xABCD_0000;
        let raw_443 = 443u16.to_be() as u32;
        assert_eq!(tcp_port_from_raw(raw_25565), 25565);
        assert_eq!(tcp_port_from_raw(raw_443), 443);
    }

    #[test]
    fn converts_ipv4_and_ipv4_mapped_ipv6() {
        let raw_v4 = u32::from_ne_bytes([185, 25, 10, 42]);
        assert_eq!(ipv4_from_raw(raw_v4), "185.25.10.42");

        let mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 185, 25, 10, 42];
        assert_eq!(ipv6_or_mapped_from_bytes(mapped), "185.25.10.42");

        let pure_v6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(ipv6_or_mapped_from_bytes(pure_v6), "2001:db8::1");
    }
}
