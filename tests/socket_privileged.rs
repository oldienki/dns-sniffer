use std::io;
use std::net::Ipv4Addr;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use dns_sniffer::Direction;
use dns_sniffer::parser::parse_frame;
use dns_sniffer::socket::RawDnsSocket;

const ENABLED: &str = "DNS_SNIFFER_PRIVILEGED_TEST";

fn run_ip(args: &[&str]) {
    let output = Command::new("ip")
        .args(args)
        .output()
        .expect("iproute2 must be installed for privileged socket tests");
    assert!(
        output.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn interface_index(name: &str) -> i32 {
    let c_name = std::ffi::CString::new(name).unwrap();
    // SAFETY: `c_name` is a valid NUL-terminated interface name for the duration of the call.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    assert_ne!(index, 0, "interface {name} does not exist");
    index as i32
}

fn inject_frame(interface: &str, frame: &[u8]) {
    // SAFETY: socket creation has no memory-safety preconditions. The protocol is converted to
    // network byte order as required for AF_PACKET sockets.
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from((libc::ETH_P_ALL as u16).to_be()),
        )
    };
    assert!(
        raw >= 0,
        "create injection socket: {}",
        io::Error::last_os_error()
    );
    // SAFETY: `raw` is owned by this scope and closed exactly once when `fd` drops.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as libc::c_ushort;
    address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    address.sll_ifindex = interface_index(interface);
    address.sll_halen = 6;
    address.sll_addr[..6].copy_from_slice(&frame[..6]);

    // SAFETY: `frame` remains valid for the syscall, and `address` is a correctly initialized
    // sockaddr_ll for a live AF_PACKET socket.
    let sent = unsafe {
        libc::sendto(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&address as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        sent,
        frame.len() as isize,
        "inject frame: {}",
        io::Error::last_os_error()
    );
}

fn labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_payload() -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&0x1234u16.to_be_bytes());
    dns.extend_from_slice(&0x8180u16.to_be_bytes());
    dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
    dns.extend_from_slice(&labels("kernel.example.test"));
    dns.extend_from_slice(&[0, 1, 0, 1]);
    dns.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    dns.extend_from_slice(&60u32.to_be_bytes());
    dns.extend_from_slice(&[0, 4, 192, 0, 2, 20]);
    dns
}

fn ipv4_frame(dns: Vec<u8>, source_port: u16) -> Vec<u8> {
    let udp_len = 8 + dns.len() as u16;
    let total_len = 20 + udp_len;
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&[192, 0, 2, 1]);
    frame.extend_from_slice(&[192, 0, 2, 10]);
    frame.extend_from_slice(&source_port.to_be_bytes());
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&dns);
    frame
}

#[test]
fn captures_real_dns_response_through_bridge() {
    if std::env::var_os(ENABLED).is_none() {
        eprintln!("skipping privileged namespace test: set {ENABLED}");
        return;
    }

    run_ip(&["link", "add", "br-lan", "type", "bridge"]);
    run_ip(&[
        "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
    ]);
    run_ip(&["link", "set", "veth0", "master", "br-lan"]);
    run_ip(&["link", "set", "br-lan", "up"]);
    run_ip(&["link", "set", "veth0", "up"]);
    run_ip(&["link", "set", "veth1", "up"]);

    let socket = RawDnsSocket::bind("br-lan", Direction::Both, 1500, 512 * 1024)
        .expect("bind capture socket inside fresh network namespace");

    inject_frame("veth1", &ipv4_frame(dns_payload(), 1053));
    inject_frame("veth1", &ipv4_frame(dns_payload(), 53));

    let deadline = Instant::now() + Duration::from_millis(500);
    let mut captured = Vec::new();
    let mut buffer = [0u8; 1500];
    while Instant::now() < deadline {
        match socket.recv(&mut buffer) {
            Ok(length) => {
                if let Ok(Some(response)) = parse_frame(&buffer[..length], Direction::Both) {
                    captured.push(response);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("capture recv failed: {error}"),
        }
    }

    assert_eq!(
        captured.len(),
        1,
        "only the UDP source-port-53 response may pass the kernel filter"
    );
    let response = &captured[0];
    assert_eq!(response.domain, "kernel.example.test");
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.records[0].ip, Ipv4Addr::new(192, 0, 2, 20));
    assert_eq!(response.records[0].ttl, Duration::from_secs(60));
    assert_eq!(response.client_ip, Ipv4Addr::new(192, 0, 2, 10));
}
