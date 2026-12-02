# dns-sniffer

[![Crates.io](https://img.shields.io/crates/v/dns-sniffer.svg)](https://crates.io/crates/dns-sniffer)
[![Docs.rs](https://docs.rs/dns-sniffer/badge.svg)](https://docs.rs/dns-sniffer)
[![License](https://img.shields.io/crates/l/dns-sniffer.svg)](https://github.com/oldienki/dns-sniffer)

A lightweight, Linux-focused Rust library for passively capturing cleartext DNS responses on layer-2 network interfaces (such as router bridges like `br-lan`).

`dns-sniffer` attaches a direction-aware, kernel-locked classic BPF (cBPF) filter to a Linux `AF_PACKET` socket, decodes Ethernet, VLAN, IPv4/IPv6, UDP, and DNS frames in a sans-I/O parser, and emits owned `DnsResponse` events to your application. Tokio integration is enabled by default and can be disabled for synchronous or parser-only use.

## Highlights

- **No `libpcap` or external C libraries**: Uses Linux `AF_PACKET` sockets and classic BPF directly via `libc` and `cbpf-assembly`.
- **Kernel-level filtering and locking**: Attaches the cBPF program before `bind`, locks it with `SO_LOCK_FILTER`, and drains transient post-bind frames before delivering traffic.
- **Direction-aware capture**: Filters by `Direction::Egress` (default), `Direction::Ingress`, or `Direction::Both`, matching both kernel packet type and client IP/MAC attribution.
- **Protocol coverage**: Supports Ethernet II, up to two 802.1Q / 802.1ad (QinQ) VLAN tags, IPv4 (including variable header lengths), IPv6, UDP source port 53, and DNS responses containing `A` and `AAAA` records.
- **Sans-I/O parser**: `dns_sniffer::parser::parse_frame` operates purely on `&[u8]` slices with checked bounds and bounded DNS compression pointer traversal (capped at 16 jumps and 255 wire bytes).
- **Fault-tolerant async runtime**: Bounded `tokio::sync::mpsc` backpressure, graceful shutdown, lock-free atomic counters (`SnifferStats`), and resilience to `ENOBUFS` kernel drops and malformed packets.

## Platform and Privileges

- **Operating System**: Linux (`AF_PACKET`, `SO_ATTACH_FILTER`, `SO_LOCK_FILTER`, `if_nametoindex`).
- **Privileges**: Opening a raw `AF_PACKET` socket requires `root` or the `CAP_NET_RAW` capability (for example, `sudo setcap cap_net_raw=ep /path/to/binary`). Missing privileges return `SnifferError::Os` rather than panicking.
- **Rust Edition**: Edition 2024 (Rust 1.85+).

## Installation

Add `dns-sniffer` to your `Cargo.toml` (includes Tokio async capture by default):

```toml
[dependencies]
dns-sniffer = "0.1"
```

To use only the sans-I/O parser and synchronous `RawDnsSocket` without Tokio:

```toml
[dependencies]
dns-sniffer = { version = "0.1", default-features = false }
```

## Quick Start

### Asynchronous Capture (Tokio, default feature)

```rust,no_run
use std::sync::atomic::Ordering;
use dns_sniffer::{Direction, DnsSnifferBuilder, SnifferError};
use tokio::sync::mpsc;

#[tokio::main]
async fn main() -> Result<(), SnifferError> {
    let (tx, mut rx) = mpsc::channel(256);

    let handle = DnsSnifferBuilder::new("br-lan")
        .direction(Direction::Egress)
        .snaplen(1500)
        .rcvbuf_bytes(512 * 1024)
        .spawn(tx)?;

    while let Some(response) = rx.recv().await {
        println!(
            "{} -> {:?} (client {} / {:02x?})",
            response.domain, response.records, response.client_ip, response.client_mac
        );

        if handle.stats.dns_responses_emitted.load(Ordering::Relaxed) >= 10 {
            break;
        }
    }

    handle.shutdown().await?;
    Ok(())
}
```

### Sans-I/O Frame Parsing

`parser::parse_frame` performs no socket, filesystem, or runtime I/O and can be used without elevated privileges or Tokio:

```rust
use dns_sniffer::parser::parse_frame;
use dns_sniffer::{Direction, ParseError};

fn inspect_frame(raw_ethernet_frame: &[u8]) -> Result<(), ParseError> {
    if let Some(response) = parse_frame(raw_ethernet_frame, Direction::Egress)? {
        for record in &response.records {
            println!("{} -> {} (ttl {:?})", response.domain, record.ip, record.ttl);
        }
    }
    Ok(())
}
```

### Low-Level Synchronous Socket (`default-features = false`)

```rust,no_run
use std::io::ErrorKind;
use dns_sniffer::parser::parse_frame;
use dns_sniffer::socket::RawDnsSocket;
use dns_sniffer::{Direction, DnsSnifferBuilder, SnifferError};

fn capture_once(interface: &str) -> Result<(), SnifferError> {
    let socket = RawDnsSocket::bind(
        interface,
        Direction::Egress,
        DnsSnifferBuilder::DEFAULT_SNAPSHOT_LENGTH,
        DnsSnifferBuilder::DEFAULT_RECEIVE_BUFFER_BYTES,
    )?;

    let mut buffer = vec![0u8; DnsSnifferBuilder::DEFAULT_SNAPSHOT_LENGTH as usize];
    loop {
        match socket.recv(&mut buffer) {
            Ok(len) => {
                if let Ok(Some(response)) = parse_frame(&buffer[..len], Direction::Egress) {
                    println!("{} -> {:?}", response.domain, response.records);
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => {
                // On Linux, ENOBUFS indicates kernel ring drops and can be retried.
                return Err(SnifferError::Os {
                    operation: "receive capture frame",
                    source: err,
                });
            }
        }
    }

    Ok(())
}
```

## Configuration

### `DnsSnifferBuilder`

| Option | Default | Valid Range / Rules |
| :--- | :--- | :--- |
| `interface` | *(required)* | 1 to 15 bytes, no NUL bytes (`IFNAMSIZ`) |
| `direction` | `Direction::Egress` | `Egress`, `Ingress`, or `Both` |
| `snaplen` | `1500` | `64..=262_144` bytes |
| `rcvbuf_bytes` | `524_288` (512 KiB) | `1..=i32::MAX` bytes |

Configuration is validated via `DnsSnifferBuilder::validate` before opening raw sockets or executing privileged syscalls.

### Capture Direction Semantics

`Direction` controls both the kernel cBPF `pkt_type` filter and which endpoint is recorded as `client_ip` and `client_mac` in `DnsResponse`:

| Direction | Kernel cBPF Filter | `client_ip` / `client_mac` Attribution | Typical Use Case |
| :--- | :--- | :--- | :--- |
| `Direction::Egress` | `PACKET_OUTGOING` only | Destination IP / MAC | Router LAN bridge (`br-lan`) sending DNS replies to LAN clients |
| `Direction::Ingress` | Non-`PACKET_OUTGOING` | Source IP / MAC | Monitoring incoming DNS replies from an upstream interface |
| `Direction::Both` | Any packet type | Destination IP / MAC | Tap/mirror interfaces or mixed test topologies |

## Architecture and Data Flow

```text
Linux Kernel (AF_PACKET + locked cBPF filter)
      |  matching UDP/53 frames
      v
RawDnsSocket / Tokio AsyncFd
      |  reused snaplen buffer; ENOBUFS -> stats.kernel_drops
      v
parser::parse_frame (sans-I/O)
      |  Ethernet -> <=2 VLAN tags -> IPv4/IPv6 -> UDP/53 -> DNS A/AAAA
      v
Bounded tokio::sync::mpsc::Sender<DnsResponse>
      |  applies backpressure when full; stops on shutdown() or receiver drop
      v
Embedding Application
```

During startup, `RawDnsSocket::bind` validates settings, resolves the interface index, compiles the cBPF filter, opens a non-blocking `SOCK_CLOEXEC` `AF_PACKET` socket, attaches and locks the filter (`SO_ATTACH_FILTER` + `SO_LOCK_FILTER`), configures `SO_RCVBUF`, binds to the target interface, and drains any transient pre-bind packets.

### Telemetry and Lifecycle

When spawned with Tokio, `SnifferHandle` exposes:

- `stats: Arc<SnifferStats>` — lock-free `AtomicU64` counters for `packets_received`, `dns_responses_emitted`, `parse_errors`, and `kernel_drops`.
- `shutdown(self).await` — signals the capture task to stop cleanly (even while waiting on a full channel) and joins it, surfacing any fatal OS or task error.

Dropping all receivers of the bounded `mpsc` channel also causes the capture task to exit cleanly.

## Feature Flags

| Feature | Default | Description |
| :--- | :--- | :--- |
| `tokio` | Yes | Enables `DnsSnifferBuilder::spawn`, `SnifferHandle`, `SnifferError::CaptureTask`, and async capture via Tokio's `AsyncFd`, `mpsc`, and `watch`. |

## Scope and Limitations

- **Cleartext UDP DNS only**: Captures UDP responses from source port 53. Encrypted transports (DoT, DoH, DoQ) and DNS over TCP are not decoded.
- **Address answers only**: Emits `DnsResponse` only for DNS responses (`QR = 1`) with `RCODE = 0` that contain at least one `A` or `AAAA` answer record. Error responses (`NXDOMAIN`, `SERVFAIL`, etc.), queries, and responses without terminal `A`/`AAAA` answers return `Ok(None)`.
- **IPv6 extension headers**: Both the cBPF filter and parser require the IPv6 next-header field to be UDP (`17`) directly; packets with extension headers before UDP are skipped.
- **IPv4 fragments**: Non-initial IPv4 fragments (`fragment_offset != 0`) are ignored.
- **VLAN depth**: Supports untagged, single-tagged (802.1Q / 802.1ad), and double-tagged (QinQ) frames; frames with more than two VLAN tags return `ParseError::InvalidVlanDepth`.
- **Library only**: This crate does not ship a CLI binary, daemon, or persistent store.

## Development and Testing

Run unit and integration tests across the feature matrix:

```bash
cargo test --no-default-features
cargo test --all-features
```

Run the full local verification script (formatting, Clippy with `-D warnings`, feature-matrix tests, and an isolated bridge/veth Linux network-namespace capture test when `unshare -Urn` and `iproute2` are available):

```bash
./run-tests.sh
```

## License

Licensed under either of

- Apache License, Version 2.0 ([https://www.apache.org/licenses/LICENSE-2.0](https://www.apache.org/licenses/LICENSE-2.0))
- MIT License ([https://opensource.org/licenses/MIT](https://opensource.org/licenses/MIT))

at your option.
