<!-- Generated: 2026-12-02 | Base commit: none (repository has no commits) -->

# Project Architecture dns-sniffer

## 1. Overview & Domain Model

`dns-sniffer` is a Linux-focused Rust library for passive capture of cleartext DNS responses on layer-2 interfaces such as router bridges. It attaches a direction-aware classic BPF filter to an `AF_PACKET` socket, decodes Ethernet/VLAN/IPv4/IPv6/UDP/DNS frames in a sans-I/O parser, and emits owned `DnsResponse` values to an embedding application. Tokio integration is optional but enabled by default.

The crate is a library only: there is no production binary, CLI, daemon, HTTP API, database, or persistent store. Its intended consumer is an embedding application that creates a bounded `tokio::sync::mpsc` channel and interprets the emitted resolution events.

Core domain concepts:

- **Capture direction** — `Direction::Egress`, `Ingress`, or `Both`, defined in `src/lib.rs:12-17`. Direction influences both kernel packet-type filtering and which L2/L3 endpoint is reported as the client.
- **Resolution event** — `DnsResponse` in `src/lib.rs:25-32`, containing the original question name, terminal `A`/`AAAA` answers, client identity, and capture timestamp.
- **Resolved address** — `ResolvedRecord` in `src/lib.rs:19-23`, pairing an `IpAddr` with its DNS TTL.
- **Capture configuration** — `DnsSnifferBuilder` in `src/lib.rs:42-99`, carrying interface name, direction, snapshot length, and receive-buffer size.
- **Runtime lifecycle** — feature-gated `SnifferHandle` in `src/lib.rs:258-279`, exposing shared statistics and graceful shutdown.
- **Telemetry** — `SnifferStats` in `src/lib.rs:34-40`, using atomics for received packets, emitted responses, parse errors, and kernel drop observations.

```mermaid
classDiagram
    class Direction {
        <<enumeration>>
        Egress
        Ingress
        Both
    }

    class DnsSnifferBuilder {
        -interface: String
        -direction: Direction
        -snaplen: u32
        -rcvbuf_bytes: usize
        +new(interface) DnsSnifferBuilder
        +validate() Result
        +spawn(sender) Result~SnifferHandle~
    }

    class DnsResponse {
        +domain: String
        +records: Vec~ResolvedRecord~
        +client_ip: IpAddr
        +client_mac: ByteArray6
        +timestamp: SystemTime
    }

    class ResolvedRecord {
        +ip: IpAddr
        +ttl: Duration
    }

    class SnifferStats {
        +packets_received: AtomicU64
        +dns_responses_emitted: AtomicU64
        +parse_errors: AtomicU64
        +kernel_drops: AtomicU64
    }

    class SnifferHandle {
        +stats: Arc~SnifferStats~
        +shutdown() Result
    }

    class RawDnsSocket {
        -fd: OwnedFd
        +bind(interface, direction, snaplen, rcvbuf) Result
        +recv(buffer) IoResult
    }

    class SnifferError {
        <<enumeration>>
        InvalidInterfaceName
        InvalidSnapshotLength
        InvalidReceiveBufferSize
        FilterAssembly
        InterfaceNotFound
        Os
        CaptureTask
    }

    class ParseError {
        <<enumeration>>
        Truncated
        InvalidVlanDepth
        InvalidIpv4Header
        InvalidIpv4Length
        InvalidUdpLength
        InvalidDnsLabel
        DnsCompressionPointerOutOfBounds
        DnsCompressionLoop
        DnsNameTooLong
        InvalidRecordLength
    }

    DnsSnifferBuilder --> Direction
    DnsSnifferBuilder --> SnifferHandle : creates with tokio feature
    DnsSnifferBuilder --> RawDnsSocket : configures
    SnifferHandle --> SnifferStats : shares
    DnsResponse "1" *-- "many" ResolvedRecord
    RawDnsSocket ..> SnifferError : construction failures
```

## 2. Component Architecture

The crate has one library target rooted at `src/lib.rs`. `Cargo.toml:6-14` defines the default `tokio` feature and four direct dependencies: `cbpf-assembly`, `libc`, `thiserror`, and optional `tokio`.

Module responsibilities:

- **`src/lib.rs`** — public API and domain types; builder validation; feature-gated Tokio capture task; backpressure, shutdown, and statistics wiring.
- **`src/parser.rs`** — pure byte-slice parser for Ethernet, up to two VLAN tags, IPv4, IPv6, UDP, and DNS responses. It performs no socket, filesystem, environment, or runtime I/O.
- **`src/bpf.rs`** — crate-private typed cBPF composition using `cbpf-assembly`; handles direction preludes, VLAN dispatch, IPv4 variable header offsets, IPv6 fixed offsets, and UDP source port 53.
- **`src/socket.rs`** — Linux syscall and file-descriptor boundary; owns raw socket creation, filter attachment and locking, receive-buffer configuration, binding, post-bind draining, and narrow `unsafe` syscall blocks.
- **`src/error.rs`** — typed public error enums based on `thiserror`.
- **`tests/parser.rs`** — unprivileged parser integration fixtures.
- **`tests/socket_privileged.rs`** — opt-in bridge/veth kernel-capture test intended to run in a privileged network namespace.
- **`run-tests.sh`** — local verification harness for formatting, Clippy, feature-matrix tests, and the namespace test when supported.

Entrypoints are library calls rather than executables:

- **Synchronous/low-level entrypoint** — `RawDnsSocket::bind` plus `RawDnsSocket::recv` in `src/socket.rs:15-117`.
- **Sans-I/O entrypoint** — `parser::parse_frame` in `src/parser.rs:18-61`.
- **Asynchronous high-level entrypoint** — `DnsSnifferBuilder::spawn` in `src/lib.rs:281-296`.
- **Lifecycle entrypoint** — `SnifferHandle::shutdown` in `src/lib.rs:266-273`.

```mermaid
flowchart TD
    APP[Embedding application] --> BUILDER[DnsSnifferBuilder]
    BUILDER --> VALIDATE[Configuration validation]
    VALIDATE --> RAWSOCK[RawDnsSocket]
    RAWSOCK --> BPFBUILD[build_dns_filter]
    BPFBUILD --> CBPFASSY[cbpf-assembly crate]
    RAWSOCK --> LIBC[libc syscall boundary]
    LIBC --> KERNEL[Linux AF_PACKET and cBPF]
    KERNEL --> READY[Socket readability]
    READY --> AFD[Tokio AsyncFd]
    AFD --> LOOP[capture_loop]
    LOOP --> PARSER[parse_frame]
    PARSER --> RESPONSE[DnsResponse]
    RESPONSE --> MPSC[Bounded Tokio mpsc]
    MPSC --> APP
    LOOP --> STATS[Arc SnifferStats atomics]
    HANDLE[SnifferHandle] --> WATCH[watch shutdown channel]
    WATCH --> LOOP
    PARSER --> PERR[ParseError counters]
    LOOP --> PERR
    PTEST[tests parser fixtures] --> PARSER
    STEST[tests privileged socket fixture] --> RAWSOCK
    STEST --> PARSER
```

Conditional compilation is narrow but architecturally significant:

- With default features, `src/lib.rs:101-296` provides the asynchronous task, handle, and builder `spawn` method.
- With `--no-default-features`, the parser, errors, socket type, filter construction, and public data models remain available while Tokio-dependent APIs are compiled out.
- There is no `build.rs`, no procedural code generation owned by this crate, no workspace inheritance, and no `serde` serialization boundary.

## 3. External Integrations & Trust Boundaries

External integration surface:

- **Linux kernel networking** — `src/socket.rs` uses `libc` for `socket`, `setsockopt`, `bind`, `recv`, and `if_nametoindex`. Protocols crossing this boundary are Ethernet, optional 802.1Q/QinQ VLAN tags, IPv4, IPv6, UDP, and DNS wire format.
- **Linux classic BPF** — `src/bpf.rs` uses the published `cbpf-assembly` crate to compose typed instructions, compile them, and convert them to `libc::sock_filter` only inside the socket layer.
- **Tokio runtime** — optional integration uses `AsyncFd`, `tokio::spawn`, bounded `mpsc`, and `watch`; no Tokio types cross the API when the feature is disabled.
- **Test operating-system tools** — `run-tests.sh:28-46` optionally uses `unshare` and `ip` for isolated network-namespace validation.
- **No service dependencies** — the crate does not use databases, brokers, HTTP/gRPC clients, files, environment variables, `libpcap`, or external C libraries at runtime.

Primary trust boundaries:

- **Network input is untrusted.** Frames can be truncated, malformed, adversarially compressed, or incorrectly segmented. The kernel filter is a traffic-reduction mechanism, not a parser correctness proof; `src/parser.rs` performs checked validation before constructing domain objects.
- **Raw socket creation is privileged.** `AF_PACKET` capture generally requires root or `CAP_NET_RAW`. Missing privilege surfaces as typed `SnifferError::Os` rather than a panic.
- **Kernel/user ownership boundary.** `OwnedFd` closes the socket exactly once; `SO_LOCK_FILTER` prevents later filter replacement; the capture task owns its receive buffer.
- **FFI boundary.** Production `unsafe` code is narrow and concentrated around Linux syscalls in `src/socket.rs`, with one additional explicitly documented `AsyncFd` registration invariant in `src/lib.rs:166-184`.
- **Channel boundary.** `DnsResponse` values are constructed as owned data at the parser boundary and moved through bounded channels, so consumers do not share mutable parser state.

```mermaid
flowchart LR
    subgraph USER[User process]
        APP["Embedding application<br/>event consumer"]
        SNIFFER["dns-sniffer<br/>Rust capture library"]
        RUNTIME["Tokio runtime<br/>optional async executor"]
    end

    subgraph KERNELSPACE[Linux kernel]
        KERNEL["AF_PACKET socket<br/>cBPF filter<br/>network interface metadata"]
    end

    subgraph TESTENV[Test environment]
        TESTTOOLS["Namespace tools<br/>unshare + iproute2"]
    end

    APP -->|configures capture| SNIFFER
    SNIFFER -->|DnsResponse events| APP
    SNIFFER -->|socket and filter syscalls| KERNEL
    KERNEL -->|matching frames| SNIFFER
    SNIFFER -->|registers descriptor and spawns task| RUNTIME
    TESTTOOLS -->|privileged validation| SNIFFER
```

## 4. Data Flow, Concurrency & State Management

The high-level data path is:

1. `DnsSnifferBuilder::validate` checks interface-name shape, snapshot-length range `64..=262_144`, and receive-buffer range before privileged operations (`src/lib.rs:84-98`).
2. `RawDnsSocket::bind` resolves the interface index, builds the cBPF program, creates a nonblocking close-on-exec `AF_PACKET` socket, attaches and locks the filter, configures `SO_RCVBUF`, binds with `sockaddr_ll`, and drains transient post-bind input (`src/socket.rs:15-99`).
3. With Tokio enabled, the socket is registered as a readable `AsyncFd`; the descriptor must remain stable for the socket owner's lifetime (`src/lib.rs:166-184`).
4. `capture_loop` owns one heap buffer sized to `snaplen`, repeatedly receives frames, counts packets, invokes `parse_frame`, counts malformed input, and continues after isolated parse failures (`src/lib.rs:204-255`).
5. Valid responses are sent through the caller-provided bounded `mpsc::Sender`. A full channel applies backpressure by awaiting capacity; receiver closure terminates capture cleanly.
6. `ENOBUFS` increments `kernel_drops` and does not stop capture (`src/lib.rs:224-227`). Other receive errors terminate the task with `SnifferError::Os`.
7. `SnifferHandle::shutdown` sends a `watch` signal and awaits the task join handle (`src/lib.rs:266-273`).

State ownership and synchronization:

- **No mutexes** guard hot-path packet state.
- `Arc<SnifferStats>` shares atomic counters using relaxed ordering.
- The receive buffer is task-local and reused.
- `DnsResponse` is constructed as an owned value at the parser boundary and then moved through the channel.
- Shutdown is coordinated by a Tokio `watch` channel; receiver closure is detected through the bounded sender.
- There is no persistent state, transaction model, database consistency boundary, or cross-process shared memory.

```mermaid
stateDiagram-v2
    [*] --> FrameArrived
    FrameArrived --> KernelDropped: cBPF verdict zero
    FrameArrived --> KernelAccepted: direction and UDP source port match
    KernelAccepted --> KernelDropObserved: ENOBUFS before receive
    KernelAccepted --> Received: recv returns bytes
    Received --> ParseFailure: malformed or truncated input
    Received --> Ignored: valid non-response or no A/AAAA answer
    Received --> Emitted: DnsResponse sent through bounded channel
    KernelDropped --> [*]
    KernelDropObserved --> [*]
    ParseFailure --> [*]
    Ignored --> [*]
    Emitted --> [*]
```

```mermaid
stateDiagram-v2
    [*] --> Configured
    Configured --> SocketBound: validation and bind succeed
    Configured --> Failed: validation or socket initialization error
    SocketBound --> Running: capture task spawned
    Running --> Backpressured: bounded channel is full
    Backpressured --> Running: receiver consumes capacity
    Running --> Stopping: shutdown signal or receiver closure
    Backpressured --> Stopping: shutdown signal or receiver closure
    Running --> Failed: unrecoverable receive or task error
    Stopping --> [*]
    Failed --> [*]
```

## 5. Key Sequence Diagrams

### Capture startup

```mermaid
sequenceDiagram
    participant App as Embedding application
    participant B as DnsSnifferBuilder
    participant S as RawDnsSocket
    participant F as bpf module
    participant K as Linux kernel
    participant T as Capture task

    App->>B: new(interface).direction(...).spawn(tx)
    B->>B: validate configuration
    B->>S: bind(interface, direction, snaplen, rcvbuf)
    S->>S: validate and resolve interface
    S->>F: build_dns_filter(direction, snaplen)
    F-->>S: compiled Program
    S->>K: socket AF_PACKET nonblocking cloexec
    S->>K: attach filter
    S->>K: lock filter
    S->>K: configure receive buffer
    S->>K: bind sockaddr_ll
    S->>K: drain until WouldBlock
    S-->>B: RawDnsSocket
    B->>T: register AsyncFd and spawn loop
    B-->>App: SnifferHandle
```

### Frame processing and backpressure

```mermaid
sequenceDiagram
    participant K as Linux kernel
    participant T as Capture task
    participant P as Sans-I/O parser
    participant ST as SnifferStats
    participant C as Channel consumer

    K-->>T: socket readiness
    T->>K: recv frame
    K-->>T: frame bytes or ENOBUFS
    alt ENOBUFS
        T->>ST: increment kernel_drops
        T->>K: continue receiving
    else frame received
        T->>ST: increment packets_received
        T->>P: parse_frame(bytes, direction)
        alt malformed frame
            P-->>T: Err ParseError
            T->>ST: increment parse_errors
        else valid non-response
            P-->>T: Ok None
        else DNS response
            P-->>T: Ok Some DnsResponse
            T->>C: bounded send await
            T->>ST: increment dns_responses_emitted
        end
    end
```

### Shutdown and receiver closure

```mermaid
sequenceDiagram
    participant App as Embedding application
    participant H as SnifferHandle
    participant W as watch shutdown channel
    participant T as Capture task
    participant C as Channel consumer

    App->>H: shutdown()
    H->>W: send true
    W-->>T: shutdown signal observed
    T->>T: stop before next receive or send
    H->>T: await JoinHandle
    T-->>H: Ok or SnifferError
    H-->>App: Result

    Note over C,T: If all receivers close, sender closure is also observed and the capture task exits without requiring shutdown().
```

## 6. Architectural Invariants

| Invariant | Level | Verification Mechanism | Status |
| :--- | :--- | :--- | :--- |
| Protocol parsing is independent of socket, filesystem, environment, and runtime I/O. | Module boundary | `src/parser.rs` review; parser integration tests | Enforced by structure; no dedicated lint |
| Public API does not expose `libc` or `cbpf-assembly` types. | Compile-time API boundary | `cargo check --workspace --all-features` plus public-signature review | Enforced |
| `tokio` APIs compile only behind the `tokio` feature. | Conditional compilation | `cargo test --no-default-features` and `cargo test --all-features` | Enforced |
| cBPF accepts only configured direction, IPv4/IPv6, UDP source port 53, and up to two VLAN tags. | User-space VM tests | `cargo test --all-features bpf` | Enforced |
| The filter is attached before binding and locked before traffic capture. | Socket lifecycle ordering | `src/socket.rs:26-98`; privileged socket test | Partially enforced |
| Raw socket descriptors are closed exactly once. | Ownership type system | `OwnedFd` in `src/socket.rs:9-12` | Enforced |
| Every production `unsafe` block is narrow and carries a documented safety invariant. | Unsafe encapsulation | Code review and Clippy | Enforced by convention; no dedicated lint |
| Malformed DNS compression cannot loop indefinitely or escape packet bounds. | Parser test | Adversarial fixtures in `tests/parser.rs`; compression jump cap in `src/parser.rs:303-355` | Enforced for covered fixtures |
| Valid DNS events use bounded backpressure rather than unbounded queue growth. | Concurrency test | Capture unit tests in `src/lib.rs:522-586` | Enforced |
| Receiver closure or explicit shutdown terminates the background task. | Concurrency test | Capture unit tests in `src/lib.rs:598-646` | Enforced |
| `ENOBUFS` and malformed frames do not terminate capture. | Fault-tolerance test | Capture unit tests in `src/lib.rs:500-563` | Enforced |
| No external C packet-capture library is introduced. | Dependency review | `Cargo.toml` inspection and `cargo tree` | Enforced |

## 7. Architectural Debt & Bottlenecks

- **[Docker end-to-end testbed absent]**: `docs/sketch.md:208-253` describes a router/client/test-suite Docker topology, but the current tree contains only `tests/parser.rs` and `tests/socket_privileged.rs`. `run-tests.sh:20-49` currently covers formatting, Clippy, feature tests, and an optional namespace test only. Impact: routed egress behavior, cached `dnsmasq` responses, CNAME scenarios, NXDOMAIN filtering, and telemetry integration are not validated in this checkout. Remediation: implement or restore the planned testbed, or narrow the design document to match current scope.
- **[Musl target and size validation pending]**: `project/PLAN_passive_dns_capture_core.md:194-205` leaves cross-compilation and the 400 KB stripped-size budget incomplete. No `examples/agent.rs` exists in the current tree. Impact: embedded-router deployment size and cross-target portability remain unverified. Remediation: add the minimal example and target matrix harness before claiming musl support.
- **[Repository has no git baseline]**: `git rev-parse HEAD` fails because the repository has no commits, and `git status` reports “No commits yet on master.” Impact: incremental architecture generation cannot compare a base commit, rollback is harder, and the generated header must use `none` rather than a commit SHA. Remediation: create an initial atomic baseline commit after preserving unrelated work as intended.
- **[Privileged integration test does not exercise default egress filtering]**: production defaults to `Direction::Egress` in `src/lib.rs:59`, but the privileged bridge fixture binds `Direction::Both` in `tests/socket_privileged.rs:141`. Impact: real kernel acceptance of `PACKET_OUTGOING` traffic is not directly proven by this checkout. Remediation: parameterize the namespace test over egress and ingress packet types or add a routed topology that deterministically produces `PACKET_OUTGOING` frames.
- **[IPv6 extension-header traffic is outside the implemented model]**: `src/bpf.rs:140-148` and `src/parser.rs:142-144` require the IPv6 next-header field to be UDP directly. Impact: DNS responses using fragment, hop-by-hop, routing, or other extension headers are silently excluded. Remediation: document this as a scope limitation or implement bounded extension-header walking in both filter and parser.
- **[Design document overstates current implementation details]**: `docs/sketch.md:44` describes draining all pending frames into a reusable stack buffer, while implementation allocates one task-local heap buffer in `src/lib.rs:215` and processes one `recv` result per loop iteration. `docs/sketch.md:114` also describes zero-allocation parsing, while `src/parser.rs:303-355` builds labels and owned domain strings. Impact: performance and memory expectations are not evidence-based. Remediation: update the design text or add benchmarks and optimize only if measurements justify it.
- **[No fuzz or property-based parser coverage]**: adversarial compression handling is security-relevant in `src/parser.rs:303-355`, but current coverage is fixture-based only. Impact: parser panic or excessive-work regressions may remain undiscovered outside hand-written cases. Remediation: add a fuzz target or property tests for arbitrary frame slices and compression-pointer graphs.
- **[Observability is limited to four counters]**: `src/lib.rs:34-40` exposes no tracing spans, structured error samples, filter identity, interface metadata, or drop-rate timing. Impact: production diagnosis may be difficult when capture is silent. Remediation: keep hot paths allocation-free but consider optional tracing or sampled diagnostics at the integration layer.
