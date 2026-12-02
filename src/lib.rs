mod bpf;
pub mod error;
pub mod parser;
pub mod socket;

use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime};

pub use error::{ParseError, SnifferError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Egress,
    Ingress,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRecord {
    pub ip: IpAddr,
    pub ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub domain: String,
    pub records: Vec<ResolvedRecord>,
    pub client_ip: IpAddr,
    pub client_mac: [u8; 6],
    pub timestamp: SystemTime,
}

#[derive(Debug, Default)]
pub struct SnifferStats {
    pub packets_received: AtomicU64,
    pub dns_responses_emitted: AtomicU64,
    pub parse_errors: AtomicU64,
    pub kernel_drops: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct DnsSnifferBuilder {
    interface: String,
    direction: Direction,
    snaplen: u32,
    rcvbuf_bytes: usize,
}

impl DnsSnifferBuilder {
    pub const DEFAULT_SNAPSHOT_LENGTH: u32 = 1500;
    pub const DEFAULT_RECEIVE_BUFFER_BYTES: usize = 512 * 1024;
    pub const MIN_SNAPSHOT_LENGTH: u32 = 64;
    pub const MAX_SNAPSHOT_LENGTH: u32 = 262_144;

    pub fn new(interface: impl Into<String>) -> Self {
        Self {
            interface: interface.into(),
            direction: Direction::Egress,
            snaplen: Self::DEFAULT_SNAPSHOT_LENGTH,
            rcvbuf_bytes: Self::DEFAULT_RECEIVE_BUFFER_BYTES,
        }
    }

    pub fn direction(mut self, direction: Direction) -> Self {
        self.direction = direction;
        self
    }

    pub fn snaplen(mut self, snaplen: u32) -> Self {
        self.snaplen = snaplen;
        self
    }

    pub fn rcvbuf_bytes(mut self, rcvbuf_bytes: usize) -> Self {
        self.rcvbuf_bytes = rcvbuf_bytes;
        self
    }

    pub fn interface(&self) -> &str {
        &self.interface
    }

    pub fn validate(&self) -> Result<(), SnifferError> {
        if self.interface.is_empty()
            || self.interface.len() >= libc::IFNAMSIZ
            || self.interface.as_bytes().contains(&0)
        {
            return Err(SnifferError::InvalidInterfaceName);
        }
        if !(Self::MIN_SNAPSHOT_LENGTH..=Self::MAX_SNAPSHOT_LENGTH).contains(&self.snaplen) {
            return Err(SnifferError::InvalidSnapshotLength(self.snaplen));
        }
        if self.rcvbuf_bytes == 0 || self.rcvbuf_bytes > i32::MAX as usize {
            return Err(SnifferError::InvalidReceiveBufferSize(self.rcvbuf_bytes));
        }
        Ok(())
    }
}

#[cfg(feature = "tokio")]
mod capture {
    use std::future::{Future, poll_fn};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::task::Poll;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::{mpsc, watch};

    use crate::parser::parse_frame;
    use crate::socket::RawDnsSocket;
    use crate::{Direction, SnifferError, SnifferStats};

    use super::SnifferHandle;

    /// Crate-internal contract: implementors own the descriptor returned by `AsRawFd` and keep
    /// that same descriptor open without replacing it for the implementor's lifetime.
    pub(crate) trait FrameSource: AsRawFd {
        fn recv_frame(&self, buffer: &mut [u8]) -> io::Result<usize>;
    }

    impl FrameSource for RawDnsSocket {
        fn recv_frame(&self, buffer: &mut [u8]) -> io::Result<usize> {
            self.recv(buffer)
        }
    }

    enum Race<First, Second> {
        First(First),
        Second(Second),
    }

    async fn race<FirstFuture, SecondFuture, FirstOutput, SecondOutput>(
        first: FirstFuture,
        second: SecondFuture,
    ) -> Race<FirstOutput, SecondOutput>
    where
        FirstFuture: Future<Output = FirstOutput>,
        SecondFuture: Future<Output = SecondOutput>,
    {
        let mut first = std::pin::pin!(first);
        let mut second = std::pin::pin!(second);
        poll_fn(|context| {
            if let Poll::Ready(output) = first.as_mut().poll(context) {
                return Poll::Ready(Race::First(output));
            }
            if let Poll::Ready(output) = second.as_mut().poll(context) {
                return Poll::Ready(Race::Second(output));
            }
            Poll::Pending
        })
        .await
    }

    async fn stop_signaled(
        shutdown_rx: &mut watch::Receiver<bool>,
        sender: &mpsc::Sender<crate::DnsResponse>,
    ) {
        race(shutdown_rx.changed(), sender.closed()).await;
    }

    pub(crate) fn spawn<S>(
        source: S,
        direction: Direction,
        snaplen: u32,
        sender: mpsc::Sender<crate::DnsResponse>,
    ) -> Result<SnifferHandle, SnifferError>
    where
        S: FrameSource + Send + Sync + 'static,
    {
        // SAFETY: FrameSource is a crate-private contract whose implementors own a stable, open
        // descriptor and never replace or close it independently while owned by the AsyncFd.
        let socket = unsafe { AsyncFd::register_with_interest(source, Interest::READABLE) }
            .map_err(|error| {
                let (_source, cause) = error.into_parts();
                SnifferError::Os {
                    operation: "register capture socket with Tokio",
                    source: cause,
                }
            })?;
        let stats = Arc::new(SnifferStats::default());
        let task_stats = Arc::clone(&stats);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(capture_loop(
            socket,
            direction,
            snaplen,
            sender,
            task_stats,
            shutdown_rx,
        ));

        Ok(SnifferHandle {
            stats,
            shutdown_tx,
            task,
        })
    }

    async fn capture_loop<S>(
        socket: AsyncFd<S>,
        direction: Direction,
        snaplen: u32,
        sender: mpsc::Sender<crate::DnsResponse>,
        stats: Arc<SnifferStats>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), SnifferError>
    where
        S: FrameSource,
    {
        let mut buffer = vec![0u8; snaplen as usize];

        loop {
            let receive =
                socket.async_io(Interest::READABLE, |source| source.recv_frame(&mut buffer));
            let stop = stop_signaled(&mut shutdown_rx, &sender);
            let length = match race(stop, receive).await {
                Race::First(_) => return Ok(()),
                Race::Second(Ok(length)) => length,
                Race::Second(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    stats.kernel_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Race::Second(Err(error)) => {
                    return Err(SnifferError::Os {
                        operation: "receive capture frame",
                        source: error,
                    });
                }
            };

            stats.packets_received.fetch_add(1, Ordering::Relaxed);
            let response = match parse_frame(&buffer[..length], direction) {
                Ok(Some(response)) => response,
                Ok(None) => continue,
                Err(_) => {
                    stats.parse_errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };

            let stop = stop_signaled(&mut shutdown_rx, &sender);
            match race(stop, sender.send(response)).await {
                Race::First(_) => return Ok(()),
                Race::Second(Ok(())) => {
                    stats.dns_responses_emitted.fetch_add(1, Ordering::Relaxed);
                }
                Race::Second(Err(_)) => return Ok(()),
            }
        }
    }
}

#[cfg(feature = "tokio")]
pub struct SnifferHandle {
    pub stats: std::sync::Arc<SnifferStats>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), SnifferError>>,
}

#[cfg(feature = "tokio")]
impl SnifferHandle {
    pub async fn shutdown(self) -> Result<(), SnifferError> {
        let _ = self.shutdown_tx.send(true);
        match self.task.await {
            Ok(result) => result,
            Err(error) => Err(SnifferError::CaptureTask(error.to_string())),
        }
    }

    #[cfg(test)]
    pub(crate) fn task_is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

#[cfg(feature = "tokio")]
impl DnsSnifferBuilder {
    pub fn spawn(
        self,
        sender: tokio::sync::mpsc::Sender<DnsResponse>,
    ) -> Result<SnifferHandle, SnifferError> {
        self.validate()?;
        let socket = socket::RawDnsSocket::bind(
            &self.interface,
            self.direction,
            self.snaplen,
            self.rcvbuf_bytes,
        )?;
        capture::spawn(socket, self.direction, self.snaplen, sender)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering;

    #[test]
    fn public_data_models_are_constructible() {
        let response = DnsResponse {
            domain: "example.test".to_owned(),
            records: vec![ResolvedRecord {
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                ttl: Duration::from_secs(60),
            }],
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            client_mac: [0, 1, 2, 3, 4, 5],
            timestamp: SystemTime::UNIX_EPOCH,
        };

        assert_eq!(response.domain, "example.test");
        assert_eq!(response.records.len(), 1);
    }

    #[test]
    fn builder_defaults_match_the_capture_contract() {
        let builder = DnsSnifferBuilder::new("br-lan");

        assert_eq!(builder.direction, Direction::Egress);
        assert_eq!(builder.snaplen, 1500);
        assert_eq!(builder.rcvbuf_bytes, 512 * 1024);
        assert!(builder.validate().is_ok());
    }

    #[test]
    fn invalid_builder_values_return_typed_errors() {
        assert!(matches!(
            DnsSnifferBuilder::new("").validate(),
            Err(SnifferError::InvalidInterfaceName)
        ));
        assert!(matches!(
            DnsSnifferBuilder::new("br-lan").snaplen(0).validate(),
            Err(SnifferError::InvalidSnapshotLength(0))
        ));
        assert!(matches!(
            DnsSnifferBuilder::new("br-lan").rcvbuf_bytes(0).validate(),
            Err(SnifferError::InvalidReceiveBufferSize(0))
        ));
    }

    #[test]
    fn statistics_start_at_zero() {
        let stats = SnifferStats::default();

        assert_eq!(stats.packets_received.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dns_responses_emitted.load(Ordering::Relaxed), 0);
        assert_eq!(stats.parse_errors.load(Ordering::Relaxed), 0);
        assert_eq!(stats.kernel_drops.load(Ordering::Relaxed), 0);
    }
}

#[cfg(all(test, feature = "tokio"))]
mod capture_tests {
    use super::{Direction, DnsResponse, DnsSnifferBuilder, SnifferError, capture};
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::UnixDatagram;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;

    struct TestSocket(UnixDatagram);

    impl capture::FrameSource for TestSocket {
        fn recv_frame(&self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.recv(buffer)
        }
    }

    impl AsRawFd for TestSocket {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    struct EnobufsSocket {
        socket: UnixDatagram,
        should_fail: AtomicBool,
    }

    impl capture::FrameSource for EnobufsSocket {
        fn recv_frame(&self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.should_fail.swap(false, Ordering::Relaxed) {
                return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
            }
            self.socket.recv(buffer)
        }
    }

    impl AsRawFd for EnobufsSocket {
        fn as_raw_fd(&self) -> RawFd {
            self.socket.as_raw_fd()
        }
    }

    fn enobufs_socket_pair() -> (EnobufsSocket, UnixDatagram) {
        let (capture, injector) = UnixDatagram::pair().unwrap();
        capture.set_nonblocking(true).unwrap();
        injector.set_nonblocking(true).unwrap();
        (
            EnobufsSocket {
                socket: capture,
                should_fail: AtomicBool::new(true),
            },
            injector,
        )
    }

    fn socket_pair() -> (TestSocket, UnixDatagram) {
        let (capture, injector) = UnixDatagram::pair().unwrap();
        capture.set_nonblocking(true).unwrap();
        injector.set_nonblocking(true).unwrap();
        (TestSocket(capture), injector)
    }

    fn valid_frame() -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes());
        dns.extend_from_slice(&0x8180u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&[0, 0, 0, 0]);
        for label in ["app", "example", "test"] {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&1u16.to_be_bytes());
        dns.extend_from_slice(&60u32.to_be_bytes());
        dns.extend_from_slice(&4u16.to_be_bytes());
        dns.extend_from_slice(&[192, 0, 2, 20]);

        let udp_len = 8 + dns.len() as u16;
        let total_len = 20 + udp_len;
        let mut ip = vec![0x45, 0, 0, 0];
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend_from_slice(&[203, 0, 113, 1, 192, 0, 2, 10]);
        ip.extend_from_slice(&53u16.to_be_bytes());
        ip.extend_from_slice(&12345u16.to_be_bytes());
        ip.extend_from_slice(&udp_len.to_be_bytes());
        ip.extend_from_slice(&[0, 0]);
        ip.extend_from_slice(&dns);

        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        frame.extend_from_slice(&ip);
        frame
    }

    async fn receive_with_timeout(rx: &mut mpsc::Receiver<DnsResponse>) -> DnsResponse {
        for _ in 0..10_000 {
            match rx.try_recv() {
                Ok(response) => return response,
                Err(mpsc::error::TryRecvError::Empty) => tokio::task::yield_now().await,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    panic!("capture channel closed")
                }
            }
        }
        panic!("timed out waiting for DNS response");
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn valid_response_reaches_receiver_and_statistics_increase() {
        runtime().block_on(async {
            let (capture, injector) = socket_pair();
            let (tx, mut rx) = mpsc::channel(4);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            injector.send(&valid_frame()).unwrap();
            let response = receive_with_timeout(&mut rx).await;

            assert_eq!(response.domain, "app.example.test");
            assert_eq!(response.records.len(), 1);
            assert_eq!(handle.stats.packets_received.load(Ordering::Relaxed), 1);
            assert_eq!(
                handle.stats.dns_responses_emitted.load(Ordering::Relaxed),
                1
            );
            handle.shutdown().await.unwrap();
        });
    }

    #[test]
    fn malformed_frame_increments_errors_without_stopping_valid_frames() {
        runtime().block_on(async {
            let (capture, injector) = socket_pair();
            let (tx, mut rx) = mpsc::channel(4);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            injector.send(&[1, 2, 3]).unwrap();
            injector.send(&valid_frame()).unwrap();
            let response = receive_with_timeout(&mut rx).await;

            assert_eq!(response.domain, "app.example.test");
            assert_eq!(handle.stats.packets_received.load(Ordering::Relaxed), 2);
            assert_eq!(handle.stats.parse_errors.load(Ordering::Relaxed), 1);
            assert_eq!(
                handle.stats.dns_responses_emitted.load(Ordering::Relaxed),
                1
            );
            handle.shutdown().await.unwrap();
        });
    }

    #[test]
    fn bounded_channel_backpressure_preserves_multiple_frames() {
        runtime().block_on(async {
            let (capture, injector) = socket_pair();
            let (tx, mut rx) = mpsc::channel(1);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            injector.send(&valid_frame()).unwrap();
            injector.send(&valid_frame()).unwrap();

            let first = receive_with_timeout(&mut rx).await;
            let second = receive_with_timeout(&mut rx).await;
            assert_eq!(first.domain, "app.example.test");
            assert_eq!(second.domain, "app.example.test");
            assert_eq!(
                handle.stats.dns_responses_emitted.load(Ordering::Relaxed),
                2
            );
            handle.shutdown().await.unwrap();
        });
    }

    #[test]
    fn enobufs_increments_kernel_drops_and_capture_continues() {
        runtime().block_on(async {
            let (capture, injector) = enobufs_socket_pair();
            let (tx, mut rx) = mpsc::channel(4);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            injector.send(&valid_frame()).unwrap();
            let response = receive_with_timeout(&mut rx).await;

            assert_eq!(response.domain, "app.example.test");
            assert_eq!(handle.stats.kernel_drops.load(Ordering::Relaxed), 1);
            assert_eq!(handle.stats.packets_received.load(Ordering::Relaxed), 1);
            assert_eq!(
                handle.stats.dns_responses_emitted.load(Ordering::Relaxed),
                1
            );
            handle.shutdown().await.unwrap();
        });
    }

    #[test]
    fn shutdown_interrupts_bounded_backpressure() {
        runtime().block_on(async {
            let (capture, injector) = socket_pair();
            let (tx, _rx) = mpsc::channel(1);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            injector.send(&valid_frame()).unwrap();
            injector.send(&valid_frame()).unwrap();
            for _ in 0..10_000 {
                if handle.stats.packets_received.load(Ordering::Relaxed) == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(handle.stats.packets_received.load(Ordering::Relaxed), 2);

            let stats = std::sync::Arc::clone(&handle.stats);
            handle.shutdown().await.unwrap();
            assert_eq!(stats.dns_responses_emitted.load(Ordering::Relaxed), 1);
        });
    }

    #[test]
    fn public_builder_spawn_propagates_missing_interface() {
        let (tx, _rx) = mpsc::channel(1);

        assert!(matches!(
            DnsSnifferBuilder::new("missing0").spawn(tx),
            Err(SnifferError::InterfaceNotFound(name)) if name == "missing0"
        ));
    }

    #[test]
    fn receiver_closure_exits_capture_task() {
        runtime().block_on(async {
            let (capture, injector) = socket_pair();
            let (tx, rx) = mpsc::channel(1);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();
            drop(rx);

            injector.send(&valid_frame()).unwrap();
            for _ in 0..100 {
                if handle.task_is_finished() {
                    break;
                }
                tokio::task::yield_now().await;
            }

            assert!(handle.task_is_finished());
        });
    }

    #[test]
    fn receiver_closure_exits_idle_capture_task() {
        runtime().block_on(async {
            let (capture, _injector) = socket_pair();
            let (tx, rx) = mpsc::channel(1);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();
            drop(rx);

            for _ in 0..10_000 {
                if handle.task_is_finished() {
                    break;
                }
                tokio::task::yield_now().await;
            }

            assert!(handle.task_is_finished());
        });
    }

    #[test]
    fn shutdown_completes_without_traffic() {
        runtime().block_on(async {
            let (capture, _injector) = socket_pair();
            let (tx, _rx) = mpsc::channel(1);
            let handle = capture::spawn(capture, Direction::Egress, 1500, tx).unwrap();

            handle.shutdown().await.unwrap();
        });
    }
}
