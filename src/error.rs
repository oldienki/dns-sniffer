use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SnifferError {
    #[error("interface name must contain 1 to 15 bytes and no NUL bytes")]
    InvalidInterfaceName,
    #[error("snapshot length must be between 64 and 262144 bytes, got {0}")]
    InvalidSnapshotLength(u32),
    #[error("receive buffer size must be positive and fit in a platform integer, got {0}")]
    InvalidReceiveBufferSize(usize),
    #[error("packet filter assembly failed: {0}")]
    FilterAssembly(String),
    #[error("network interface `{0}` was not found")]
    InterfaceNotFound(String),
    #[error("{operation} failed: {source}")]
    Os {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[cfg(feature = "tokio")]
    #[error("capture task failed: {0}")]
    CaptureTask(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("truncated {context}: needed {needed} bytes, only {remaining} remain")]
    Truncated {
        context: &'static str,
        needed: usize,
        remaining: usize,
    },
    #[error("frame contains more than two VLAN tags")]
    InvalidVlanDepth,
    #[error("invalid IPv4 header")]
    InvalidIpv4Header,
    #[error("invalid IPv4 total length {total_length} for header length {header_length}")]
    InvalidIpv4Length {
        total_length: usize,
        header_length: usize,
    },
    #[error("invalid UDP length {udp_length} for {available} available bytes")]
    InvalidUdpLength { udp_length: usize, available: usize },
    #[error("invalid DNS label")]
    InvalidDnsLabel,
    #[error("DNS compression pointer exceeds the packet bounds")]
    DnsCompressionPointerOutOfBounds,
    #[error("DNS compression exceeded the 16-pointer jump limit")]
    DnsCompressionLoop,
    #[error("DNS name exceeds 255 bytes")]
    DnsNameTooLong,
    #[error("invalid DNS resource record length {actual} for record type {record_type}")]
    InvalidRecordLength { record_type: u16, actual: usize },
}
