use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use crate::bpf::build_dns_filter;
use crate::{Direction, SnifferError};

#[derive(Debug)]
pub struct RawDnsSocket {
    fd: OwnedFd,
}

impl RawDnsSocket {
    pub fn bind(
        interface: &str,
        direction: Direction,
        snaplen: u32,
        rcvbuf_bytes: usize,
    ) -> Result<Self, SnifferError> {
        validate_configuration(interface, snaplen, rcvbuf_bytes)?;
        let interface_index = resolve_interface(interface)?;
        let filter = build_dns_filter(direction, snaplen)?;
        let mut filter_instructions = filter.to_libc_filters();

        // SAFETY: socket creation has no memory-safety preconditions. The protocol is converted
        // to network byte order as required for AF_PACKET sockets.
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                i32::from((libc::ETH_P_ALL as u16).to_be()),
            )
        };
        if raw_fd < 0 {
            return Err(os_error("create raw packet socket"));
        }
        // SAFETY: `raw_fd` is a newly created descriptor owned by this constructor and is not
        // aliased elsewhere. OwnedFd now closes it exactly once on every subsequent error path.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut program = libc::sock_fprog {
            len: filter_instructions.len() as libc::c_ushort,
            filter: filter_instructions.as_mut_ptr(),
        };
        setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&mut program as *mut libc::sock_fprog).cast(),
            size_of::<libc::sock_fprog>() as libc::socklen_t,
            "attach packet filter",
        )?;

        let lock_filter = 1 as libc::c_int;
        setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LOCK_FILTER,
            (&lock_filter as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
            "lock packet filter",
        )?;

        let receive_buffer = rcvbuf_bytes as libc::c_int;
        setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&receive_buffer as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
            "configure receive buffer",
        )?;

        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as libc::c_ushort,
            sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: interface_index as libc::c_int,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        // SAFETY: `address` is a fully initialized sockaddr_ll of the correct size, and the fd is
        // a live packet socket. The pointer is used only for the duration of bind.
        let result = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(os_error("bind raw packet socket"));
        }

        drain_after_bind(fd.as_raw_fd())?;
        Ok(Self { fd })
    }

    pub fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the descriptor is owned and live, and `buffer` is a valid writable slice for the
        // duration of recv. No memory is retained by the kernel after the syscall returns.
        let result = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }
}

fn validate_configuration(
    interface: &str,
    snaplen: u32,
    rcvbuf_bytes: usize,
) -> Result<(), SnifferError> {
    if interface.is_empty()
        || interface.len() >= libc::IFNAMSIZ
        || interface.as_bytes().contains(&0)
    {
        return Err(SnifferError::InvalidInterfaceName);
    }
    if !(64..=262_144).contains(&snaplen) {
        return Err(SnifferError::InvalidSnapshotLength(snaplen));
    }
    if rcvbuf_bytes == 0 || rcvbuf_bytes > i32::MAX as usize {
        return Err(SnifferError::InvalidReceiveBufferSize(rcvbuf_bytes));
    }
    Ok(())
}

fn resolve_interface(interface: &str) -> Result<libc::c_uint, SnifferError> {
    let name = CString::new(interface).expect("interface name was validated to exclude NUL");
    // SAFETY: `name` is a valid NUL-terminated CString that outlives the syscall.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(SnifferError::InterfaceNotFound(interface.to_owned()))
    } else {
        Ok(index)
    }
}

fn setsockopt(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    value: *const libc::c_void,
    length: libc::socklen_t,
    operation: &'static str,
) -> Result<(), SnifferError> {
    // SAFETY: callers pass a live socket fd and a value pointer/length pair that exactly describes
    // the initialized option object. The kernel does not retain the pointer after setsockopt.
    let result = unsafe { libc::setsockopt(fd, level, option, value, length) };
    if result < 0 {
        Err(os_error(operation))
    } else {
        Ok(())
    }
}

fn drain_after_bind(fd: RawFd) -> Result<(), SnifferError> {
    let mut scratch = [0u8; 2048];
    loop {
        // SAFETY: fd is live and scratch is valid writable memory for the duration of recv.
        let result = unsafe { libc::recv(fd, scratch.as_mut_ptr().cast(), scratch.len(), 0) };
        if result >= 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(());
        }
        if error.raw_os_error() == Some(libc::ENOBUFS) {
            continue;
        }
        return Err(SnifferError::Os {
            operation: "drain raw packet socket",
            source: error,
        });
    }
}

fn os_error(operation: &'static str) -> SnifferError {
    SnifferError::Os {
        operation,
        source: io::Error::last_os_error(),
    }
}

impl AsFd for RawDnsSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for RawDnsSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::fd::{AsFd, AsRawFd};

    use super::RawDnsSocket;
    use crate::{Direction, SnifferError};

    #[test]
    fn invalid_configuration_is_rejected_before_privileged_operations() {
        let long_name = "0123456789abcdef";
        for interface in ["", "bad\0name", long_name] {
            assert!(matches!(
                RawDnsSocket::bind(interface, Direction::Egress, 1500, 512 * 1024),
                Err(SnifferError::InvalidInterfaceName)
            ));
        }
        assert!(matches!(
            RawDnsSocket::bind("lo", Direction::Egress, 0, 512 * 1024),
            Err(SnifferError::InvalidSnapshotLength(0))
        ));
        assert!(matches!(
            RawDnsSocket::bind("lo", Direction::Egress, 1500, 0),
            Err(SnifferError::InvalidReceiveBufferSize(0))
        ));
    }

    #[test]
    fn nonexistent_interface_returns_typed_error_without_privilege() {
        assert!(matches!(
            RawDnsSocket::bind(
                "missing0",
                Direction::Egress,
                1500,
                512 * 1024
            ),
            Err(SnifferError::InterfaceNotFound(name)) if name == "missing0"
        ));
    }

    #[test]
    fn loopback_bind_or_missing_privilege_has_deterministic_shape() {
        match RawDnsSocket::bind("lo", Direction::Egress, 1500, 512 * 1024) {
            Ok(socket) => {
                assert!(socket.as_fd().as_raw_fd() >= 0);
                let mut buffer = [0u8; 2048];
                match socket.recv(&mut buffer) {
                    Ok(_) => {}
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                    Err(error) => panic!("unexpected receive error: {error}"),
                }
            }
            Err(SnifferError::Os { operation, source })
                if operation == "create raw packet socket"
                    && source.kind() == ErrorKind::PermissionDenied =>
            {
                eprintln!("skipping privileged loopback socket assertions without CAP_NET_RAW");
            }
            Err(error) => panic!("unexpected loopback socket error: {error}"),
        }
    }
}
