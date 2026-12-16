#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(clippy::upper_case_acronyms)]
#![allow(non_snake_case)]
#![allow(dead_code)]
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
include!(concat!(env!("OUT_DIR"), "/bindings_nobpf.rs"));

use std::fmt::{Display, Formatter};

impl Display for Event {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "op={:?}", self.operation)?;

        match self.operation {
            Operation::SOCKET_BIND => {
                let socket_bind = unsafe { self.operation_details.socket_bind };
                let family = socket_bind.family;
                write!(f, " family={:?}", family)?;

                if let Some(bind_type) = BindType::from_repr(socket_bind.bind_type as u8) {
                    write!(f, " bind_type={:?}", bind_type)?;
                } else {
                    write!(f, " bind_type=unknown")?;
                }
            }
            Operation::SOCKET_CREATE => {
                let socket_create = unsafe { self.operation_details.socket_create };
                let family = socket_create.family;
                write!(f, " family={:?}", family)?;

                if let Some(sock_type) = sock_type::from_repr(socket_create.type_ as u32) {
                    write!(f, " type={:?}", sock_type)?;
                } else {
                    write!(f, " type=unknown")?;
                }

                if family == AddressFamily::AF_NETLINK {
                    let netlink_family = unsafe { socket_create.protocol.netlink_family };
                    write!(f, " protocol={:?}", netlink_family)?;
                }
            }
            Operation::SETSOCKOPT => {
                let setsockopt = unsafe { self.operation_details.setsockopt };
                let level = setsockopt.level;
                let raw = unsafe { setsockopt.optname.raw };
                write!(f, " level={}", level)?;

                let iptables = || IPTablesSockOpt::from_repr(raw).map(|o| format!("{o:?}"));
                let optname = match u32::from(level) {
                    SOL_SOCKET => SocketSockOpt::from_repr(raw).map(|o| format!("{o:?}")),
                    SOL_IPV6 => IPv6SockOpt::from_repr(raw)
                        .map(|o| format!("{o:?}"))
                        .or_else(iptables),
                    SOL_TCP => TCPSockOpt::from_repr(raw).map(|o| format!("{o:?}")),
                    _ => iptables(),
                };
                match optname {
                    Some(optname) => write!(f, " optname={}", optname)?,
                    None => write!(f, " optname={}", raw)?,
                }
            }
            Operation::NETLINK_SEND => {
                let netlink_send = unsafe { self.operation_details.netlink_send };
                let family = netlink_send.family;

                write!(f, " family={:?}", family)?;
                if family == NetlinkFamily::NETLINK_ROUTE {
                    if let Some(message_type) =
                        RtnetlinkMessageType::from_repr(netlink_send.message_type)
                    {
                        write!(f, " type={:?}", message_type)?;
                    } else {
                        write!(f, " type=unknown")?;
                    }
                }
            }
            Operation::PTRACE_DUMPABLE_EXPLOIT => {
                // No additional details to decode for this operation
            }
            Operation::FILE_IOCTL => {
                let file_ioctl = unsafe { self.operation_details.file_ioctl };
                write!(f, " cmd={:#010x}", file_ioctl.cmd)?;
            }
        }

        write!(
            f,
            " pid={} uid={} comm={}",
            self.pid,
            self.uid,
            std::str::from_utf8(&self.comm).unwrap_or("unknown"),
        )
    }
}
