//! Safe Linux syscall boundaries: packet capture and Unix peer credentials.
//! No promiscuity, ring or retained frames.
#![cfg(target_os = "linux")]
mod recover;

use recover::{Guard, Step};
use std::cell::Cell;
use std::ffi::CString;
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// Most bytes kept of one captured frame. With receive offload the kernel hands a capture socket
/// several segments of one connection joined into a single frame of up to 65,535 bytes of IP
/// (65,575 with an IPv6 header counted apart), plus the link header and up to two VLAN tags. A
/// shorter bound cuts those frames, and what is cut is content the sensor then reports as missed.
/// It bounds the read buffer only: a longer frame is copied up to this length and [`Capture::read`]
/// still returns its whole length, so the cut is visible to the caller.
pub const SNAPLEN: usize = 65_600;
/// Interface identity is re-checked at this interval, not per packet, to keep capture light.
const IDENTITY_INTERVAL: Duration = Duration::from_secs(1);
/// Capture totals since the socket was opened. They only rise.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    /// Frames the kernel matched to this socket.
    pub received: u64,
    /// Frames the kernel dropped, plus one for every gap (see [`Capture::gaps`]).
    pub dropped: u64,
}

/// Checked accumulation of reset-on-read unsigned kernel deltas. Overflow is a fault.
pub fn accumulate(total: Statistics, received: u32, dropped: u32) -> io::Result<Statistics> {
    Ok(Statistics {
        received: total.received.checked_add(u64::from(received)).ok_or_else(counter_fault)?,
        dropped: total.dropped.checked_add(u64::from(dropped)).ok_or_else(counter_fault)?,
    })
}
/// Add the gaps to the kernel's totals. Overflow is a fault.
fn with_gaps(kernel: Statistics, gaps: u64) -> io::Result<Statistics> {
    let dropped = kernel.dropped.checked_add(gaps).ok_or_else(counter_fault)?;
    Ok(Statistics { dropped, ..kernel })
}
fn counter_fault() -> io::Error { io::Error::other("capture_counter_fault") }
fn cv(result: i32) -> io::Result<i32> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}
#[derive(Debug)]
pub struct Capture {
    fd: OwnedFd,
    name: CString,
    index: u32,
    mac: [u8; 6],
    totals: Statistics,
    identity_checked: Cell<Instant>,
    guard: Guard,
}
impl Capture {
    /// Requires CAP_NET_RAW only. Bind to one Ethernet interface and install own-MAC/IP BPF.
    pub fn open(interface: &str) -> io::Result<Self> {
        Self::open_inner(interface, false)
    }
    /// Requires CAP_NET_RAW only. Like [`Capture::open`], additionally admitting ARP (`0x0806`),
    /// IPv4 broadcast (for DHCPv4 replies), and IPv6 multicast (`33:33:*`, for ICMPv6 Router
    /// Advertisements) while still dropping unrelated unicast traffic between other hosts.
    pub fn open_with_l2(interface: &str) -> io::Result<Self> {
        Self::open_inner(interface, true)
    }
    fn open_inner(interface: &str, include_l2: bool) -> io::Result<Self> {
        if interface.is_empty() || interface.len() >= libc::IFNAMSIZ {
            return Err(io::Error::other("capture_interface_identity"));
        }
        let name = CString::new(interface).map_err(|_| io::Error::other("capture_interface_identity"))?;
        // SAFETY: NUL-terminated name is valid for this synchronous call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 { return Err(io::Error::last_os_error()); }
        // SAFETY: socket takes only scalar arguments; protocol zero prevents admission before filter/bind.
        let raw = cv(unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) })?;
        // SAFETY: raw is a newly created, uniquely owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mac = identity(&fd, &name)?;
        let mut capture = Self { fd, name, index, mac, totals: Statistics::default(), identity_checked: Cell::new(Instant::now()), guard: Guard::default() };
        capture.enable_aux_and_timestamps()?;
        capture.filter(include_l2)?;
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: i32::try_from(index).map_err(|_| io::Error::other("capture_interface_identity"))?,
            ..NO_ADDRESS
        };
        // SAFETY: pointer and size describe a live initialized sockaddr_ll.
        cv(unsafe { libc::bind(capture.fd.as_raw_fd(), (&address as *const libc::sockaddr_ll).cast(), size_of::<libc::sockaddr_ll>() as _) })?;
        capture.check_identity()?;
        Ok(capture)
    }
    /// Effective kernel SO_RCVBUF accounting limit, in bytes (Linux includes overhead).
    pub fn receive_buffer_bytes(&self) -> io::Result<u32> {
        let mut value = 0i32;
        let mut len = size_of::<i32>() as libc::socklen_t;
        // SAFETY: pointer and size match the initialized integer output.
        cv(unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&mut value as *mut i32).cast(), &mut len) })?;
        if len as usize != size_of::<i32>() { return Err(io::Error::other("capture_buffer_fault")); }
        u32::try_from(value).map_err(|_| io::Error::other("capture_buffer_fault"))
    }
    pub fn mac(&self) -> [u8; 6] { self.mac }
    /// Times the socket reported an error it survived, such as its interface going down. How many
    /// frames each one lost is not known, so [`Capture::statistics`] counts each as one dropped.
    pub fn gaps(&self) -> u64 { self.guard.gaps() }
    pub fn statistics(&mut self) -> io::Result<Statistics> {
        let mut stats = libc::tpacket_stats { tp_packets: 0, tp_drops: 0 };
        let mut len = size_of::<libc::tpacket_stats>() as libc::socklen_t;
        // SAFETY: output pointer and length match the initialized statistics structure.
        cv(unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_STATISTICS, (&mut stats as *mut libc::tpacket_stats).cast(), &mut len) })?;
        if len as usize != size_of::<libc::tpacket_stats>() { return Err(counter_fault()); }
        self.totals = accumulate(self.totals, stats.tp_packets, stats.tp_drops)?;
        with_gaps(self.totals, self.guard.gaps())
    }
    /// One poll and at most one recv; None is idle, never EOF. Returns the frame's whole length,
    /// which exceeds `buffer.len()` when the frame was cut; only `buffer.len()` bytes are written.
    ///
    /// The interface going down is not an error: it is counted as a gap, and capture resumes when
    /// the interface is up again. An interface that is gone or changed is an error, and so is a
    /// socket that keeps failing.
    pub fn read(&self, buffer: &mut [u8], timeout_ms: u16) -> io::Result<Option<usize>> {
        self.read_with_timestamp(buffer, timeout_ms).map(|opt| opt.map(|(len, _)| len))
    }
    /// Like [`Capture::read`], also returning the kernel `SO_TIMESTAMPNS` frame timestamp
    /// (nanoseconds since Unix epoch) when supplied by the kernel. Hardware-offloaded 802.1Q /
    /// 802.1ad VLAN tags carried in `PACKET_AUXDATA` are re-inserted at Ethernet offset 12 so
    /// downstream decoders observe the real VLAN IDs without losing tagged frames.
    pub fn read_with_timestamp(&self, buffer: &mut [u8], timeout_ms: u16) -> io::Result<Option<(usize, Option<u64>)>> {
        if buffer.is_empty() || buffer.len() > SNAPLEN || timeout_ms > 1000 {
            return Err(io::Error::other("capture_read_bound"));
        }
        self.check_identity_due()?;
        let started = Instant::now();
        let wait = Duration::from_millis(u64::from(timeout_ms));
        let mut ts_ns = None;
        let step = attempt(&self.fd, buffer, timeout_ms, &mut ts_ns)?;
        let len = self.conclude(step, wait.saturating_sub(started.elapsed()))?;
        Ok(len.map(|n| (n, ts_ns)))
    }
    /// Turn a step into what `read` returns. A fault in a row with others pauses here, for no
    /// longer than `spare`, the part of the caller's wait that is left.
    fn conclude(&self, step: Step, spare: Duration) -> io::Result<Option<usize>> {
        let pause = self.guard.settle(step)?;
        if step.is_gap() {
            // The interface that went down may be gone for good. Do not wait for the next interval.
            self.recheck_identity()?;
        }
        if let Step::Frame { len, .. } = step {
            return Ok(Some(len));
        }
        let pause = pause.min(spare);
        if !pause.is_zero() { std::thread::sleep(pause); }
        Ok(None)
    }
    fn check_identity_due(&self) -> io::Result<()> {
        if self.identity_checked.get().elapsed() < IDENTITY_INTERVAL {
            return Ok(());
        }
        self.recheck_identity()
    }
    fn recheck_identity(&self) -> io::Result<()> {
        self.check_identity()?;
        self.identity_checked.set(Instant::now());
        Ok(())
    }
    fn check_identity(&self) -> io::Result<()> {
        // SAFETY: self.name is a valid NUL-terminated interface name.
        let index = unsafe { libc::if_nametoindex(self.name.as_ptr()) };
        if index == 0 { return Err(io::Error::last_os_error()); }
        if index != self.index || identity(&self.fd, &self.name)? != self.mac { return Err(io::Error::other("capture_interface_identity")); }
        // An interface that left and came back with the same name, index and MAC (a move to
        // another network namespace and back) looks the same, but the kernel detached this socket
        // from it for good: without this the capture would stay silent and look merely idle.
        if bound_index(&self.fd)? != i64::from(self.index) { return Err(io::Error::from_raw_os_error(libc::ENODEV)); }
        Ok(())
    }
    fn enable_aux_and_timestamps(&self) -> io::Result<()> {
        let on: libc::c_int = 1;
        // Request PACKET_AUXDATA so NIC hardware-stripped VLAN tags (TP_STATUS_VLAN_VALID) are
        // delivered via recvmsg control metadata and re-inserted into the Ethernet header.
        // SAFETY: scalar c_int pointer valid for synchronous setsockopt.
        cv(unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_AUXDATA,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        })?;
        // Best-effort kernel nanosecond timestamps (SO_TIMESTAMPNS) to avoid per-frame clock syscalls.
        // SAFETY: scalar c_int pointer valid for synchronous setsockopt.
        let _ = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPNS,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        Ok(())
    }
    fn filter(&mut self, include_l2: bool) -> io::Result<()> {
        let mut default_code;
        let mut l2_code;
        let slice: &mut [libc::sock_filter] = if include_l2 {
            l2_code = filter_program_with_l2(self.mac);
            &mut l2_code
        } else {
            default_code = filter_program(self.mac);
            &mut default_code
        };
        let program = libc::sock_fprog { len: slice.len() as u16, filter: slice.as_mut_ptr() };
        // SAFETY: program and its instruction array remain live; kernel copies them synchronously.
        cv(unsafe { libc::setsockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, (&program as *const libc::sock_fprog).cast(), size_of::<libc::sock_fprog>() as _) })?;
        Ok(())
    }
}

/// Re-insert a kernel-stripped 4-byte 802.1Q / 802.1ad VLAN tag at Ethernet offset 12,
/// shifting bytes `12..copied` right by 4 bytes (clamped to `buffer.len()`) and returning the
/// restored wire length (`wire_len + 4`).
fn reinsert_vlan_tag(buffer: &mut [u8], wire_len: usize, tpid: u16, tci: u16) -> usize {
    let copied = wire_len.min(buffer.len());
    if copied < 12 || buffer.len() < 16 {
        return wire_len;
    }
    let move_len = (copied - 12).min(buffer.len() - 16);
    buffer.copy_within(12..12 + move_len, 16);
    let tpid_b = tpid.to_be_bytes();
    let tci_b = tci.to_be_bytes();
    let tag = [tpid_b[0], tpid_b[1], tci_b[0], tci_b[1]];
    if let Some(slot) = buffer.get_mut(12..16) {
        slot.copy_from_slice(&tag);
    }
    wire_len.saturating_add(4)
}

/// Convert a kernel `timespec` to nanoseconds since the Unix epoch, refusing negative values.
fn timespec_to_ns(ts: libc::timespec) -> Option<u64> {
    let sec = u64::try_from(ts.tv_sec).ok()?;
    let nsec = u64::try_from(ts.tv_nsec).ok()?;
    if nsec >= 1_000_000_000 {
        return None;
    }
    sec.checked_mul(1_000_000_000)?.checked_add(nsec)
}

/// One poll, then at most one recvmsg. Reads `PACKET_AUXDATA` (to restore hardware-stripped VLAN
/// tags) and `SCM_TIMESTAMPNS` (kernel frame timestamp) in the same syscall.
fn attempt(fd: &OwnedFd, buffer: &mut [u8], timeout_ms: u16, ts_ns_out: &mut Option<u64>) -> io::Result<Step> {
    let mut poll = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one initialized pollfd is writable for the duration of poll.
    let ready = cv(unsafe { libc::poll(&mut poll, 1, i32::from(timeout_ms)) });
    recover::step(ready, poll.revents, || {
        let mut iov = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        // Aligned control buffer large enough for PACKET_AUXDATA + SCM_TIMESTAMPNS.
        let mut cmsg_buf = [0usize; 32];
        // SAFETY: zeroed msghdr is valid; fields populated below before recvmsg.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&cmsg_buf) as _;
        // SAFETY: iov points to writable exclusive buffer; cmsg_buf is live and aligned;
        // MSG_TRUNC returns the queued frame's whole length without kernel trimming.
        let count = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut wire_len = count as usize;
        let mut stripped_vlan: Option<(u16, u16)> = None;
        if msg.msg_controllen > 0 {
            // SAFETY: msg_control was populated by a successful recvmsg and stays immutable here.
            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            while !cmsg.is_null() {
                // SAFETY: cmsg pointer came from CMSG_FIRSTHDR/CMSG_NXTHDR within cmsg_buf.
                let hdr = unsafe { *cmsg };
                let data = unsafe { libc::CMSG_DATA(cmsg) };
                if hdr.cmsg_level == libc::SOL_PACKET && hdr.cmsg_type == libc::PACKET_AUXDATA {
                    let needed = unsafe { libc::CMSG_LEN(size_of::<libc::tpacket_auxdata>() as u32) } as usize;
                    if (hdr.cmsg_len as usize) >= needed {
                        // SAFETY: cmsg_len verified >= tpacket_auxdata; unaligned read avoids UB.
                        let aux = unsafe { std::ptr::read_unaligned(data.cast::<libc::tpacket_auxdata>()) };
                        if aux.tp_status & libc::TP_STATUS_VLAN_VALID != 0 {
                            let tpid = if aux.tp_status & libc::TP_STATUS_VLAN_TPID_VALID != 0 && aux.tp_vlan_tpid != 0 {
                                aux.tp_vlan_tpid
                            } else {
                                0x8100
                            };
                            stripped_vlan = Some((tpid, aux.tp_vlan_tci));
                        }
                    }
                } else if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_TIMESTAMPNS {
                    let needed = unsafe { libc::CMSG_LEN(size_of::<libc::timespec>() as u32) } as usize;
                    if (hdr.cmsg_len as usize) >= needed {
                        // SAFETY: cmsg_len verified >= timespec; unaligned read avoids UB.
                        let ts = unsafe { std::ptr::read_unaligned(data.cast::<libc::timespec>()) };
                        *ts_ns_out = timespec_to_ns(ts);
                    }
                }
                // SAFETY: advances within msg_control bounds.
                cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
            }
        }
        if let Some((tpid, tci)) = stripped_vlan {
            wire_len = reinsert_vlan_tag(buffer, wire_len, tpid, tci);
        }
        Ok(wire_len)
    })
}
const NO_ADDRESS: libc::sockaddr_ll = libc::sockaddr_ll {
    sll_family: 0, sll_protocol: 0, sll_ifindex: 0, sll_hatype: 0, sll_pkttype: 0, sll_halen: 0, sll_addr: [0; 8],
};
/// Interface index a packet socket is bound to: -1 once that interface was removed.
fn bound_index(fd: &OwnedFd) -> io::Result<i64> {
    let mut address = NO_ADDRESS;
    let mut len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: both output pointers are live and initialized; the kernel writes at most `len` bytes.
    cv(unsafe { libc::getsockname(fd.as_raw_fd(), (&mut address as *mut libc::sockaddr_ll).cast(), &mut len) })?;
    if i32::from(address.sll_family) != libc::AF_PACKET || (len as usize) < offset_of!(libc::sockaddr_ll, sll_hatype) {
        return Err(recover::socket_fault());
    }
    Ok(i64::from(address.sll_ifindex))
}
/// Classic BPF accept value meaning "keep the whole frame". The kernel trims a queued frame to
/// the filter's return value and `recv(MSG_TRUNC)` then reports the trimmed length, so a filter
/// that returned [`SNAPLEN`] would hide every frame longer than the read buffer (large receive
/// or send offload frames) as an uncut one. The copy into the caller's buffer is what is bounded.
const ACCEPT_WHOLE_FRAME: u32 = u32::MAX;
/// Classic BPF: destination MAC OR source MAC; IPv4/IPv6 untagged or with 1–2 VLAN tags
/// (802.1Q 0x8100, 802.1ad 0x88a8, QinQ 0x9100), including kernel hardware-offloaded VLANs
/// (re-inserted via `PACKET_AUXDATA`); whole frame kept.
fn filter_program(mac: [u8; 6]) -> [libc::sock_filter; 25] {
    let [a, b, c, d, e, f] = mac;
    let word = u32::from_be_bytes([a, b, c, d]);
    let half = u32::from(u16::from_be_bytes([e, f]));
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        // 0..=7: dst == mac OR src == mac (else jump to 24 DROP).
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 2, word),
        ins(0x28, 0, 0, 4),
        ins(0x15, 4, 0, half),
        ins(0x20, 0, 0, 6),
        ins(0x15, 0, 18, word),
        ins(0x28, 0, 0, 10),
        ins(0x15, 0, 16, half),
        // 8..=13: outer EtherType at offset 12 (IPv4/IPv6 -> 23 ACCEPT; VLAN tag -> 14; else 24 DROP).
        ins(0x28, 0, 0, 12),
        ins(0x15, 13, 0, 0x0800),
        ins(0x15, 12, 0, 0x86dd),
        ins(0x15, 2, 0, 0x8100),
        ins(0x15, 1, 0, 0x88a8),
        ins(0x15, 0, 10, 0x9100),
        // 14..=19: EtherType after 1st VLAN tag at offset 16 (IPv4/IPv6 -> 23 ACCEPT; 2nd VLAN -> 20; else 24 DROP).
        ins(0x28, 0, 0, 16),
        ins(0x15, 7, 0, 0x0800),
        ins(0x15, 6, 0, 0x86dd),
        ins(0x15, 2, 0, 0x8100),
        ins(0x15, 1, 0, 0x88a8),
        ins(0x15, 0, 4, 0x9100),
        // 20..=22: EtherType after 2nd VLAN tag at offset 20 (IPv4/IPv6 -> 23 ACCEPT; else 24 DROP).
        ins(0x28, 0, 0, 20),
        ins(0x15, 1, 0, 0x0800),
        ins(0x15, 0, 1, 0x86dd),
        // 23: ACCEPT whole frame; 24: DROP.
        ins(0x06, 0, 0, ACCEPT_WHOLE_FRAME),
        ins(0x06, 0, 0, 0),
    ]
}
/// Classic BPF (opt-in L2 mode): accepts everything [`filter_program`] accepts plus ARP (`0x0806`)
/// for any MAC, IPv4 broadcast (`dst == ff:ff:ff:ff:ff:ff`, e.g. DHCPv4 replies), and IPv6
/// multicast (`dst[0..2] == 0x3333`, e.g. ICMPv6 Router Advertisements), untagged or with 1–2
/// VLAN tags (802.1Q / 802.1ad / QinQ). Unrelated unicast traffic between other hosts is dropped.
fn filter_program_with_l2(mac: [u8; 6]) -> [libc::sock_filter; 28] {
    let [a, b, c, d, e, f] = mac;
    let word = u32::from_be_bytes([a, b, c, d]);
    let half = u32::from(u16::from_be_bytes([e, f]));
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        // 0..=8: unwrap 0, 1, or 2 VLAN tags so A holds the inner EtherType at instruction 9.
        ins(0x28, 0, 0, 12),
        ins(0x15, 2, 0, 0x8100),
        ins(0x15, 1, 0, 0x88a8),
        ins(0x15, 0, 5, 0x9100),
        ins(0x28, 0, 0, 16),
        ins(0x15, 2, 0, 0x8100),
        ins(0x15, 1, 0, 0x88a8),
        ins(0x15, 0, 1, 0x9100),
        ins(0x28, 0, 0, 20),
        // 9..=11: dispatch inner EtherType (ARP -> 26 ACCEPT; IPv4 -> 12; IPv6 -> 16; else 27 DROP).
        ins(0x15, 16, 0, 0x0806),
        ins(0x15, 1, 0, 0x0800),
        ins(0x15, 4, 15, 0x86dd),
        // 12..=15: IPv4 broadcast dst == ff:ff:ff:ff:ff:ff -> 26 ACCEPT; else 18 own-MAC check.
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 4, 0xffff_ffff),
        ins(0x28, 0, 0, 4),
        ins(0x15, 10, 2, 0xffff),
        // 16..=17: IPv6 multicast dst[0..2] == 0x3333 -> 26 ACCEPT; else 18 own-MAC check.
        ins(0x28, 0, 0, 0),
        ins(0x15, 8, 0, 0x3333),
        // 18..=25: own MAC (dst == mac OR src == mac) -> 26 ACCEPT; else 27 DROP.
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 2, word),
        ins(0x28, 0, 0, 4),
        ins(0x15, 4, 0, half),
        ins(0x20, 0, 0, 6),
        ins(0x15, 0, 3, word),
        ins(0x28, 0, 0, 10),
        ins(0x15, 0, 1, half),
        // 26: ACCEPT whole frame; 27: DROP.
        ins(0x06, 0, 0, ACCEPT_WHOLE_FRAME),
        ins(0x06, 0, 0, 0),
    ]
}
fn identity(fd: &OwnedFd, name: &CString) -> io::Result<[u8; 6]> {
    // SAFETY: zeroed ifreq is valid and ensures name termination and padding initialization.
    let mut request: libc::ifreq = unsafe { zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.as_bytes()) { *slot = *byte as libc::c_char; }
    // SAFETY: SIOCGIFHWADDR reads the initialized name and writes within this ifreq.
    cv(unsafe { libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFHWADDR, &mut request) })?;
    // SAFETY: successful SIOCGIFHWADDR initialized the hardware-address union member.
    let address = unsafe { request.ifr_ifru.ifru_hwaddr };
    if i32::from(address.sa_family) != libc::ARPHRD_ETHER as i32 { return Err(io::Error::other("capture_interface_identity")); }
    let mut mac = [0; 6];
    for (slot, byte) in mac.iter_mut().zip(address.sa_data.iter()) { *slot = *byte as u8; }
    Ok(mac)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_deltas_accumulate_without_wrapping() {
        let first = accumulate(Statistics::default(), u32::MAX, 3).unwrap();
        let second = accumulate(first, 9, 2).unwrap();
        assert_eq!(second.received, u64::from(u32::MAX) + 9);
        assert_eq!(second.dropped, 5);
        assert!(accumulate(Statistics { received: u64::MAX, dropped: 0 }, 1, 0).is_err());
    }

    // RFC 7042 documentation MACs: unicast 00-00-5E-00-53-xx, multicast 01-00-5E-90-10-xx.
    const OWN: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];
    const NEAR: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x02];
    const OTHER: [u8; 6] = [0x01, 0x00, 0x5e, 0x90, 0x10, 0x00];

    /// Runs the classic BPF subset the capture filter uses, as Linux does for a socket filter:
    /// an absolute load past the frame end drops it, and the return value is the accept length.
    fn run(program: &[libc::sock_filter], frame: &[u8], vlan_present: bool) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let ins = program[pc];
            pc += 1;
            match ins.code {
                0x20 if ins.k == (-4096i32 + 48) as u32 => acc = u32::from(vlan_present),
                0x20 | 0x28 => {
                    let at = ins.k as usize;
                    let width = if ins.code == 0x20 { 4 } else { 2 };
                    let Some(bytes) = frame.get(at..at + width) else { return 0 };
                    acc = bytes.iter().fold(0, |value, byte| value << 8 | u32::from(*byte));
                }
                0x15 => pc += usize::from(if acc == ins.k { ins.jt } else { ins.jf }),
                0x06 => return ins.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    fn frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, len: usize) -> Vec<u8> {
        let mut frame = Vec::with_capacity(len);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.resize(len.max(14), 0x45);
        frame
    }

    /// SY1: a frame longer than SNAPLEN must be kept whole, so recv(MSG_TRUNC) reports its real
    /// length and the caller sees the cut, instead of the kernel trimming it to SNAPLEN first.
    #[test]
    fn filter_keeps_a_frame_longer_than_the_read_buffer_whole() {
        let program = filter_program(OWN);
        for len in [SNAPLEN + 1, 131_086, 524_294] {
            for (dst, src) in [(OWN, OTHER), (OTHER, OWN)] {
                for ethertype in [0x0800, 0x86dd] {
                    let accepted = run(&program, &frame(dst, src, ethertype, len), false);
                    assert!(accepted as usize >= len, "len {len} accepted only {accepted}");
                }
            }
        }
    }

    fn vlan_frame(dst: [u8; 6], src: [u8; 6], tags: &[(u16, u16)], inner_ethertype: u16, len: usize) -> Vec<u8> {
        let mut frame = Vec::with_capacity(len);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        for &(tpid, tci) in tags {
            frame.extend_from_slice(&tpid.to_be_bytes());
            frame.extend_from_slice(&tci.to_be_bytes());
        }
        frame.extend_from_slice(&inner_ethertype.to_be_bytes());
        frame.resize(len.max(14 + tags.len() * 4), 0x45);
        frame
    }

    #[test]
    fn filter_admits_own_mac_ip_untagged_vlan_and_offloaded_and_drops_others() {
        let program = filter_program(OWN);
        let keep = |dst, src, ethertype, vlan| run(&program, &frame(dst, src, ethertype, 60), vlan) != 0;
        // Untagged IPv4/IPv6 and kernel-offloaded VLAN IPv4/IPv6 are admitted.
        assert!(keep(OWN, OTHER, 0x0800, false));
        assert!(keep(OTHER, OWN, 0x86dd, false));
        assert!(keep(OWN, OTHER, 0x0800, true));
        assert!(keep(OTHER, OWN, 0x86dd, true));
        // Non-own MAC and partial MAC prefix matches are dropped.
        assert!(!keep(OTHER, OTHER, 0x0800, false));
        assert!(!keep(NEAR, OTHER, 0x0800, false));
        assert!(!keep(OTHER, NEAR, 0x0800, false));
        assert!(!keep(NEAR, NEAR, 0x86dd, false));
        // Non-IP EtherTypes are dropped.
        assert!(!keep(OWN, OTHER, 0x0806, false));
        // Single-tagged VLAN (802.1Q, 802.1ad, QinQ 0x9100) carrying IPv4/IPv6 is admitted.
        for tpid in [0x8100u16, 0x88a8, 0x9100] {
            for inner in [0x0800u16, 0x86dd] {
                let f = vlan_frame(OWN, OTHER, &[(tpid, 20)], inner, 64);
                assert_eq!(run(&program, &f, false), ACCEPT_WHOLE_FRAME, "1-tag {tpid:#x}->{inner:#x}");
                let f_other = vlan_frame(OTHER, OTHER, &[(tpid, 20)], inner, 64);
                assert_eq!(run(&program, &f_other, false), 0);
            }
            // Non-IP inside VLAN (ARP) is dropped.
            let arp_vlan = vlan_frame(OWN, OTHER, &[(tpid, 20)], 0x0806, 64);
            assert_eq!(run(&program, &arp_vlan, false), 0);
        }
        // Double-tagged QinQ (802.1ad + 802.1Q) carrying IPv4/IPv6 is admitted.
        let qinq_v4 = vlan_frame(OTHER, OWN, &[(0x88a8, 100), (0x8100, 20)], 0x0800, 68);
        assert_eq!(run(&program, &qinq_v4, false), ACCEPT_WHOLE_FRAME);
        let qinq_v6 = vlan_frame(OWN, OTHER, &[(0x9100, 100), (0x8100, 20)], 0x86dd, 68);
        assert_eq!(run(&program, &qinq_v6, false), ACCEPT_WHOLE_FRAME);
        // Three stacked VLAN tags or non-IP inside QinQ are dropped.
        let triple = vlan_frame(OWN, OTHER, &[(0x88a8, 1), (0x8100, 2), (0x8100, 3)], 0x0800, 72);
        assert_eq!(run(&program, &triple, false), 0);
        let qinq_arp = vlan_frame(OWN, OTHER, &[(0x88a8, 1), (0x8100, 2)], 0x0806, 68);
        assert_eq!(run(&program, &qinq_arp, false), 0);
        // Too short to hold EtherType(s): out-of-range load drops it.
        assert_eq!(run(&program, &OWN, false), 0);
        assert_eq!(run(&program, &vlan_frame(OWN, OTHER, &[(0x8100, 10)], 0x0800, 18)[..17], false), 0);
    }

    #[test]
    fn filter_with_l2_admits_arp_dhcp_broadcast_and_ipv6_ra_while_dropping_unrelated_unicast() {
        let program = filter_program_with_l2(OWN);
        const BCAST: [u8; 6] = [0xff; 6];
        const RA_MCAST: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        let keep = |dst, src, ethertype| run(&program, &frame(dst, src, ethertype, 60), false) == ACCEPT_WHOLE_FRAME;

        // Own-MAC IPv4/IPv6 stays admitted.
        assert!(keep(OWN, NEAR, 0x0800));
        assert!(keep(NEAR, OWN, 0x86dd));
        // ARP admitted untagged, 1-VLAN, and QinQ, regardless of MAC.
        assert!(keep(BCAST, NEAR, 0x0806));
        assert!(keep(NEAR, OTHER, 0x0806));
        assert_eq!(run(&program, &vlan_frame(BCAST, NEAR, &[(0x8100, 20)], 0x0806, 64), false), ACCEPT_WHOLE_FRAME);
        assert_eq!(
            run(&program, &vlan_frame(NEAR, OTHER, &[(0x88a8, 100), (0x8100, 20)], 0x0806, 68), false),
            ACCEPT_WHOLE_FRAME
        );
        // Broadcast IPv4 (DHCPv4 OFFER/ACK) and multicast 33:33:* IPv6 (ICMPv6 RA) admitted.
        assert!(keep(BCAST, NEAR, 0x0800));
        assert_eq!(run(&program, &vlan_frame(BCAST, NEAR, &[(0x8100, 10)], 0x0800, 64), false), ACCEPT_WHOLE_FRAME);
        assert!(keep(RA_MCAST, NEAR, 0x86dd));
        assert_eq!(run(&program, &vlan_frame(RA_MCAST, NEAR, &[(0x8100, 10)], 0x86dd, 64), false), ACCEPT_WHOLE_FRAME);
        // Unrelated unicast traffic, non-broadcast IPv4 multicast from other hosts, non-IP/ARP EtherTypes, and 3-tag frames dropped.
        assert!(!keep(NEAR, OTHER, 0x0800));
        assert!(!keep(NEAR, OTHER, 0x86dd));
        assert!(!keep(OTHER, NEAR, 0x0800));
        assert!(!keep(BCAST, NEAR, 0x86dd));
        assert!(!keep(OWN, NEAR, 0x88cc));
        assert!(!keep(BCAST, NEAR, 0x88cc));
        let triple = vlan_frame(OWN, NEAR, &[(0x88a8, 1), (0x8100, 2), (0x8100, 3)], 0x0800, 72);
        assert_eq!(run(&program, &triple, false), 0);
        // Short frame dropped.
        assert_eq!(run(&program, &[0xff; 10], false), 0);
    }

    #[test]
    fn reinsert_vlan_tag_restores_offloaded_header_and_bounds_truncation() {
        let mut buf = vec![0u8; 64];
        let raw = frame(OWN, OTHER, 0x0800, 40);
        buf[..40].copy_from_slice(&raw);
        let new_wire = reinsert_vlan_tag(&mut buf, 40, 0x8100, 0x0014);
        assert_eq!(new_wire, 44);
        assert_eq!(&buf[0..6], &OWN);
        assert_eq!(&buf[6..12], &OTHER);
        assert_eq!(&buf[12..16], &[0x81, 0x00, 0x00, 0x14]);
        assert_eq!(&buf[16..18], &[0x08, 0x00]);
        assert_eq!(&buf[18..44], &raw[14..40]);

        // Truncation near buffer end never overflows and reports real wire length + 4.
        let mut full = vec![0xaa; 32];
        full[0..6].copy_from_slice(&OWN);
        full[6..12].copy_from_slice(&OTHER);
        full[12..14].copy_from_slice(&0x86dd_u16.to_be_bytes());
        assert_eq!(reinsert_vlan_tag(&mut full, 100, 0x88a8, 0x0064), 104);
        assert_eq!(&full[12..16], &[0x88, 0xa8, 0x00, 0x64]);
        assert_eq!(&full[16..18], &[0x86, 0xdd]);
    }

    #[test]
    fn timespec_conversion_rejects_negative_or_invalid_nsec() {
        assert_eq!(timespec_to_ns(libc::timespec { tv_sec: 1_700_000_000, tv_nsec: 123_456_789 }), Some(1_700_000_000_123_456_789));
        assert_eq!(timespec_to_ns(libc::timespec { tv_sec: -1, tv_nsec: 0 }), None);
        assert_eq!(timespec_to_ns(libc::timespec { tv_sec: 10, tv_nsec: 1_000_000_000 }), None);
    }
}

/// Credentials supplied by Linux for the connected Unix peer, never wire input.
/// IDs are expressed in the caller's user namespace. An unmapped UID must not
/// be treated as a configured service identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Read SO_PEERCRED on a connected Unix stream. The borrowed stream keeps its
/// descriptor live for the entire syscall; no raw descriptor is accepted.
pub fn unix_peer_credentials(stream: &std::os::unix::net::UnixStream) -> io::Result<PeerCredentials> {
    // SAFETY: zero is valid for all ucred fields, including padding.
    let mut credentials: libc::ucred = unsafe { zeroed() };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both output pointers are live, initialized and correctly sized.
    // getsockopt synchronously writes at most the supplied buffer length.
    cv(unsafe {
        libc::getsockopt(
            stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(), &mut length,
        )
    })?;
    if length as usize != size_of::<libc::ucred>() || credentials.pid <= 0 {
        return Err(io::Error::other("unix_peer_credentials_invalid"));
    }
    Ok(PeerCredentials { pid: credentials.pid as u32, uid: credentials.uid, gid: credentials.gid })
}

/// [`Capture::read`] over Unix sockets and pipes. They are real descriptors with real errors, and
/// need no privilege and no network. None can report ENETDOWN: `recover` scripts that instead.
#[cfg(test)]
mod read_tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    /// A capture over `fd`. Its identity check is an hour away, so it never asks for an interface.
    fn capture(fd: impl Into<OwnedFd>) -> Capture {
        let fd = fd.into();
        Capture {
            fd,
            name: CString::new("test0").unwrap(),
            index: 1,
            mac: [0; 6],
            totals: Statistics::default(),
            identity_checked: Cell::new(Instant::now() + Duration::from_secs(3600)),
            guard: Guard::default(),
        }
    }

    #[test]
    fn frames_are_read_one_at_a_time_and_silence_is_idle() {
        let (sensor, wire) = UnixDatagram::pair().unwrap();
        let capture = capture(sensor);
        let mut buffer = [0u8; 64];
        assert_eq!(capture.read(&mut buffer, 0).unwrap(), None);
        wire.send(&[7; 20]).unwrap();
        wire.send(&[8; 30]).unwrap();
        assert_eq!(capture.read(&mut buffer, 1000).unwrap(), Some(20));
        assert_eq!(buffer[..20], [7; 20]);
        assert_eq!(buffer[20..], [0; 44]);
        assert_eq!(capture.read(&mut buffer, 1000).unwrap(), Some(30));
        assert_eq!(capture.read(&mut buffer, 0).unwrap(), None);
        assert_eq!(capture.gaps(), 0);
    }

    #[test]
    fn a_cut_frame_reports_its_whole_length_and_stays_inside_the_buffer() {
        let (sensor, wire) = UnixDatagram::pair().unwrap();
        let capture = capture(sensor);
        let mut memory = [0xee_u8; 32];
        wire.send(&[7; 2000]).unwrap();
        wire.send(&[9; 5]).unwrap();
        assert_eq!(capture.read(&mut memory[8..24], 1000).unwrap(), Some(2000));
        assert_eq!(memory[..8], [0xee; 8]);
        assert_eq!(memory[8..24], [7; 16]);
        assert_eq!(memory[24..], [0xee; 8]);
        // The rest of the cut frame is gone, not the start of the next one.
        assert_eq!(capture.read(&mut memory[8..24], 1000).unwrap(), Some(5));
        assert_eq!(memory[8..13], [9; 5]);
        // Exactly as long as the buffer is not cut.
        wire.send(&[1; 16]).unwrap();
        assert_eq!(capture.read(&mut memory[8..24], 1000).unwrap(), Some(16));
    }

    #[test]
    fn a_read_outside_its_bounds_is_refused_before_the_socket_is_touched() {
        let (sensor, wire) = UnixDatagram::pair().unwrap();
        let capture = capture(sensor);
        wire.send(&[7; 20]).unwrap();
        for (len, timeout_ms) in [(0, 0), (SNAPLEN + 1, 0), (64, 1001), (64, u16::MAX)] {
            let error = capture.read(&mut vec![0; len], timeout_ms).unwrap_err();
            assert_eq!(error.to_string(), "capture_read_bound");
        }
        assert_eq!(capture.read(&mut vec![0; SNAPLEN], 1000).unwrap(), Some(20));
    }

    /// Closing a peer that has unread data leaves ECONNRESET pending, with POLLERR and POLLHUP.
    #[test]
    fn a_shut_socket_is_a_fault_every_time_it_is_read() {
        let (mut sensor, wire) = UnixStream::pair().unwrap();
        sensor.write_all(b"unread").unwrap();
        drop(wire);
        let capture = capture(sensor);
        for _ in 0..3 {
            let error = capture.read(&mut [0; 64], 1000).unwrap_err();
            assert_eq!(error.to_string(), "capture_socket_fault");
        }
        assert_eq!(capture.gaps(), 0);
    }

    /// A pipe whose reader has gone polls as POLLERR alone. It is not a socket, so the read that
    /// asks why gets ENOTSOCK.
    #[test]
    fn an_error_that_is_not_a_flap_is_a_fault() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let capture = capture(writer);
        let error = capture.read(&mut [0; 64], 1000).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTSOCK));
        assert_eq!(capture.gaps(), 0);
    }

    #[test]
    fn a_socket_not_bound_to_an_interface_is_not_taken_for_one() {
        let (sensor, _wire) = UnixDatagram::pair().unwrap();
        let error = bound_index(&sensor.into()).unwrap_err();
        assert_eq!(error.to_string(), "capture_socket_fault");
        // And an interface that is not there is an error, not an identity that matches.
        let (sensor, _wire) = UnixDatagram::pair().unwrap();
        let mut capture = capture(sensor);
        capture.name = CString::new("sg-no-such-if").unwrap();
        assert_eq!(capture.check_identity().unwrap_err().raw_os_error(), Some(libc::ENODEV));
    }

    /// A flap is how a removed interface first shows. It is checked for at once, although the last
    /// check here is recent, and the gap is on record when the capture ends.
    #[test]
    fn an_interface_that_went_down_and_is_gone_ends_the_capture() {
        let (sensor, _wire) = UnixDatagram::pair().unwrap();
        let mut capture = capture(sensor);
        capture.name = CString::new("sg-no-such-if").unwrap();
        for step in [Step::Idle, Step::Interrupted, Step::Spurious] {
            assert_eq!(capture.conclude(step, Duration::ZERO).unwrap(), None);
        }
        assert_eq!(capture.conclude(Step::Frame { len: 60, gap: false }, Duration::ZERO).unwrap(), Some(60));
        assert_eq!(capture.gaps(), 0);
        for step in [Step::Gap, Step::Frame { len: 60, gap: true }] {
            let error = capture.conclude(step, Duration::ZERO).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::ENODEV), "{step:?}");
        }
        assert_eq!(capture.gaps(), 2);
    }

    #[test]
    fn a_socket_that_is_never_readable_after_all_ends_the_capture() {
        let (sensor, _wire) = UnixDatagram::pair().unwrap();
        let capture = capture(sensor);
        for _ in 1..recover::STREAK_LIMIT {
            assert_eq!(capture.conclude(Step::Spurious, Duration::ZERO).unwrap(), None);
        }
        let error = capture.conclude(Step::Spurious, Duration::ZERO).unwrap_err();
        assert_eq!(error.to_string(), "capture_socket_fault");
    }

    /// What the sensor sees of a flap: the drop count rises, and never falls back.
    #[test]
    fn a_gap_is_reported_as_loss() {
        let (sensor, _wire) = UnixDatagram::pair().unwrap();
        let capture = capture(sensor);
        let kernel = Statistics { received: 10, dropped: 2 };
        assert_eq!(with_gaps(kernel, capture.gaps()).unwrap(), kernel);
        capture.guard.settle(Step::Gap).unwrap();
        capture.guard.settle(Step::Idle).unwrap();
        assert_eq!(with_gaps(kernel, capture.gaps()).unwrap(), Statistics { received: 10, dropped: 3 });
        let full = Statistics { received: 10, dropped: u64::MAX };
        assert_eq!(with_gaps(full, 0).unwrap(), full);
        assert!(with_gaps(full, 1).is_err());
    }
}

#[cfg(test)]
mod peer_tests {
    #[test]
    fn unix_peer_credentials_are_kernel_supplied() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        for stream in [&a, &b] {
            let peer = super::unix_peer_credentials(stream).unwrap();
            assert_eq!(peer.pid, std::process::id());
            // SAFETY: getuid/getgid take no arguments and have no preconditions.
            assert_eq!(peer.uid, unsafe { libc::getuid() });
            assert_eq!(peer.gid, unsafe { libc::getgid() });
        }
    }
}

/// Disable ptrace/core-dump access before executor input or secret handling.
pub fn make_non_dumpable() -> io::Result<()> {
    // prctl is variadic and reads unsigned longs: a plain 0 is an int, half of one.
    const ZERO: libc::c_ulong = 0;
    // SAFETY: PR_SET_DUMPABLE takes the integer zero and no pointers.
    cv(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, ZERO, ZERO, ZERO, ZERO) })?;
    Ok(())
}
