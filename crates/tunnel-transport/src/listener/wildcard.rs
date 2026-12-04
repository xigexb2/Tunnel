//! Windows 可让具体地址绑定覆盖普通通配套接字，须核对本机监听表。

use std::{
    cell::RefCell,
    collections::HashSet,
    io,
    mem::{align_of, offset_of, size_of},
    net::SocketAddr,
    slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper as ip,
};

#[derive(Default)]
pub(super) struct Wildcards {
    tcp4: RefCell<Option<HashSet<u16>>>,
    tcp6: RefCell<Option<HashSet<u16>>>,
    udp4: RefCell<Option<HashSet<u16>>>,
    udp6: RefCell<Option<HashSet<u16>>>,
}

impl Wildcards {
    pub(super) fn check(&self, address: SocketAddr, tcp: bool) -> io::Result<()> {
        if address.ip().is_unspecified() || address.port() == 0 {
            return Ok(());
        }
        let (ports, read) = match (tcp, address.is_ipv4()) {
            (true, true) => (&self.tcp4, tcp4 as fn() -> _),
            (true, false) => (&self.tcp6, tcp6 as fn() -> _),
            (false, true) => (&self.udp4, udp4 as fn() -> _),
            (false, false) => (&self.udp6, udp6 as fn() -> _),
        };
        let mut ports = ports.borrow_mut();
        if ports.is_none() {
            *ports = Some(read()?);
        }
        if ports
            .as_ref()
            .is_some_and(|ports| ports.contains(&address.port()))
        {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        Ok(())
    }
}

fn tcp4() -> io::Result<HashSet<u16>> {
    read_wildcards(
        ip::GetTcpTable,
        offset_of!(ip::MIB_TCPTABLE, table),
        |row: &ip::MIB_TCPROW_LH| {
            // 安全性：IP Helper 将监听状态写入联合体的首个 32 位整数。
            let state = unsafe { row.Anonymous.dwState };
            (row.dwLocalAddr == 0 && state == ip::MIB_TCP_STATE_LISTEN as u32)
                .then_some(row.dwLocalPort)
        },
    )
}

fn tcp6() -> io::Result<HashSet<u16>> {
    read_wildcards(
        ip::GetTcp6Table,
        offset_of!(ip::MIB_TCP6TABLE, table),
        |row: &ip::MIB_TCP6ROW| {
            // 安全性：地址联合体已初始化，按其 16 字节表示判断通配地址。
            let wildcard = unsafe { row.LocalAddr.u.Byte } == [0; 16];
            (wildcard && row.State == ip::MIB_TCP_STATE_LISTEN).then_some(row.dwLocalPort)
        },
    )
}

fn udp4() -> io::Result<HashSet<u16>> {
    read_wildcards(
        ip::GetUdpTable,
        offset_of!(ip::MIB_UDPTABLE, table),
        |row: &ip::MIB_UDPROW| (row.dwLocalAddr == 0).then_some(row.dwLocalPort),
    )
}

fn udp6() -> io::Result<HashSet<u16>> {
    read_wildcards(
        ip::GetUdp6Table,
        offset_of!(ip::MIB_UDP6TABLE, table),
        |row: &ip::MIB_UDP6ROW| {
            // 安全性：地址联合体已初始化，按其 16 字节表示判断通配地址。
            let wildcard = unsafe { row.dwLocalAddr.u.Byte } == [0; 16];
            wildcard.then_some(row.dwLocalPort)
        },
    )
}

fn read_wildcards<Table, Row>(
    reader: unsafe extern "system" fn(*mut Table, *mut u32, i32) -> u32,
    row_offset: usize,
    port: impl Fn(&Row) -> Option<u32>,
) -> io::Result<HashSet<u16>> {
    const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;
    assert!(
        align_of::<Table>() <= align_of::<u32>()
            && align_of::<Row>() <= align_of::<u32>()
            && row_offset >= size_of::<u32>()
            && row_offset.is_multiple_of(align_of::<Row>())
    );
    let mut capacity = 0u32;
    // 安全性：IP Helper 接受空表指针用于返回所需缓冲区长度。
    let mut status = unsafe { reader(std::ptr::null_mut(), &mut capacity, 0) };
    for _ in 0..3 {
        if status != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        let bytes = capacity as usize;
        if !(row_offset..=MAX_TABLE_BYTES).contains(&bytes) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut storage = vec![0u32; bytes.div_ceil(size_of::<u32>())];
        // 安全性：缓冲区满足四字节对齐，且初始化空间不少于传入的容量。
        status = unsafe { reader(storage.as_mut_ptr().cast(), &mut capacity, 0) };
        if status == NO_ERROR {
            let rows = storage[0] as usize;
            if rows > (bytes - row_offset) / size_of::<Row>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // 安全性：调用成功后，表头给出的行数已校验，表偏移与结构体布局一致。
            let rows = unsafe {
                let start = storage.as_ptr().cast::<u8>().add(row_offset).cast::<Row>();
                slice::from_raw_parts(start, rows)
            };
            return Ok(rows
                .iter()
                .filter_map(port)
                .map(|port| u16::from_be(port as u16))
                .collect());
        }
    }
    if status == NO_ERROR {
        return Ok(HashSet::new());
    }
    Err(io::Error::from_raw_os_error(status as i32))
}
