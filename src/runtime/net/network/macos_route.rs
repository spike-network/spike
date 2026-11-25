//! Raw macOS routing-table access shared by path monitoring and peer-host capture.

pub(crate) fn macos_route_sockaddr(message: &[u8], addrs: i32, wanted: usize) -> Option<&[u8]> {
    let mut offset = std::mem::size_of::<libc::rt_msghdr>();
    for index in 0..libc::RTAX_MAX as usize {
        if addrs & (1_i32 << index) == 0 {
            continue;
        }
        let declared = usize::from(*message.get(offset)?);
        let occupied = macos_sockaddr_aligned_len(declared);
        let end = offset.checked_add(occupied)?;
        let sockaddr = message.get(offset..end)?;
        if index == wanted {
            return Some(sockaddr);
        }
        offset = end;
    }
    None
}

pub(crate) fn macos_sockaddr_aligned_len(length: usize) -> usize {
    let alignment = std::mem::size_of::<libc::c_long>();
    if length == 0 {
        alignment
    } else {
        length.saturating_add(alignment - 1) & !(alignment - 1)
    }
}

pub(crate) fn macos_route_dump() -> std::io::Result<Vec<u8>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_UNSPEC,
        libc::NET_RT_DUMP,
        0,
    ];
    for _ in 0..3 {
        let mut length = 0usize;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut dump = vec![0_u8; length.saturating_add(4096)];
        let mut received = dump.len();
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                dump.as_mut_ptr().cast(),
                &mut received,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            dump.truncate(received);
            return Ok(dump);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::OutOfMemory,
        "macOS route table changed while capturing a fingerprint",
    ))
}
