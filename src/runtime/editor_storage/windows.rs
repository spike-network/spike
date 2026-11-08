//! Windows identity and owner-only access for editor storage directories.
//!
//! Directories are opened without following reparse points and keep delete
//! sharing, so cleanup can remove a tree whose handles are still held; their
//! identity is the volume serial number plus the file index. Private
//! directories are created with a protected DACL for the current user and
//! SYSTEM. Verification also accepts Administrators, which, like root on
//! Unix, can take over any directory anyway.

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetTokenInformation,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, TOKEN_INFORMATION_CLASS,
    TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    GetFileInformationByHandle,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `winnt.h` ACE types, kept local instead of pulling in `SystemServices`.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// Open a plain directory itself, never the target of a reparse point.
pub(in crate::runtime) fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let attributes = information(&file)?.dwFileAttributes;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || attributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(io::Error::other("Not a plain directory"));
    }
    Ok(file)
}

pub(in crate::runtime) fn same_directory(
    first: &impl AsRawHandle,
    second: &impl AsRawHandle,
) -> io::Result<bool> {
    let (first, second) = (information(first)?, information(second)?);
    Ok(first.dwVolumeSerialNumber == second.dwVolumeSerialNumber
        && first.nFileIndexHigh == second.nFileIndexHigh
        && first.nFileIndexLow == second.nFileIndexLow)
}

/// Create `path` with a protected DACL, so it never inherits broader access
/// from its parent.
pub(in crate::runtime) fn create_private_directory(path: &Path) -> io::Result<()> {
    let user = token_information(TokenUser)?;
    // SAFETY: a successful `TokenUser` query starts with a `TOKEN_USER`
    // whose SID points into the same buffer.
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = std::ptr::null_mut();
    // SAFETY: `sid` is valid while `user` lives; the string is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let text = LocalAllocation(text.cast());
    // SAFETY: `ConvertSidToStringSidW` returns a terminated UTF-16 string.
    let sid = unsafe {
        let start = text.0.cast::<u16>();
        let length = (0..).take_while(|&index| *start.add(index) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(start, length))
    };
    let sddl = format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)")
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `sddl` is terminated; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let path = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    // SAFETY: the path is terminated and the descriptor outlives the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Owned by this process's user (or its default owner, Administrators when
/// elevated), and every allow entry is for that user, SYSTEM or
/// Administrators. Entry kinds this does not interpret are rejected.
pub(in crate::runtime) fn is_private(object: &impl AsRawHandle) -> io::Result<bool> {
    let access = access(object)?;
    Ok(access.owned && !access.foreign_read && !access.foreign_write)
}

/// What an object's owner and DACL grant beyond this process's user.
pub(in crate::runtime) struct Access {
    /// Owned by this process's user or its default owner.
    pub(in crate::runtime) owned: bool,
    /// Another principal may read it.
    pub(in crate::runtime) foreign_read: bool,
    /// Another principal may modify, delete or re-permission it; also set for
    /// entry kinds this does not interpret.
    pub(in crate::runtime) foreign_write: bool,
}

/// Rights that change an object, its children, its security or its owner.
const WRITE_RIGHTS: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010 // FILE_WRITE_EA
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Reads the owner and DACL of a handle opened with `READ_CONTROL`. Deny
/// entries are ignored, so the result never understates foreign access.
pub(in crate::runtime) fn access(object: &impl AsRawHandle) -> io::Result<Access> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the handle was opened with `READ_CONTROL`; the owner and DACL
    // point into the descriptor freed when `_descriptor` drops.
    let status = unsafe {
        GetSecurityInfo(
            object.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = LocalAllocation(descriptor);
    let user = token_information(TokenUser)?;
    let default_owner = token_information(TokenOwner)?;
    let mut access = Access {
        owned: false,
        foreign_read: false,
        foreign_write: false,
    };
    // SAFETY: successful token queries start with the requested structure,
    // whose SIDs point into the same buffers; `owner` and the ACE SIDs live
    // in the descriptor. `GetAce` indices are bounded by `AceCount`.
    unsafe {
        let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let default_owner = (*default_owner.as_ptr().cast::<TOKEN_OWNER>()).Owner;
        access.owned =
            !owner.is_null() && (EqualSid(owner, user) != 0 || EqualSid(owner, default_owner) != 0);
        // A null DACL grants everyone full access.
        if dacl.is_null() {
            access.foreign_read = true;
            access.foreign_write = true;
            return Ok(access);
        }
        let mut size = ACL_SIZE_INFORMATION::default();
        if GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        for index in 0..size.AceCount {
            let mut ace: *mut c_void = std::ptr::null_mut();
            if GetAce(dacl, index, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            match (*ace.cast::<ACE_HEADER>()).AceType {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
                    let sid: PSID = (&raw mut (*entry).SidStart).cast();
                    if EqualSid(sid, user) == 0
                        && IsWellKnownSid(sid, WinLocalSystemSid) == 0
                        && IsWellKnownSid(sid, WinBuiltinAdministratorsSid) == 0
                    {
                        if (*entry).Mask & WRITE_RIGHTS != 0 {
                            access.foreign_write = true;
                        } else {
                            access.foreign_read = true;
                        }
                    }
                }
                _ => access.foreign_write = true,
            }
        }
    }
    Ok(access)
}

pub(in crate::runtime) fn information(
    file: &impl AsRawHandle,
) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for the duration of the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
}

/// One query of the process token, in an 8-byte aligned buffer.
fn token_information(class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the pseudo handle needs no closing; the token handle is owned
    // by `OwnedHandle` below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` was just opened and is owned only here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut length = 0;
    // SAFETY: a null buffer with zero length only reports the needed size.
    let sized = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::null_mut(),
            0,
            &mut length,
        )
    };
    let error = io::Error::last_os_error();
    if sized != 0 || length == 0 {
        return Err(io::Error::other("Process token query reported no size"));
    }
    if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(error);
    }
    let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `length` bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

/// Memory returned by an API that documents `LocalFree` for release.
struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the API that produced it, freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}
