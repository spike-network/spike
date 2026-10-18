//! Reads install file security for [`crate::layout`].

use crate::layout::{Entry, REPLACE_RIGHTS, WRITE_RIGHTS, unprivileged_access};
use anyhow::{Context, Result, bail};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::MetadataExt as _;
use std::path::Path;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, OWNER_SECURITY_INFORMATION, PSID,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

/// Fails unless `directory` and every entry in it can only be changed by
/// SYSTEM, Administrators or TrustedInstaller. Every entry counts, not only
/// the installed files: Windows searches the application directory for DLLs
/// before System32, so a file planted before the directory was protected
/// would load into the service. Every directory above it must also keep
/// others from moving or replacing it, and none of them may be a junction or
/// link, whose target could be redirected. The installer checks before
/// registering the service; the application may check first to explain the
/// requirement without asking for elevation.
pub fn check(directory: &Path) -> Result<()> {
    anyhow::ensure!(
        directory.is_absolute(),
        "{} is not an absolute path",
        directory.display()
    );
    for path in directory.ancestors() {
        let metadata =
            std::fs::symlink_metadata(path).with_context(|| format!("read {}", path.display()))?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!(
                "{} is a link or junction; install Spike in a directory reached without one, \
                 such as Program Files",
                path.display()
            );
        }
    }
    for path in directory.ancestors().skip(1) {
        let (owner, dacl) =
            security(path).with_context(|| format!("read the security of {}", path.display()))?;
        if let Some(reason) = unprivileged_access(&owner, dacl.as_deref(), REPLACE_RIGHTS) {
            bail!(
                "{} lets other users replace its contents ({reason}); install Spike in a \
                 directory only administrators can change, such as Program Files",
                path.display()
            );
        }
    }
    let mut paths = vec![directory.to_path_buf()];
    for entry in
        std::fs::read_dir(directory).with_context(|| format!("list {}", directory.display()))?
    {
        paths.push(entry?.path());
    }
    for path in paths {
        let (owner, dacl) =
            security(&path).with_context(|| format!("read the security of {}", path.display()))?;
        if let Some(reason) = unprivileged_access(&owner, dacl.as_deref(), WRITE_RIGHTS) {
            bail!(
                "{} is not protected from other users ({reason}); install Spike in a directory \
                 only administrators can change, such as Program Files",
                path.display()
            );
        }
    }
    Ok(())
}

/// The owner and DACL of a file or directory, following reparse points to
/// the object the service would actually load. Entries inside the install
/// directory may still be links; their targets are what gets checked.
fn security(path: &Path) -> Result<(String, Option<Vec<Entry>>)> {
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: `name` is terminated; the owner and DACL point into the
    // descriptor freed when `_descriptor` drops.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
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
        return Err(std::io::Error::from_raw_os_error(status as i32).into());
    }
    let _descriptor = LocalAllocation(descriptor);
    let owner = sid_string(owner)?;
    if dacl.is_null() {
        return Ok((owner, None));
    }
    let mut size = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` lives in the descriptor; the output is sized for the
    // requested class.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut entries = Vec::with_capacity(size.AceCount as usize);
    for index in 0..size.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: the index is bounded by `AceCount`.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: every ACE starts with a header. Only allow and deny
        // entries, which share the `ACCESS_ALLOWED_ACE` layout, are read
        // further; other kinds are rejected by type alone.
        let entry = unsafe {
            let header = *ace.cast::<ACE_HEADER>();
            let mut entry = Entry {
                kind: header.AceType,
                flags: header.AceFlags,
                sid: String::new(),
                mask: 0,
            };
            if matches!(
                header.AceType,
                crate::layout::ACCESS_ALLOWED_ACE_TYPE | crate::layout::ACCESS_DENIED_ACE_TYPE
            ) {
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                entry.mask = (*ace).Mask;
                entry.sid = sid_string((&raw mut (*ace).SidStart).cast())?;
            }
            entry
        };
        entries.push(entry);
    }
    Ok((owner, Some(entries)))
}

fn sid_string(sid: PSID) -> Result<String> {
    anyhow::ensure!(!sid.is_null(), "the object has no owner");
    let mut text = std::ptr::null_mut();
    // SAFETY: `sid` is valid for the call; the string is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let text = LocalAllocation(text.cast());
    // SAFETY: `ConvertSidToStringSidW` returns a terminated UTF-16 string.
    Ok(unsafe {
        let start = text.0.cast::<u16>();
        let length = (0..).take_while(|&index| *start.add(index) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(start, length))
    })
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
