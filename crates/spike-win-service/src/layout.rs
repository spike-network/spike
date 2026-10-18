//! The install layout rule: a LocalSystem service must never load files that
//! an unprivileged principal can replace or plant, so the install directory
//! and every entry in it may only be changed by SYSTEM, Administrators or
//! TrustedInstaller, and no directory above it may let anyone else move or
//! replace it.

/// SYSTEM, Administrators and TrustedInstaller.
const PRIVILEGED: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];

/// `winnt.h` ACE types and flags.
pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
pub const ACCESS_DENIED_ACE_TYPE: u8 = 1;
pub const INHERIT_ONLY_ACE: u8 = 0x08;

/// Rights that change an object, its children, its security or its owner.
pub const WRITE_RIGHTS: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010 // FILE_WRITE_EA
    | 0x0040 // FILE_DELETE_CHILD
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Rights on a directory above the install directory that let a principal
/// delete, rename or re-secure what is under it. Creating new entries, as
/// Authenticated Users may in the system drive's root, does not reach an
/// existing install directory.
pub const REPLACE_RIGHTS: u32 = 0x0040 // FILE_DELETE_CHILD
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000; // GENERIC_ALL

/// One DACL entry, with its trustee as a string SID.
#[derive(Debug, Clone)]
pub struct Entry {
    pub kind: u8,
    pub flags: u8,
    pub sid: String,
    pub mask: u32,
}

/// Why an unprivileged principal could use any of `rights` on an object with
/// this owner and DACL, or `None` when only privileged principals can. A
/// missing DACL grants everyone full access. Deny entries are ignored and
/// entry kinds this does not interpret are rejected, so the answer never
/// understates access.
pub fn unprivileged_access(owner: &str, dacl: Option<&[Entry]>, rights: u32) -> Option<String> {
    // The owner may always rewrite the DACL.
    if !PRIVILEGED.contains(&owner) {
        return Some(format!("it is owned by {owner}"));
    }
    let Some(dacl) = dacl else {
        return Some("it has no access control list".into());
    };
    dacl.iter().find_map(|entry| {
        if entry.flags & INHERIT_ONLY_ACE != 0 {
            return None;
        }
        match entry.kind {
            ACCESS_DENIED_ACE_TYPE => None,
            ACCESS_ALLOWED_ACE_TYPE
                if entry.mask & rights == 0 || PRIVILEGED.contains(&entry.sid.as_str()) =>
            {
                None
            }
            ACCESS_ALLOWED_ACE_TYPE => Some(format!("{} may change it", entry.sid)),
            kind => Some(format!("it has an access entry of type {kind}")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = "S-1-5-18";
    const USERS: &str = "S-1-5-32-545";
    const AUTHENTICATED: &str = "S-1-5-11";
    const CREATOR_OWNER: &str = "S-1-3-0";
    const READ_EXECUTE: u32 = 0x0012_00a9;
    const FULL: u32 = 0x001f_01ff;

    fn unprivileged_write(owner: &str, dacl: Option<&[Entry]>) -> Option<String> {
        unprivileged_access(owner, dacl, WRITE_RIGHTS)
    }

    fn allow(sid: &str, mask: u32) -> Entry {
        Entry {
            kind: ACCESS_ALLOWED_ACE_TYPE,
            flags: 0,
            sid: sid.into(),
            mask,
        }
    }

    #[test]
    fn program_files_layout_is_accepted() {
        let dacl = [
            allow(PRIVILEGED[2], FULL),
            allow(SYSTEM, FULL),
            allow("S-1-5-32-544", FULL),
            allow(USERS, READ_EXECUTE),
            Entry {
                flags: INHERIT_ONLY_ACE,
                ..allow(CREATOR_OWNER, 0x1000_0000)
            },
            allow("S-1-15-2-1", READ_EXECUTE),
        ];
        assert_eq!(unprivileged_write(PRIVILEGED[2], Some(&dacl)), None);
        assert_eq!(unprivileged_write(SYSTEM, Some(&dacl)), None);
    }

    #[test]
    fn user_writable_layouts_are_rejected() {
        let readable = [allow(SYSTEM, FULL), allow(USERS, READ_EXECUTE)];
        assert!(
            unprivileged_write("S-1-5-21-1-2-3-1001", Some(&readable))
                .unwrap()
                .contains("owned by")
        );
        assert!(unprivileged_write(SYSTEM, None).is_some());
        for mask in [0x0002, 0x0040, 0x0001_0000, 0x0004_0000, 0x4000_0000] {
            let dacl = [allow(SYSTEM, FULL), allow(AUTHENTICATED, mask)];
            assert_eq!(
                unprivileged_write(SYSTEM, Some(&dacl)),
                Some(format!("{AUTHENTICATED} may change it")),
                "mask {mask:#x}"
            );
        }
    }

    #[test]
    fn ancestors_may_let_users_add_entries_but_not_replace_them() {
        // The system drive's root: users create folders, nothing more.
        let root = [
            allow(AUTHENTICATED, 0x0004),
            Entry {
                flags: INHERIT_ONLY_ACE,
                ..allow(AUTHENTICATED, 0xe001_0000)
            },
            allow(SYSTEM, FULL),
            allow(USERS, READ_EXECUTE),
        ];
        assert_eq!(
            unprivileged_access(PRIVILEGED[2], Some(&root), REPLACE_RIGHTS),
            None
        );
        for mask in [0x0040, 0x0001_0000, 0x0004_0000, 0x0008_0000, 0x1000_0000] {
            let dacl = [allow(SYSTEM, FULL), allow(USERS, mask)];
            assert!(
                unprivileged_access(SYSTEM, Some(&dacl), REPLACE_RIGHTS).is_some(),
                "mask {mask:#x}"
            );
        }
        assert!(unprivileged_access("S-1-5-21-1-2-3-1001", Some(&root), REPLACE_RIGHTS).is_some());
    }

    #[test]
    fn deny_entries_never_hide_and_unknown_entries_never_pass() {
        let denied = [
            Entry {
                kind: ACCESS_DENIED_ACE_TYPE,
                ..allow(USERS, FULL)
            },
            allow(USERS, FULL),
        ];
        assert!(unprivileged_write(SYSTEM, Some(&denied)).is_some());
        let callback = [Entry {
            kind: 9,
            ..allow(USERS, READ_EXECUTE)
        }];
        assert!(
            unprivileged_write(SYSTEM, Some(&callback))
                .unwrap()
                .contains("type 9")
        );
    }
}
