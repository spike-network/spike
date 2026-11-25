//! Windows containment of connector children in kill-on-close job objects.
//!
//! Children start suspended without a console window and join a job of
//! their own before their first instruction runs, so nothing they start can
//! escape it. Closing the job, when the child is dropped or when this process
//! exits for any reason, terminates the whole tree, which Unix gets from
//! process groups and the parent-death signal.

use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use tokio::process::Child;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
};

/// Creation flags for every managed child; [`ChildJob::contain`] resumes it.
pub(super) const CREATION_FLAGS: u32 = CREATE_NO_WINDOW | CREATE_SUSPENDED;

/// The job holding one child and everything it starts; dropping it
/// terminates them.
pub(super) struct ChildJob {
    _job: OwnedHandle,
}

impl ChildJob {
    /// Move a child started with [`CREATION_FLAGS`] into a new job, then let
    /// it run.
    pub(super) fn contain(child: &Child) -> io::Result<Self> {
        let (Some(process), Some(id)) = (child.raw_handle(), child.id()) else {
            return Err(io::Error::other("Child process exited before containment"));
        };
        // SAFETY: null attributes and name create an unnamed job that only
        // this handle owns.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `job` was just created and is owned only here.
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the structure matches the information class and outlives
        // the call; `process` stays valid while `child` is borrowed.
        unsafe {
            if SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
                || AssignProcessToJobObject(job.as_raw_handle(), process) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        resume(id)?;
        Ok(Self { _job: job })
    }
}

/// Resume the threads of a suspended process; a new process has only its
/// initial thread.
fn resume(process: u32) -> io::Result<()> {
    // SAFETY: a thread snapshot takes no process argument and is owned below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `snapshot` was just created and is owned only here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = THREADENTRY32 {
        dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut resumed = false;
    // SAFETY: `entry` has its size set and outlives each call; each opened
    // thread handle is owned and closed after resuming.
    unsafe {
        let mut more = Thread32First(snapshot.as_raw_handle(), &mut entry) != 0;
        while more {
            if entry.th32OwnerProcessID == process {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if thread.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let thread = OwnedHandle::from_raw_handle(thread);
                if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                    return Err(io::Error::last_os_error());
                }
                resumed = true;
            }
            more = Thread32Next(snapshot.as_raw_handle(), &mut entry) != 0;
        }
    }
    if !resumed {
        return Err(io::Error::other("Suspended child process has no thread"));
    }
    Ok(())
}
