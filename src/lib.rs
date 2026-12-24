//! Windows Service execution environment detection.
//!
//! Provides a single function, `is_running_as_windows_service`, that indicates
//! whether the current process is running as a Windows Service or not. This is
//! useful for building binaries that are run both from the command line for
//! development and debugging and under the Windows Service manager.
//!
//! The detection is based on the same approach used in .NET and Golang:
//!
//! * <https://cs.opensource.google/go/x/sys/+/refs/tags/v0.9.0:windows/svc/security.go;l=69>
//! * <https://github.com/dotnet/extensions/blob/f4066026ca06984b07e90e61a6390ac38152ba93/src/Hosting/WindowsServices/src/WindowsServiceHelpers.cs#L26-L31>
//!
//! # Platform support
//!
//! This crate supports Windows only. On other targets the crate compiles, but
//! a binary that calls `is_running_as_windows_service` fails to link because
//! the Windows APIs are not available. Put the call behind `#[cfg(windows)]`
//! if your program also builds for other platforms.
#![warn(missing_docs)]
use std::mem::size_of;
use std::os::raw::c_void;
use windows::core::Result;
use windows::Win32::Foundation::STATUS_BUFFER_TOO_SMALL;
use windows::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::System::Threading::NtQueryInformationProcess;
use windows::Win32::System::Threading::ProcessBasicInformation;
use windows::Win32::System::Threading::PROCESS_BASIC_INFORMATION;
use windows::Win32::System::WindowsProgramming::NtQuerySystemInformation;
use windows::Win32::System::WindowsProgramming::SystemProcessInformation;
use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

fn get_current_process_parent_id() -> Result<usize> {
    unsafe {
        // GetCurrentProcess returns a pseudo-handle. It does not need to be closed.
        let phdl = GetCurrentProcess();
        let mut pinfo = PROCESS_BASIC_INFORMATION::default();
        let mut pinfosz: u32 = 0;
        let res = NtQueryInformationProcess(
            phdl,
            ProcessBasicInformation,
            &mut pinfo as *mut _ as *mut c_void,
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut pinfosz,
        );
        match res {
            Ok(_) => Ok(pinfo.InheritedFromUniqueProcessId),
            Err(e) => Err(e),
        }
    }
}

/// The most calls to `NtQuerySystemInformation` before the query fails.
const MAX_QUERY_ATTEMPTS: usize = 8;

/// Extra buffer space for processes that start between two calls.
const QUERY_SLACK_BYTES: usize = 64 * 1024;

/// Get the system process list.
///
/// Returns the buffer and the number of valid bytes in it. The buffer has
/// `u64` elements, so it has the 8-byte alignment that
/// `SYSTEM_PROCESS_INFORMATION` needs.
fn query_process_list() -> Result<(Vec<u64>, usize)> {
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..MAX_QUERY_ATTEMPTS {
        let buf_bytes = u32::try_from(buf.len() * size_of::<u64>()).unwrap_or(u32::MAX);
        let mut return_len: u32 = 0;
        let res = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buf.as_mut_ptr() as *mut c_void,
                buf_bytes,
                &mut return_len,
            )
        };
        match res {
            Ok(()) => {
                let len = (return_len as usize).min(buf_bytes as usize);
                if len == 0 {
                    return Err(STATUS_BUFFER_TOO_SMALL.into());
                }
                return Ok((buf, len));
            }
            Err(e)
                if e.code() == STATUS_INFO_LENGTH_MISMATCH.into()
                    || e.code() == STATUS_BUFFER_TOO_SMALL.into() =>
            {
                // The process list can grow before the next call, so add slack.
                // Grow to at least double the size so that each retry makes progress.
                let needed = (return_len as usize).max(buf_bytes as usize * 2) + QUERY_SLACK_BYTES;
                buf = vec![0u64; needed.div_ceil(size_of::<u64>())];
            }
            Err(e) => return Err(e),
        }
    }
    Err(STATUS_INFO_LENGTH_MISMATCH.into())
}

/// Return whether the current process is running as a Windows Service
pub fn is_running_as_windows_service() -> Result<bool> {
    let ppid = get_current_process_parent_id()?;
    let (sys_procs_buf, sys_procs_len) = query_process_list()?;

    unsafe {
        let base = sys_procs_buf.as_ptr() as *const u8;
        let mut ptr = base;
        let mut count = 0;
        while ptr < base.add(sys_procs_len) && count < 1024 {
            let proc = &*(ptr as *const SYSTEM_PROCESS_INFORMATION);
            if proc.UniqueProcessId.0 as usize == ppid {
                let proc_name = if proc.ImageName.Buffer.is_null() {
                    "<null>".to_owned()
                } else {
                    proc.ImageName.Buffer.to_string().unwrap()
                };
                return Ok(proc.SessionId == 0 && proc_name == "services.exe");
            }
            let next_offset = proc.NextEntryOffset as usize;
            if next_offset == 0 {
                break;
            }
            ptr = ptr.add(next_offset);
            count += 1;
        }
    }
    Ok(false)
}

// The test calls Windows APIs, so it can only link and run on Windows.
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn test_is_running_as_windows_service_nonservice() {
        assert!(!is_running_as_windows_service().expect("error during detection"));
    }
}
