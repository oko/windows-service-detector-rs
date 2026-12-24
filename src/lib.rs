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
use std::mem::align_of;
use std::mem::size_of;
use std::mem::size_of_val;
use std::os::raw::c_void;
use std::slice;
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

    let is_service = unsafe { find_process(&sys_procs_buf, sys_procs_len, ppid) }
        .map(|(session_id, name)| session_id == 0 && is_services_exe(name))
        .unwrap_or(false);
    Ok(is_service)
}

/// Find the entry for `pid` in a process list from `query_process_list`.
///
/// Returns the session ID and the image name of the process, or `None` if
/// the list has no entry for `pid`. The walk stops at an entry that is not
/// aligned or does not fit in the first `len` bytes of `buf`.
///
/// # Safety
///
/// The first `len` bytes of `buf` must hold a list of
/// `SYSTEM_PROCESS_INFORMATION` entries. Each non-null image name pointer
/// must be valid for reads of `Length` bytes while `buf` is borrowed.
unsafe fn find_process(buf: &[u64], len: usize, pid: usize) -> Option<(u32, &[u16])> {
    let len = len.min(size_of_val(buf));
    let base = buf.as_ptr() as *const u8;
    let mut offset: usize = 0;
    // Each step moves forward by a non-zero offset and stays inside `len`,
    // so the walk always ends.
    while offset & (align_of::<SYSTEM_PROCESS_INFORMATION>() - 1) == 0
        && offset.checked_add(size_of::<SYSTEM_PROCESS_INFORMATION>())? <= len
    {
        let proc = &*(base.add(offset) as *const SYSTEM_PROCESS_INFORMATION);
        if proc.UniqueProcessId.0 as usize == pid {
            let name: &[u16] = if proc.ImageName.Buffer.is_null() {
                &[]
            } else {
                slice::from_raw_parts(
                    proc.ImageName.Buffer.0,
                    proc.ImageName.Length as usize / size_of::<u16>(),
                )
            };
            return Some((proc.SessionId, name));
        }
        if proc.NextEntryOffset == 0 {
            return None;
        }
        offset = offset.checked_add(proc.NextEntryOffset as usize)?;
    }
    None
}

/// Return whether a UTF-16 image name is `services.exe`, ignoring ASCII case.
///
/// The comparison does not decode the name, so invalid UTF-16 cannot cause a
/// panic. Go and .NET also compare this name without case.
fn is_services_exe(name: &[u16]) -> bool {
    const SERVICES_EXE: &[u8] = b"services.exe";
    name.len() == SERVICES_EXE.len()
        && name
            .iter()
            .zip(SERVICES_EXE)
            .all(|(&c, &b)| u8::try_from(c).is_ok_and(|c| c.eq_ignore_ascii_case(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Foundation::UNICODE_STRING;

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// Size of one fake entry, rounded up to keep the next entry aligned.
    const STRIDE: usize = size_of::<SYSTEM_PROCESS_INFORMATION>().div_ceil(8) * 8;

    /// Build a fake process list. Each entry is (pid, session ID, name).
    /// The names are stored in `names`, which must outlive the list.
    fn fake_list(entries: &[(usize, u32, usize)], names: &mut [Vec<u16>]) -> (Vec<u64>, usize) {
        let len = STRIDE * entries.len();
        let mut buf = vec![0u64; len / 8];
        for (i, &(pid, session_id, name_index)) in entries.iter().enumerate() {
            let name = &mut names[name_index];
            let entry = SYSTEM_PROCESS_INFORMATION {
                NextEntryOffset: if i + 1 == entries.len() {
                    0
                } else {
                    STRIDE as u32
                },
                UniqueProcessId: HANDLE(pid as isize),
                SessionId: session_id,
                ImageName: UNICODE_STRING {
                    Length: (name.len() * 2) as u16,
                    MaximumLength: (name.len() * 2) as u16,
                    Buffer: PWSTR(name.as_mut_ptr()),
                },
                ..Default::default()
            };
            unsafe {
                let dst = (buf.as_mut_ptr() as *mut u8).add(i * STRIDE);
                std::ptr::write(dst as *mut SYSTEM_PROCESS_INFORMATION, entry);
            }
        }
        (buf, len)
    }

    #[test]
    fn test_is_services_exe() {
        assert!(is_services_exe(&utf16("services.exe")));
        assert!(is_services_exe(&utf16("SERVICES.EXE")));
        assert!(!is_services_exe(&utf16("services.ex")));
        assert!(!is_services_exe(&utf16("services.exe ")));
        assert!(!is_services_exe(&utf16("svchost.exe")));
        assert!(!is_services_exe(&[]));
        // U+017F LATIN SMALL LETTER LONG S does not match 's'.
        assert!(!is_services_exe(&utf16("\u{17f}ervices.exe")));
    }

    #[test]
    fn test_is_services_exe_invalid_utf16() {
        let mut name = utf16("services.exe");
        name[0] = 0xD800; // unpaired surrogate
        assert!(!is_services_exe(&name));
    }

    #[test]
    fn test_find_process() {
        let mut names = vec![utf16("System"), utf16("services.exe"), utf16("app.exe")];
        let (buf, len) = fake_list(&[(4, 0, 0), (600, 0, 1), (1234, 1, 2)], &mut names);
        let (session_id, name) = unsafe { find_process(&buf, len, 600) }.unwrap();
        assert_eq!(session_id, 0);
        assert!(is_services_exe(name));
        let (session_id, name) = unsafe { find_process(&buf, len, 1234) }.unwrap();
        assert_eq!(session_id, 1);
        assert_eq!(name, &utf16("app.exe")[..]);
        assert!(unsafe { find_process(&buf, len, 999) }.is_none());
    }

    #[test]
    fn test_find_process_walks_more_than_1024_entries() {
        let mut names = vec![utf16("other.exe"), utf16("services.exe")];
        let mut entries: Vec<(usize, u32, usize)> = (0..2000).map(|i| (8 + 4 * i, 1, 0)).collect();
        entries.push((100_000, 0, 1));
        let (buf, len) = fake_list(&entries, &mut names);
        let (session_id, name) = unsafe { find_process(&buf, len, 100_000) }.unwrap();
        assert_eq!(session_id, 0);
        assert!(is_services_exe(name));
    }

    #[test]
    fn test_find_process_stops_at_end_of_data() {
        let mut names = vec![utf16("a.exe"), utf16("b.exe")];
        let (mut buf, len) = fake_list(&[(4, 0, 0), (8, 0, 1)], &mut names);
        // Only the first entry is inside the valid length.
        assert!(unsafe { find_process(&buf, STRIDE, 8) }.is_none());
        // A next offset past the end of the data stops the walk.
        let first = buf.as_mut_ptr() as *mut SYSTEM_PROCESS_INFORMATION;
        unsafe { (*first).NextEntryOffset = (len + 8) as u32 };
        assert!(unsafe { find_process(&buf, len, 8) }.is_none());
        // A misaligned next offset stops the walk.
        unsafe { (*first).NextEntryOffset = STRIDE as u32 + 1 };
        assert!(unsafe { find_process(&buf, len, 8) }.is_none());
    }

    #[test]
    fn test_find_process_null_name() {
        let mut names = vec![utf16("x")];
        let (mut buf, len) = fake_list(&[(4, 0, 0)], &mut names);
        let first = buf.as_mut_ptr() as *mut SYSTEM_PROCESS_INFORMATION;
        unsafe { (*first).ImageName.Buffer = PWSTR::null() };
        let (_, name) = unsafe { find_process(&buf, len, 4) }.unwrap();
        assert!(name.is_empty());
    }

    // The tests below call Windows APIs, so they can only link and run on Windows.

    #[cfg(windows)]
    #[test]
    fn test_find_current_process() {
        let (buf, len) = query_process_list().expect("error during process list query");
        let pid = std::process::id() as usize;
        let (_, name) = unsafe { find_process(&buf, len, pid) }.expect("current process not found");
        let name = String::from_utf16_lossy(name).to_ascii_lowercase();
        assert!(name.ends_with(".exe"), "unexpected image name {name:?}");
    }

    #[cfg(windows)]
    #[test]
    fn test_is_running_as_windows_service_nonservice() {
        assert!(!is_running_as_windows_service().expect("error during detection"));
    }
}
