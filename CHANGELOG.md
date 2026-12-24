# Changelog

## 0.1.1

### Fixed

- Walk the whole process list. Before, the walk stopped after 1024 processes, so the function could return `false` for a service on a busy system.
- Retry the process list query with a larger buffer when the list grows between calls. The function now returns an error if the query still fails. Before, it could return `false` without an error.
- Compare the parent image name to `services.exe` without a panic on invalid UTF-16. The comparison now ignores ASCII case, the same as the Go and .NET implementations.
- Store the process list in an 8-byte aligned buffer.
- Do not call `CloseHandle` on the pseudo-handle from `GetCurrentProcess`.
