# Windows file sharing while the monitor samples files

**Status:** implemented and tested. This change reduces the monitor's interference with other applications on Windows. It does not change detection, scoring, evidence formats or response behaviour. It does not remove every possible Windows sharing conflict; the conflicts that remain are listed below.

**Code:**
- `ciphersentry/monitor.py`: `_open_sample_descriptor`, `_open_shared_read`, `_final_path_of_descriptor`, `_delete_pending`, `FolderMonitor._read_sample` and `FolderMonitor._sample`;
- tests in `tests/test_monitor_file_sharing.py`.

## The problem that was corrected

The folder monitor reads at most the first 64 KiB of a changed file to measure entropy and the supplementary evidence. On Windows it opened the file with Python's `os.open`. That call goes through the C runtime, which asks Windows for `FILE_SHARE_READ | FILE_SHARE_WRITE` but **not** `FILE_SHARE_DELETE`.

While the monitor had the file open, Windows therefore refused another application's attempt to delete, rename or safe-save that file. The handle stayed open while every content calculation ran, which made the window longer.

This was recorded during development:
- **M3B Step 2:** one burst delete was refused.
- **M3B Step 3A:** three of six runs each had one refused burst delete (`PermissionError`, WinError 32).

A deterministic reproduction confirmed the cause. The original open was held while a test actor performed each operation:

| Operation by another party while the monitor's handle is open | Original open (`a98c279`) | Corrected open |
| --- | --- | --- |
| Read, in-place write, append | allowed | allowed |
| Delete (same process, and from a separate process) | **refused, WinError 32** | allowed |
| Rename the file | **refused, WinError 32** | allowed |
| Temporary-file save (delete original, rename temporary file over it) | **refused, WinError 32** | allowed |
| Safe save with `ReplaceFileW` | **refused, WinError 32** | allowed |
| One-step replace by rename (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`, Python `os.replace`) | refused, WinError 5 | **still refused, WinError 5** (see limitations) |

Every refused operation succeeded as soon as the handle was closed.

## What changed

**1. Windows open with compatible sharing.** On Windows the sample is opened with `CreateFileW`, using standard-library `ctypes` only (no new dependency):
- **Access:** `GENERIC_READ` only, with `OPEN_EXISTING`, so the monitor never creates, writes, deletes or renames a file.
- **Share mode:** `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
- **Inheritance:** no security attributes, so child processes do not inherit the handle.
- **Path handling:** the path is passed as a Unicode string. A path with an embedded NUL character is refused, as `os.open` does.
- **Function signatures:** declared with pointer-sized `HANDLE` types, on a private `kernel32` instance so they cannot clash with other `ctypes` users.
- **Errors:** a failure raises an `OSError` carrying the real Windows error code (for example, `FileNotFoundError` for error 2, or `PermissionError` for errors 5 and 32), so the existing error handling is unchanged.

**2. One owner for the handle.** The native handle is converted to a C runtime descriptor with `msvcrt.open_osfhandle`.
- **Conversion fails:** the native handle is closed with `CloseHandle`, once.
- **Conversion succeeds:** the descriptor owns the handle, and only `os.close(descriptor)` closes it. Tests check each case:
  - every successful open is closed exactly once, including after `fstat`, read and path-check failures;
  - a failed conversion closes the native handle once and never calls `os.close`;
  - 700 repeated samples (successes, open failures and conversion failures) leave the process handle count within 3 of its starting value; the 3 allow for unrelated runtime handles.

**3. Shorter handle lifetime.** `_read_sample` now does only the following, then closes the file:
- the type check;
- the open;
- `fstat`;
- the path check;
- one read of at most 64 KiB.

`_sample` then computes Shannon entropy, block entropy, the file-header label and chi-square from the bytes in memory. The file is never read a second time.

Development measurement (64 KiB file, all evidence on): the median time the file was open fell from about 2.8 ms to about 0.22 ms.

**4. POSIX unchanged.** Other platforms still use `os.open` with `O_NOFOLLOW` and `O_NONBLOCK` where available.

## Path and file-system safety

**Unchanged:** the existing checks still run before any open:
- the lexical scope check;
- the resolved-path scope check;
- refusal of symbolic-link path components;
- the regular-file check on `lstat`;
- `fstat` on the opened file.

**Strengthened (Windows):** `os.open` on Windows never had `O_NOFOLLOW`; it always followed symbolic links and junctions. A junction is also not reported by `Path.is_symlink()`. The pre-open checks therefore had a race: a link or junction swapped in after the checks could redirect the open.

The corrected code checks the **opened handle** before reading anything. `GetFinalPathNameByHandleW` gives the path of the file the handle actually refers to, and it must equal the expected path. The expected path is the resolved selected folder plus the path's relative part, compared case-insensitively. If it differs, nothing is read:
- **Deleted while open:** `DeletePending` on the handle; the file is treated like one that disappeared, with no warning.
- **Renamed or moved within the selected folder, or reached through a link that points inside it:** skipped with no warning. A rename produces its own event.
- **Outside the selected folder** (a link or junction that leads out, or a file moved out while open): skipped and reported as a monitor warning.

**Cost:** one extra metadata query (`GetFinalPathNameByHandleW`) per sample on Windows. After a mismatch only, one more (`GetFileInformationByHandleEx`) checks `DeletePending`. Instrumented tests record both queries; they are not hidden behind a "no extra I/O" claim. On the development machine the whole sample call became about 0.1 ms slower (about 3–4%).

**Not claimed:**
- **Path isolation:** the check covers what was opened, but it is not complete race-free path isolation. A hard link inside the folder that refers to the same file as a name outside it cannot be told apart. This was already true before, and is also true on POSIX.
- **Sample consistency:** a successful read is not an atomic snapshot. The file can change while it is read, and the same path is not proof of the same physical file over time.

## Failure behaviour (unchanged semantics)

- **Another application holds the file without read sharing:** sharing modes never override other applications' restrictions. The open fails with WinError 32. It is reported as "Could not sample …", tried once and not retried, and the other application's handle is not touched.
- **No read permission:** the open fails with "Access is denied" and is reported. Operating-system access control is never bypassed.
- **A file that disappears before or while it is opened:** no sample and no report, as before.
- **Directories, devices and pipes:** these are never read. The type check runs before the open, and `fstat` is checked after it.
- **Missing samples:** no entropy or supplementary evidence is invented. The event is still emitted, with the evidence recorded as unavailable.

## Validation

Development evidence is in `Research-Evidence\Windows-FileSharing-Correction-20261204` (README and SHA-256 manifest).

- **Deterministic tests** (`tests/test_monitor_file_sharing.py`, Windows-specific cases skipped elsewhere). Each other-application operation runs from inside the monitor's own read call, so the descriptor is open by construction, not by timing. The tests cover:
  - all operations in the table above, with the original open as a negative control;
  - a delete from a separate process;
  - the exact `CreateFileW` arguments;
  - handle inheritance and ownership;
  - an exclusive holder, and a file the user may not read;
  - file disappearance, directories and NUL characters;
  - junctions swapped in after the checks (outside and inside the folder);
  - files deleted, deleted and recreated, renamed or moved out between the open and the handle check;
  - letter-case differences in the root;
  - Unicode names;
  - exactly-once closing on every failure path;
  - descriptor-conversion failure;
  - no handle leakage;
  - content calculations running only after the close;
  - identical samples and evidence from the original and corrected opens for every evidence type.
- **Mutation check:** 10 in-memory defects, each detected by the tests. Examples include dropping delete sharing, requesting write access, creating missing files, skipping or weakening the handle check, leaking or double-closing the handle, and computing while the file is open.
- **Equivalence with the original monitor:** the `a98c279` monitor module and the corrected one produce identical samples, baselines and emitted events (11 files, block entropy on and off, 7 notifications covering edits, a temporary-file save, moves and deletes).
- **Real-watchdog check** (Controller, real observer and SQLite store). The workloads match the Step 3A burst workload, plus `ReplaceFileW` and one-step replace saves; there were three alternating runs per implementation.
  - **WinError 32:** the original monitor had one refused burst delete. The corrected monitor had none.
  - **Replace by rename:** both implementations had WinError 5 refusals of one-step replaces (original 3, corrected 4, over both sets of runs). This is the limitation below.
  - **Health:** both arms had no dropped notifications, no late or Unscored observations, and similar evidence coverage and delivery delay.
  - **First set of runs:** it also showed that the first version of the handle check reported files deleted during sampling as redirected. That was corrected, and the runs were repeated; the first set is kept and marked as superseded.

## Remaining limitations

- **Corrected:** the monitor's own denial of delete sharing, which caused the WinError 32 refusals of deletes, renames, temporary-file saves and `ReplaceFileW` saves.
- **Still observed for one tested operation:** in the tested environment (Windows 11 build 26200, NTFS, Python 3.12), a one-step replace by rename onto a file the monitor had open was refused with WinError 5. The operation tested was `os.replace`, which calls `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`. This happened with the corrected share modes too, and the replace succeeded as soon as the handle was closed. `ReplaceFileW`, a plain rename of the file and the two-step temporary-file save were not refused. Other rename APIs, flags and file systems were not tested, and no claim is made about them. The correction shortens the time the file is open, which narrows the window for this refusal but does not remove it.
- **Caused by other applications or the operating system:** files held without read sharing, files the user may not read, and other software that opens files briefly (for example, security software) can still make a sample unavailable or an operation fail. The monitor reports a sample it could not take; it does not intervene.
- **Path races and sample consistency:** see "Not claimed" above.
- **Network and virtual file systems:** some may not support `GetFinalPathNameByHandleW`. Their samples are then reported as unavailable (fail closed) rather than read without the check.
