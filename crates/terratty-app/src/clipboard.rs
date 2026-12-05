//! Cross-platform clipboard text writer with persistent Windows `HWND_MESSAGE` ownership.
//!
//! Upstream `gpui-pre-windows` calls `OpenClipboard(None)` + `EmptyClipboard()`, leaving
//! `GetClipboardOwner()` as `NULL` so strict clipboard managers (such as Palex) drop the write.
//! On Windows we route text copies through a dedicated message-only owner window thread so
//! `GetClipboardOwner()` always resolves to `terratty.exe`.

use gpui_kit::{App, ClipboardItem};

/// Encode UTF-8 text as NUL-terminated UTF-16LE bytes for Windows `CF_UNICODETEXT`.
#[cfg(any(target_os = "windows", test))]
fn encode_utf16_le_nul(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((text.len() + 1) * std::mem::size_of::<u16>());
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

/// Write plain UTF-8 text to the OS clipboard.
///
/// On Windows, writes `CF_UNICODETEXT` via TerraTTY's persistent `HWND_MESSAGE` owner window
/// thread and falls back to GPUI's built-in clipboard only on unexpected Win32 failure.
pub fn write_text(text: String, cx: &mut App) {
    #[cfg(target_os = "windows")]
    {
        if let Err(err) = windows::write_clipboard_text(&text) {
            tracing::warn!(
                error = %err,
                "failed to write text via Windows clipboard owner; falling back to GPUI"
            );
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::collections::VecDeque;
    use std::mem;
    use std::ptr;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CLASS_ALREADY_EXISTS, GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND,
        LPARAM, LRESULT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT, WPARAM,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentThreadId, SetEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        HWND_MESSAGE, IsWindow, MSG, MsgWaitForMultipleObjects, PM_NOREMOVE, PM_QS_SENDMESSAGE,
        PeekMessageW, PostMessageW, QS_SENDMESSAGE, RegisterClassExW, TranslateMessage, WM_APP,
        WNDCLASSEXW,
    };

    use super::encode_utf16_le_nul;

    const CF_UNICODETEXT: u32 = 13;
    const OPEN_CLIPBOARD_MAX_RETRIES: usize = 16;
    const OPEN_CLIPBOARD_RETRY_DELAY: Duration = Duration::from_millis(15);
    const WRITE_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
    const OWNER_THREAD_STACK_BYTES: usize = 128 * 1024;
    const WM_APP_CLIPBOARD_WRITE: u32 = WM_APP + 0x201;

    static OWNER_CLIENT: Mutex<Option<ClipboardOwnerClient>> = Mutex::new(None);

    struct ClipboardGuard;

    impl ClipboardGuard {
        fn open(owner_hwnd: HWND) -> Result<Self, String> {
            let mut last_err = 0u32;
            // Retry briefly when clipboard managers (Palex, Win+V) hold a transient lock.
            for attempt in 0..OPEN_CLIPBOARD_MAX_RETRIES {
                // SAFETY: `owner_hwnd` is either NULL (read-only access) or the live HWND_MESSAGE
                // window owned by the calling clipboard-owner thread.
                let ok = unsafe { OpenClipboard(owner_hwnd) };
                if ok != 0 {
                    return Ok(Self);
                }
                // SAFETY: `GetLastError` is thread-local and always safe to call.
                last_err = unsafe { GetLastError() };
                if attempt + 1 < OPEN_CLIPBOARD_MAX_RETRIES {
                    thread::sleep(OPEN_CLIPBOARD_RETRY_DELAY);
                }
            }
            Err(format!(
                "OpenClipboard failed after {OPEN_CLIPBOARD_MAX_RETRIES} attempts (win32 error {last_err})"
            ))
        }
    }

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // SAFETY: Matching `CloseClipboard` for a successful `OpenClipboard`.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// RAII wrapper for a Win32 manual-reset event HANDLE.
    pub(super) struct OwnedEvent {
        handle: usize,
    }

    impl OwnedEvent {
        pub(super) fn new() -> Result<Self, String> {
            // SAFETY: Creates an unnamed, manual-reset, initially non-signaled Win32 event.
            let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if handle.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!("CreateEventW failed (win32 error {err})"));
            }
            Ok(Self {
                handle: handle as usize,
            })
        }

        pub(super) fn as_raw(&self) -> HANDLE {
            self.handle as HANDLE
        }

        pub(super) fn signal(&self) {
            // SAFETY: `self.handle` is a valid Win32 event handle owned by `Self`.
            unsafe {
                let _ = SetEvent(self.as_raw());
            }
        }
    }

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            // SAFETY: `self.handle` is a valid owned Win32 HANDLE closed once on drop.
            unsafe {
                let _ = CloseHandle(self.as_raw());
            }
        }
    }

    /// RAII wrapper for a caller-owned `HGLOBAL` allocated via `GlobalAlloc`.
    struct OwnedGlobalAlloc {
        handle: HGLOBAL,
    }

    impl OwnedGlobalAlloc {
        fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
            if bytes.is_empty() {
                return Err("cannot allocate zero-byte clipboard buffer".to_string());
            }
            // SAFETY: Allocates zero-initialized movable global memory for clipboard transfer.
            let handle: HGLOBAL =
                unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len()) };
            if handle.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "GlobalAlloc({} bytes) failed (win32 error {err})",
                    bytes.len()
                ));
            }
            let alloc = Self { handle };
            // SAFETY: `alloc.handle` is a valid non-null HGLOBAL of at least `bytes.len()` bytes.
            let locked = unsafe { GlobalLock(alloc.handle) };
            if locked.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!("GlobalLock failed (win32 error {err})"));
            }
            // SAFETY: Destination has `bytes.len()` writable bytes and does not overlap `bytes`.
            unsafe {
                ptr::copy_nonoverlapping(bytes.as_ptr(), locked.cast::<u8>(), bytes.len());
                let _ = GlobalUnlock(alloc.handle);
            }
            Ok(alloc)
        }

        fn set_clipboard_data(self, _guard: &ClipboardGuard, format: u32) -> Result<(), String> {
            // SAFETY: Clipboard is open via `_guard` and `self.handle` is unlocked and valid.
            let res: HANDLE = unsafe { SetClipboardData(format, self.handle as HANDLE) };
            if res.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "SetClipboardData({format}) failed (win32 error {err})"
                ));
            }
            // Ownership transferred to the OS clipboard; do NOT call GlobalFree.
            mem::forget(self);
            Ok(())
        }
    }

    impl Drop for OwnedGlobalAlloc {
        fn drop(&mut self) {
            // SAFETY: Ownership was never transferred to Windows, so we still own `self.handle`.
            unsafe {
                let _ = GlobalFree(self.handle);
            }
        }
    }

    struct ClipboardWriteJob {
        utf16_bytes: Vec<u8>,
        result: Arc<Mutex<Option<Result<(), String>>>>,
        done: Arc<OwnedEvent>,
        completed: bool,
    }

    impl ClipboardWriteJob {
        fn finish(mut self, outcome: Result<(), String>) {
            if let Ok(mut slot) = self.result.lock() {
                *slot = Some(outcome);
            }
            self.completed = true;
            self.done.signal();
        }
    }

    impl Drop for ClipboardWriteJob {
        fn drop(&mut self) {
            if !self.completed {
                if let Ok(mut slot) = self.result.lock()
                    && slot.is_none()
                {
                    *slot = Some(Err(
                        "clipboard owner thread terminated before completing write".to_string(),
                    ));
                }
                self.done.signal();
            }
        }
    }

    #[derive(Clone)]
    struct ClipboardOwnerClient {
        hwnd: usize,
        thread_id: u32,
        queue: Arc<Mutex<VecDeque<ClipboardWriteJob>>>,
    }

    impl ClipboardOwnerClient {
        fn is_alive(&self) -> bool {
            // SAFETY: `IsWindow` safely validates any HWND value.
            self.hwnd != 0 && unsafe { IsWindow(self.hwnd as HWND) != 0 }
        }
    }

    unsafe extern "system" fn clipboard_owner_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: Delegates standard notifications (including `WM_DESTROYCLIPBOARD`) to Win32.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn utf16_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create_owner_message_window() -> Result<HWND, String> {
        let class_name = utf16_nul("TerraTTYClipboardOwnerWindow");
        // SAFETY: NULL module name returns the current executable's HMODULE.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        let wc = WNDCLASSEXW {
            cbSize: mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(clipboard_owner_wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name.as_ptr(),
            ..unsafe { mem::zeroed() }
        };
        // SAFETY: `wc` is properly initialized with NUL-terminated `class_name`.
        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_CLASS_ALREADY_EXISTS {
                return Err(format!(
                    "RegisterClassExW(TerraTTYClipboardOwnerWindow) failed (win32 error {err})"
                ));
            }
        }

        // SAFETY: Creates an invisible message-only window (`HWND_MESSAGE`) owned by the
        // dedicated clipboard-owner thread so `GetClipboardOwner()` resolves to terratty.exe.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateWindowExW(HWND_MESSAGE) failed (win32 error {err})"
            ));
        }
        Ok(hwnd)
    }

    fn execute_clipboard_write(owner_hwnd: HWND, utf16_bytes: &[u8]) -> Result<(), String> {
        let guard = ClipboardGuard::open(owner_hwnd)?;
        // SAFETY: Clipboard is open via `guard`; `EmptyClipboard` assigns ownership to `owner_hwnd`.
        if unsafe { EmptyClipboard() } == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("EmptyClipboard failed (win32 error {err})"));
        }
        let alloc = OwnedGlobalAlloc::from_bytes(utf16_bytes)?;
        alloc.set_clipboard_data(&guard, CF_UNICODETEXT)
    }

    fn drain_write_jobs(queue: &Arc<Mutex<VecDeque<ClipboardWriteJob>>>, owner_hwnd: HWND) {
        loop {
            let next_job = match queue.lock() {
                Ok(mut guard) => guard.pop_front(),
                Err(_) => return,
            };
            let Some(job) = next_job else {
                return;
            };
            let outcome = execute_clipboard_write(owner_hwnd, &job.utf16_bytes);
            job.finish(outcome);
        }
    }

    fn spawn_owner_client() -> Result<ClipboardOwnerClient, String> {
        let queue: Arc<Mutex<VecDeque<ClipboardWriteJob>>> = Arc::new(Mutex::new(VecDeque::new()));
        let worker_queue = Arc::clone(&queue);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(usize, u32), String>>(1);

        thread::Builder::new()
            .name("terratty-clipboard-owner".to_string())
            .stack_size(OWNER_THREAD_STACK_BYTES)
            .spawn(move || {
                let hwnd = match create_owner_message_window() {
                    Ok(hwnd) => hwnd,
                    Err(err) => {
                        let _ = init_tx.send(Err(err));
                        return;
                    }
                };
                // SAFETY: `GetCurrentThreadId` is always safe to call.
                let thread_id = unsafe { GetCurrentThreadId() };
                if init_tx.send(Ok((hwnd as usize, thread_id))).is_err() {
                    // SAFETY: Caller abandoned initialization; clean up the window before exiting.
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    return;
                }

                let mut msg: MSG = unsafe { mem::zeroed() };
                loop {
                    // SAFETY: Standard Win32 message loop for this thread's `HWND_MESSAGE` window;
                    // sleeps at 0% CPU until woken by `WM_APP_CLIPBOARD_WRITE` or system
                    // notifications such as `WM_DESTROYCLIPBOARD`.
                    let ret = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
                    if ret <= 0 {
                        break;
                    }
                    if msg.message == WM_APP_CLIPBOARD_WRITE {
                        drain_write_jobs(&worker_queue, hwnd);
                        continue;
                    }
                    // SAFETY: Dispatches any other messages for this thread's owner window.
                    unsafe {
                        let _ = TranslateMessage(&msg);
                        let _ = DispatchMessageW(&msg);
                    }
                }

                // SAFETY: Destroy window if still valid when the message loop terminates.
                if unsafe { IsWindow(hwnd) != 0 } {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                }
            })
            .map_err(|err| format!("failed to spawn clipboard owner thread: {err}"))?;

        let (hwnd, thread_id) = init_rx.recv().map_err(|_| {
            "clipboard owner thread exited before initializing HWND_MESSAGE".to_string()
        })??;

        Ok(ClipboardOwnerClient {
            hwnd,
            thread_id,
            queue,
        })
    }

    fn get_or_spawn_owner_client() -> Result<ClipboardOwnerClient, String> {
        let mut slot = OWNER_CLIENT
            .lock()
            .map_err(|_| "clipboard owner state lock poisoned".to_string())?;
        if let Some(existing) = slot.as_ref()
            && existing.is_alive()
        {
            return Ok(existing.clone());
        }
        let fresh = spawn_owner_client()?;
        *slot = Some(fresh.clone());
        Ok(fresh)
    }

    fn invalidate_owner_client(stale_hwnd: usize) {
        if let Ok(mut slot) = OWNER_CLIENT.lock()
            && slot
                .as_ref()
                .is_some_and(|client| client.hwnd == stale_hwnd)
        {
            *slot = None;
        }
    }

    pub(super) fn wait_for_event_pumping_sent_messages(
        event: &OwnedEvent,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let handle = event.as_raw();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
            // SAFETY: `handle` is a valid Win32 event HANDLE owned by `event` for this wait.
            // Waking on `QS_SENDMESSAGE` ensures UI-thread callers still dispatch synchronous
            // `WM_DESTROYCLIPBOARD` notifications from `EmptyClipboard()` without re-entering
            // posted input or application messages.
            let status =
                unsafe { MsgWaitForMultipleObjects(1, &handle, 0, wait_ms, QS_SENDMESSAGE) };
            if status == WAIT_OBJECT_0 {
                return Ok(());
            }
            if status == WAIT_OBJECT_0 + 1 {
                let mut msg: MSG = unsafe { mem::zeroed() };
                // SAFETY: `PM_NOREMOVE | PM_QS_SENDMESSAGE` dispatches incoming inter-thread sent
                // messages (such as `WM_DESTROYCLIPBOARD`) without removing posted messages.
                unsafe {
                    let _ = PeekMessageW(
                        &mut msg,
                        ptr::null_mut(),
                        0,
                        0,
                        PM_NOREMOVE | PM_QS_SENDMESSAGE,
                    );
                }
                if Instant::now() >= deadline {
                    let final_status = unsafe { MsgWaitForMultipleObjects(1, &handle, 0, 0, 0) };
                    if final_status == WAIT_OBJECT_0 {
                        return Ok(());
                    }
                    return Err("timed out waiting for clipboard owner thread".to_string());
                }
                continue;
            }
            if status == WAIT_TIMEOUT {
                return Err("timed out waiting for clipboard owner thread".to_string());
            }
            if status == WAIT_FAILED {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "MsgWaitForMultipleObjects failed (win32 error {err})"
                ));
            }
            return Err(format!(
                "unexpected MsgWaitForMultipleObjects status {status}"
            ));
        }
    }

    pub(super) fn write_clipboard_text(text: &str) -> Result<(), String> {
        let mut utf16_bytes = encode_utf16_le_nul(text);
        for attempt in 0..2 {
            let client = get_or_spawn_owner_client()?;
            // SAFETY: `GetCurrentThreadId` is always safe to call.
            if unsafe { GetCurrentThreadId() } == client.thread_id {
                return execute_clipboard_write(client.hwnd as HWND, &utf16_bytes);
            }

            let done = Arc::new(OwnedEvent::new()?);
            let result: Arc<Mutex<Option<Result<(), String>>>> = Arc::new(Mutex::new(None));
            {
                let mut guard = client
                    .queue
                    .lock()
                    .map_err(|_| "clipboard write queue lock poisoned".to_string())?;
                guard.push_back(ClipboardWriteJob {
                    utf16_bytes,
                    result: Arc::clone(&result),
                    done: Arc::clone(&done),
                    completed: false,
                });
            }

            // SAFETY: Wakes the dedicated clipboard-owner thread's message loop.
            let posted = unsafe { PostMessageW(client.hwnd as HWND, WM_APP_CLIPBOARD_WRITE, 0, 0) };
            if posted == 0 {
                let err = unsafe { GetLastError() };
                invalidate_owner_client(client.hwnd);
                let reclaimed = client.queue.lock().ok().and_then(|mut guard| {
                    let pos = guard.iter().position(|job| Arc::ptr_eq(&job.done, &done))?;
                    guard.remove(pos).map(|mut job| {
                        job.completed = true;
                        mem::take(&mut job.utf16_bytes)
                    })
                });
                if attempt == 0
                    && let Some(recovered) = reclaimed
                {
                    utf16_bytes = recovered;
                    continue;
                }
                return Err(format!(
                    "PostMessageW to clipboard owner window failed (win32 error {err})"
                ));
            }

            wait_for_event_pumping_sent_messages(&done, WRITE_WAIT_TIMEOUT)?;
            let outcome = result
                .lock()
                .map_err(|_| "clipboard write result lock poisoned".to_string())?
                .take();
            return outcome.unwrap_or_else(|| {
                Err("clipboard owner thread signaled completion without a result".to_string())
            });
        }

        Err("failed to dispatch clipboard write after respawning owner window".to_string())
    }

    #[cfg(test)]
    pub(super) fn ensure_clipboard_owner_hwnd() -> Result<HWND, String> {
        Ok(get_or_spawn_owner_client()?.hwnd as HWND)
    }

    #[cfg(test)]
    pub(super) fn read_clipboard_text() -> Result<Option<String>, String> {
        use windows_sys::Win32::System::DataExchange::GetClipboardData;
        use windows_sys::Win32::System::Memory::GlobalSize;

        let _guard = ClipboardGuard::open(ptr::null_mut())?;
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return Ok(None);
        }
        let hmem = handle as HGLOBAL;
        let size = unsafe { GlobalSize(hmem) };
        if size < 2 {
            return Ok(None);
        }
        let ptr_data = unsafe { GlobalLock(hmem) };
        if ptr_data.is_null() {
            return Ok(None);
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr_data.cast::<u8>(), size) };
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        unsafe {
            let _ = GlobalUnlock(hmem);
        }
        Ok(Some(String::from_utf16_lossy(&u16s)))
    }
}

#[cfg(test)]
mod tests {
    use super::encode_utf16_le_nul;

    #[test]
    fn encodes_utf16_le_nul_for_ascii_cjk_and_surrogate_pairs() {
        let sample = "ssh \u{4e2d}\u{6587} \u{1f680}";
        let bytes = encode_utf16_le_nul(sample);
        assert_eq!(bytes.len() % 2, 0);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(units.last().copied(), Some(0));
        assert_eq!(
            String::from_utf16(&units[..units.len() - 1]).unwrap(),
            sample
        );
    }

    #[test]
    fn encodes_empty_string_as_single_utf16_nul() {
        assert_eq!(encode_utf16_le_nul(""), vec![0, 0]);
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use std::mem;
    use std::path::Path;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardOwner, IsClipboardFormatAvailable,
        OpenClipboard, RegisterClipboardFormatW,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetWindowThreadProcessId, HWND_MESSAGE,
        IsWindow, RegisterClassExW, SendMessageW, WM_APP, WM_DESTROYCLIPBOARD, WNDCLASSEXW,
    };

    use super::windows;

    const WM_APP_TEST_PING: u32 = WM_APP + 0x299;
    const PING_REPLY: LRESULT = 0x5454_5950;

    static TEST_PING_RECEIVED: AtomicBool = AtomicBool::new(false);
    static TEST_DESTROY_CLIPBOARD_RECEIVED: AtomicBool = AtomicBool::new(false);

    struct OwnedTestWindow(HWND);

    impl Drop for OwnedTestWindow {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }

    unsafe extern "system" fn test_probe_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_APP_TEST_PING {
            TEST_PING_RECEIVED.store(true, Ordering::SeqCst);
            return PING_REPLY;
        }
        if msg == WM_DESTROYCLIPBOARD {
            TEST_DESTROY_CLIPBOARD_RECEIVED.store(true, Ordering::SeqCst);
            return 0;
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn utf16_nul(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create_test_message_window() -> OwnedTestWindow {
        let class_name = utf16_nul("TerraTTYClipboardTestProbeWindow");
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        let wc = WNDCLASSEXW {
            cbSize: mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(test_probe_wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name.as_ptr(),
            ..unsafe { mem::zeroed() }
        };
        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            let err = unsafe { GetLastError() };
            assert_eq!(
                err, ERROR_CLASS_ALREADY_EXISTS,
                "RegisterClassExW failed with error {err}"
            );
        }
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            )
        };
        assert!(!hwnd.is_null(), "CreateWindowExW for test probe failed");
        OwnedTestWindow(hwnd)
    }

    fn resolve_process_image_path_for_hwnd(hwnd: HWND) -> Option<String> {
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if tid == 0 || pid == 0 {
            return None;
        }
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(proc_handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        unsafe {
            let _ = CloseHandle(proc_handle);
        }
        if ok == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    #[test]
    fn windows_clipboard_owner_window_persists_across_threads_and_resolves_process() {
        let hwnd_first = thread::spawn(|| {
            windows::ensure_clipboard_owner_hwnd().expect("owner HWND from worker 1") as usize
        })
        .join()
        .expect("worker 1 joined");
        assert_ne!(hwnd_first, 0);
        assert_ne!(unsafe { IsWindow(hwnd_first as HWND) }, 0);

        let hwnd_second = thread::spawn(|| {
            windows::ensure_clipboard_owner_hwnd().expect("owner HWND from worker 2") as usize
        })
        .join()
        .expect("worker 2 joined");
        assert_eq!(hwnd_first, hwnd_second);

        let mut pid: u32 = 0;
        let tid = unsafe { GetWindowThreadProcessId(hwnd_first as HWND, &mut pid) };
        assert_ne!(tid, 0);
        assert_eq!(pid, std::process::id());

        let resolved_path = resolve_process_image_path_for_hwnd(hwnd_first as HWND)
            .expect("QueryFullProcessImageNameW must resolve owner HWND");
        let expected_exe = std::env::current_exe().expect("current_exe");
        assert_eq!(
            Path::new(&resolved_path).file_name(),
            expected_exe.file_name()
        );
    }

    #[test]
    fn windows_wait_pumps_interthread_sent_messages_without_deadlock() {
        TEST_PING_RECEIVED.store(false, Ordering::SeqCst);
        let probe = create_test_message_window();
        let probe_raw = probe.0 as usize;
        let event = Arc::new(windows::OwnedEvent::new().expect("create event"));
        let worker_event = Arc::clone(&event);

        let sender = thread::spawn(move || {
            let reply = unsafe { SendMessageW(probe_raw as HWND, WM_APP_TEST_PING, 0, 0) };
            worker_event.signal();
            reply
        });

        windows::wait_for_event_pumping_sent_messages(&event, Duration::from_secs(5))
            .expect("wait must dispatch SendMessageW without deadlocking");
        let reply = sender.join().expect("sender joined");
        assert_eq!(reply, PING_REPLY);
        assert!(TEST_PING_RECEIVED.load(Ordering::SeqCst));
    }

    #[test]
    #[ignore = "mutates live OS clipboard; run explicitly with --ignored during Win32 verification"]
    fn windows_real_clipboard_sets_verified_owner_and_roundtrips_unicode() {
        let sample_from_worker = "terratty-worker-copy \u{4e2d}\u{6587} \u{1f680}";
        let worker_copy = sample_from_worker.to_string();
        thread::spawn(move || {
            windows::write_clipboard_text(&worker_copy)
                .expect("write text to live Windows clipboard");
        })
        .join()
        .expect("writer thread joined");

        let expected_owner = windows::ensure_clipboard_owner_hwnd().expect("persistent owner HWND");
        let actual_owner = unsafe { GetClipboardOwner() };
        assert!(
            !actual_owner.is_null(),
            "GetClipboardOwner must be non-null"
        );
        assert_eq!(actual_owner, expected_owner);
        assert_ne!(unsafe { IsWindow(actual_owner) }, 0);

        let resolved_path = resolve_process_image_path_for_hwnd(actual_owner)
            .expect("clipboard owner HWND must resolve to process image path");
        let expected_exe = std::env::current_exe().expect("current_exe");
        assert_eq!(
            Path::new(&resolved_path).file_name(),
            expected_exe.file_name()
        );

        for excluded in [
            "ExcludeClipboardContentFromMonitorProcessing",
            "CanIncludeInClipboardHistory",
            "CanUploadClipboardContentToCloud",
        ] {
            let fmt_name = utf16_nul(excluded);
            let fmt = unsafe { RegisterClipboardFormatW(fmt_name.as_ptr()) };
            if fmt != 0 {
                assert_eq!(
                    unsafe { IsClipboardFormatAvailable(fmt) },
                    0,
                    "TerraTTY must not write privacy exclusion marker {excluded}"
                );
            }
        }

        assert_eq!(
            windows::read_clipboard_text()
                .expect("read clipboard text")
                .as_deref(),
            Some(sample_from_worker)
        );

        // Verify UI-thread WM_DESTROYCLIPBOARD handoff does not deadlock when the calling thread
        // previously owned the clipboard via another window.
        TEST_DESTROY_CLIPBOARD_RECEIVED.store(false, Ordering::SeqCst);
        let temp_owner = create_test_message_window();
        let mut opened = false;
        for _ in 0..16 {
            if unsafe { OpenClipboard(temp_owner.0) } != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(opened, "OpenClipboard(temp_owner) must succeed");
        assert_ne!(unsafe { EmptyClipboard() }, 0);
        unsafe {
            let _ = CloseClipboard();
        }
        assert_eq!(unsafe { GetClipboardOwner() }, temp_owner.0);

        let ui_sample = "terratty-ui-thread-copy";
        windows::write_clipboard_text(ui_sample).expect("write text from previous-owner thread");
        assert!(
            TEST_DESTROY_CLIPBOARD_RECEIVED.load(Ordering::SeqCst),
            "EmptyClipboard must deliver WM_DESTROYCLIPBOARD without deadlocking"
        );
        assert_eq!(unsafe { GetClipboardOwner() }, expected_owner);
        assert_eq!(
            windows::read_clipboard_text()
                .expect("read clipboard text")
                .as_deref(),
            Some(ui_sample)
        );
    }
}
