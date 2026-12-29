//! Repaints the title bars of this process's own windows.
//!
//! DWM keeps the previous caption colours after the dark-mode attribute of a window changes,
//! until the window is activated or deactivated. A frame-changed `SetWindowPos` is not enough.

#[cfg(windows)]
pub use windows::redraw_own_window_frames;

/// Window captions follow the theme by themselves outside Windows.
#[cfg(not(windows))]
pub fn redraw_own_window_frames() {}

#[cfg(windows)]
mod windows {
    use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM};
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GWL_STYLE, GetForegroundWindow, GetWindowLongW, GetWindowThreadProcessId,
        IsWindowVisible, SendMessageW, WM_NCACTIVATE, WS_CAPTION,
    };
    use windows_sys::core::BOOL;

    /// Makes DWM redraw the caption of every visible, captioned window of this process.
    ///
    /// Neither focus, position, size nor z-order change. Failures are only logged.
    pub fn redraw_own_window_frames() {
        // SAFETY: `redraw_frame` matches `WNDENUMPROC` and ignores the unused `lparam`.
        let enumerated = unsafe { EnumWindows(Some(redraw_frame), 0) };
        if enumerated == 0 {
            // SAFETY: reads the calling thread's last error and touches no memory.
            let code = unsafe { GetLastError() };
            tracing::warn!(code, "could not enumerate windows to redraw their frames");
        }
    }

    unsafe extern "system" fn redraw_frame(window: HWND, _: LPARAM) -> BOOL {
        if is_own_captioned_window(window) {
            // SAFETY: takes no arguments.
            let active = usize::from(unsafe { GetForegroundWindow() } == window);
            // Only the caption is told it flipped; the second message restores the real state.
            for state in [active ^ 1, active] {
                // SAFETY: the window belongs to this process and `WM_NCACTIVATE` carries no
                // pointers in either parameter.
                unsafe { SendMessageW(window, WM_NCACTIVATE, state, 0) };
            }
        }
        1
    }

    fn is_own_captioned_window(window: HWND) -> bool {
        let mut process_id = 0;
        // SAFETY: `process_id` outlives the call; a stale handle only yields zero.
        unsafe { GetWindowThreadProcessId(window, &raw mut process_id) };
        // SAFETY: takes no arguments.
        if process_id != unsafe { GetCurrentProcessId() } {
            return false;
        }
        // SAFETY: plain state queries that accept any window handle.
        let (visible, style) =
            unsafe { (IsWindowVisible(window), GetWindowLongW(window, GWL_STYLE)) };
        visible != 0 && style.cast_unsigned() & WS_CAPTION == WS_CAPTION
    }
}
