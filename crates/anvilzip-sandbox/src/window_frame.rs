//! Keeps the title bars of this process's windows in the application's theme.
//!
//! winit 0.30 applies a requested window theme without remembering it, so every
//! `WM_SETTINGCHANGE` puts the title bar back to the system theme. DWM also keeps the previous
//! caption colours after the dark-mode attribute changes, until the window is (de)activated.

#[cfg(windows)]
pub use windows::apply_own_caption_theme;

/// Window captions follow the theme by themselves outside Windows.
#[cfg(not(windows))]
pub fn apply_own_caption_theme(_dark: bool) {}

#[cfg(windows)]
mod windows {
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CWPRETSTRUCT, CallNextHookEx, EnumWindows, GWL_STYLE, GetForegroundWindow, GetWindowLongW,
        GetWindowThreadProcessId, HC_ACTION, IsWindowVisible, SendMessageW, SetWindowsHookExW,
        WH_CALLWNDPROCRET, WM_NCACTIVATE, WM_SETTINGCHANGE, WS_CAPTION,
    };
    use windows_sys::core::BOOL;

    thread_local! {
        static DARK: Cell<bool> = const { Cell::new(false) };
        static HOOKED: Cell<bool> = const { Cell::new(false) };
    }

    /// Gives every visible, captioned window of this process a dark or light title bar and
    /// keeps it that way across system setting changes.
    ///
    /// Must be called on the thread that owns the windows. Neither focus, position, size nor
    /// z-order change. Failures are only logged.
    pub fn apply_own_caption_theme(dark: bool) {
        DARK.set(dark);
        if !HOOKED.get() {
            HOOKED.set(hook_current_thread());
        }
        // SAFETY: `apply_to_visible` matches `WNDENUMPROC` and ignores the unused `lparam`.
        let enumerated = unsafe { EnumWindows(Some(apply_to_visible), 0) };
        if enumerated == 0 {
            // SAFETY: reads the calling thread's last error and touches no memory.
            let code = unsafe { GetLastError() };
            tracing::warn!(code, "could not enumerate windows to theme their frames");
        }
    }

    fn hook_current_thread() -> bool {
        // SAFETY: takes no arguments.
        let thread = unsafe { GetCurrentThreadId() };
        // SAFETY: `after_message` matches `HOOKPROC`; a hook on a thread of this process needs
        // no module handle, and Windows removes it when that thread exits.
        let hook = unsafe {
            SetWindowsHookExW(
                WH_CALLWNDPROCRET,
                Some(after_message),
                ptr::null_mut(),
                thread,
            )
        };
        if hook.is_null() {
            // SAFETY: reads the calling thread's last error and touches no memory.
            let code = unsafe { GetLastError() };
            tracing::warn!(
                code,
                "could not watch for setting changes to keep the frame theme"
            );
        }
        !hook.is_null()
    }

    /// Runs after the window procedure, so it has the last word over winit's handler.
    unsafe extern "system" fn after_message(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code.cast_unsigned() == HC_ACTION {
            // SAFETY: for `HC_ACTION` the `lparam` of this hook points to a `CWPRETSTRUCT`
            // that stays valid for the duration of the call.
            let sent = unsafe { &*(lparam as *const CWPRETSTRUCT) };
            if sent.message == WM_SETTINGCHANGE && is_own_captioned_window(sent.hwnd) {
                theme_caption(sent.hwnd);
            }
        }
        // SAFETY: passes the hook arguments on unchanged; the first parameter is ignored.
        unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
    }

    unsafe extern "system" fn apply_to_visible(window: HWND, _: LPARAM) -> BOOL {
        // SAFETY: a plain state query that accepts any window handle.
        if unsafe { IsWindowVisible(window) } != 0 && is_own_captioned_window(window) {
            theme_caption(window);
        }
        1
    }

    #[expect(clippy::cast_possible_truncation, reason = "the size of a `BOOL` is 4")]
    fn theme_caption(window: HWND) {
        let dark = BOOL::from(DARK.get());
        // SAFETY: `dark` outlives the call and the size passed is its own.
        let status = unsafe {
            DwmSetWindowAttribute(
                window,
                DWMWA_USE_IMMERSIVE_DARK_MODE.cast_unsigned(),
                (&raw const dark).cast::<c_void>(),
                size_of::<BOOL>() as u32,
            )
        };
        if status < 0 {
            tracing::warn!(status, "could not set the window frame theme");
        }
        // SAFETY: takes no arguments.
        let active = usize::from(unsafe { GetForegroundWindow() } == window);
        // Only the caption is told it flipped; the second message restores the real state.
        for state in [active ^ 1, active] {
            // SAFETY: the window belongs to this process and `WM_NCACTIVATE` carries no
            // pointers in either parameter.
            unsafe { SendMessageW(window, WM_NCACTIVATE, state, 0) };
        }
    }

    fn is_own_captioned_window(window: HWND) -> bool {
        let mut process_id = 0;
        // SAFETY: `process_id` outlives the call; a stale handle only yields zero.
        unsafe { GetWindowThreadProcessId(window, &raw mut process_id) };
        // SAFETY: takes no arguments.
        if process_id != unsafe { GetCurrentProcessId() } {
            return false;
        }
        // SAFETY: a plain state query that accepts any window handle.
        let style = unsafe { GetWindowLongW(window, GWL_STYLE) };
        style.cast_unsigned() & WS_CAPTION == WS_CAPTION
    }
}
