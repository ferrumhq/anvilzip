//! Extraction that happens inside `DoDragDrop`: runs it on another thread while this one stays
//! responsive to the system and shows the shell progress dialog.

use std::cell::OnceCell;
use std::ffi::c_void;
use std::io;
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{HINSTANCE, HWND};
use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_ESCAPE};
use windows_sys::Win32::UI::Shell::{
    CLSID_ProgressDialog, PDTIMER_RESET, PROGDLG_AUTOTIME, PROGDLG_MARQUEEPROGRESS,
    PROGDLG_NOMINIMIZE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IsWindow, MSG, PM_NOREMOVE, PM_QS_SENDMESSAGE, PeekMessageW,
};
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR};
use windows_sys::w;

use super::{ComPtr, UnknownVtbl, check_hr};
use crate::cancel::{CancelHandle, cancelled_error};
use crate::ipc::ExtractSummary;

const IID_IPROGRESSDIALOG: GUID = GUID::from_u128(0xEBBC_7C04_315E_11D2_B62F_0060_97DF_5BD4);
const IID_IOLEWINDOW: GUID = GUID::from_u128(0x0000_0114_0000_0000_C000_0000_0000_0046);

const WAIT_STEP: Duration = Duration::from_millis(50);
const DIALOG_DELAY: Duration = Duration::from_millis(500);
const DIALOG_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

#[repr(C)]
struct ProgressDialogVtbl {
    unknown: UnknownVtbl,
    start: unsafe extern "system" fn(*mut c_void, HWND, *mut c_void, u32, *const c_void) -> HRESULT,
    stop: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    set_title: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
    set_animation: unsafe extern "system" fn(*mut c_void, HINSTANCE, u32) -> HRESULT,
    has_user_cancelled: unsafe extern "system" fn(*mut c_void) -> BOOL,
    set_progress: unsafe extern "system" fn(*mut c_void, u32, u32) -> HRESULT,
    set_progress64: unsafe extern "system" fn(*mut c_void, u64, u64) -> HRESULT,
    set_line: unsafe extern "system" fn(*mut c_void, u32, PCWSTR, BOOL, *const c_void) -> HRESULT,
    set_cancel_msg: unsafe extern "system" fn(*mut c_void, PCWSTR, *const c_void) -> HRESULT,
    timer: unsafe extern "system" fn(*mut c_void, u32, *const c_void) -> HRESULT,
}

#[repr(C)]
struct OleWindowVtbl {
    unknown: UnknownVtbl,
    get_window: unsafe extern "system" fn(*mut c_void, *mut HWND) -> HRESULT,
}

fn log_failure(hr: HRESULT, what: &str) {
    if let Err(err) = check_hr(hr, what) {
        warn!(error = %err, "progress dialog update failed");
    }
}

/// The shell progress dialog, which runs on a thread of its own.
struct ProgressDialog {
    com: ComPtr,
    total_bytes: Option<u64>,
}

impl ProgressDialog {
    fn show(title: &str, total_bytes: Option<u64>) -> Result<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: Both GUIDs are valid for the call and `raw` receives the interface pointer.
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_ProgressDialog,
                ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IPROGRESSDIALOG,
                &raw mut raw,
            )
        };
        // SAFETY: On success `raw` is an owned reference to the requested interface.
        let com = unsafe { ComPtr::from_created(hr, raw, "CoCreateInstance(ProgressDialog)") }?;
        let dialog = Self { com, total_bytes };
        let title: Vec<u16> = title.encode_utf16().chain([0]).collect();
        let mode = if total_bytes.is_some() {
            PROGDLG_AUTOTIME
        } else {
            PROGDLG_MARQUEEPROGRESS
        };
        let this = dialog.com.as_ptr();
        // SAFETY: `this` is a live `IProgressDialog` and every string is NUL-terminated. No
        // owner window is passed: it would attach the dialog thread's input queue to this
        // thread, which does not process input while it waits.
        unsafe {
            let vtbl = dialog.vtbl();
            log_failure((vtbl.set_title)(this, w!("AnvilZip")), "SetTitle");
            log_failure(
                (vtbl.set_line)(this, 1, title.as_ptr(), 0, ptr::null()),
                "SetLine",
            );
            log_failure(
                (vtbl.set_cancel_msg)(this, w!("Cancelling\u{2026}"), ptr::null()),
                "SetCancelMsg",
            );
            check_hr(
                (vtbl.start)(
                    this,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    mode | PROGDLG_NOMINIMIZE,
                    ptr::null(),
                ),
                "StartProgressDialog",
            )?;
            log_failure((vtbl.timer)(this, PDTIMER_RESET, ptr::null()), "Timer");
        }
        Ok(dialog)
    }

    fn vtbl(&self) -> &ProgressDialogVtbl {
        // SAFETY: `com` was created for `IID_IPROGRESSDIALOG`, whose vtable this describes.
        unsafe { self.com.vtbl() }
    }

    fn set_written(&self, bytes: u64) {
        if let Some(total) = self.total_bytes {
            // SAFETY: `com` is a live `IProgressDialog`.
            let hr =
                unsafe { (self.vtbl().set_progress64)(self.com.as_ptr(), bytes.min(total), total) };
            log_failure(hr, "SetProgress64");
        }
    }

    fn cancel_clicked(&self) -> bool {
        // SAFETY: `com` is a live `IProgressDialog`.
        unsafe { (self.vtbl().has_user_cancelled)(self.com.as_ptr()) != 0 }
    }

    fn window(&self) -> Option<HWND> {
        // SAFETY: `com` is a live COM object, so its first three slots are `IUnknown`.
        let unknown: &UnknownVtbl = unsafe { self.com.vtbl() };
        let mut raw = ptr::null_mut();
        // SAFETY: The IID is valid for the call and `raw` receives the interface pointer.
        let hr =
            unsafe { (unknown.query_interface)(self.com.as_ptr(), &IID_IOLEWINDOW, &raw mut raw) };
        // SAFETY: On success `raw` is an owned reference to the requested interface.
        let ole_window = unsafe { ComPtr::from_created(hr, raw, "QueryInterface(IOleWindow)") }
            .inspect_err(|err| warn!(error = %err, "progress dialog window is unknown"))
            .ok()?;
        let mut window = ptr::null_mut();
        // SAFETY: `ole_window` is a live `IOleWindow` and `window` is a valid out-pointer.
        let hr = unsafe {
            let vtbl: &OleWindowVtbl = ole_window.vtbl();
            (vtbl.get_window)(ole_window.as_ptr(), &raw mut window)
        };
        (hr >= 0 && !window.is_null()).then_some(window)
    }
}

impl Drop for ProgressDialog {
    fn drop(&mut self) {
        let window = self.window();
        // SAFETY: `com` is a live `IProgressDialog`; stopping a dialog that never started is
        // allowed.
        let hr = unsafe { (self.vtbl().stop)(self.com.as_ptr()) };
        log_failure(hr, "StopProgressDialog");
        // The dialog closes on its own thread; wait so it never outlives the drag.
        let Some(window) = window else { return };
        let stopped = Instant::now();
        // SAFETY: `IsWindow` accepts any handle value.
        while unsafe { IsWindow(window) } != 0 && stopped.elapsed() < DIALOG_CLOSE_TIMEOUT {
            answer_sent_messages();
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Delivers messages other threads wait on, which also keeps the window from being reported as
/// hung. Input stays queued: dispatching it could change the drop target under OLE.
fn answer_sent_messages() {
    let mut message = MaybeUninit::<MSG>::uninit();
    // SAFETY: `message` is a valid out-pointer and is never read.
    unsafe {
        PeekMessageW(
            message.as_mut_ptr(),
            ptr::null_mut(),
            0,
            0,
            PM_NOREMOVE | PM_QS_SENDMESSAGE,
        );
    }
}

/// Whether Escape is down now or was pressed since the previous call.
fn escape_pressed() -> bool {
    // SAFETY: Only queries the keyboard state.
    unsafe { GetAsyncKeyState(i32::from(VK_ESCAPE)) != 0 }
}

fn wait_for<T>(
    worker: &ScopedJoinHandle<'_, T>,
    title: &str,
    total_bytes: Option<u64>,
    written: &AtomicU64,
    cancel: &CancelHandle,
) {
    let started = Instant::now();
    // Forgets a press that happened before this extraction.
    escape_pressed();
    let dialog = OnceCell::new();
    while !worker.is_finished() {
        answer_sent_messages();
        if started.elapsed() >= DIALOG_DELAY {
            dialog.get_or_init(|| {
                ProgressDialog::show(title, total_bytes)
                    .inspect_err(|err| warn!(error = %err, "extracting without a progress dialog"))
                    .ok()
            });
        }
        let shown = dialog.get().and_then(Option::as_ref);
        if let Some(shown) = shown {
            shown.set_written(written.load(Ordering::Relaxed));
        }
        let requested = escape_pressed() || shown.is_some_and(ProgressDialog::cancel_clicked);
        if requested && !cancel.is_cancelled() {
            cancel.cancel();
        }
        thread::sleep(WAIT_STEP);
    }
}

pub(in crate::drag_out) fn run<T, F>(
    title: &str,
    total_bytes: Option<u64>,
    cancel: &CancelHandle,
    work: F,
) -> Result<T>
where
    T: Send,
    F: FnOnce(&mut dyn FnMut(ExtractSummary)) -> Result<T> + Send,
{
    let written = AtomicU64::new(0);
    let written = &written;
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("anvilzip-drag-extract".to_owned())
            .spawn_scoped(scope, move || {
                work(&mut |summary: ExtractSummary| {
                    written.store(summary.bytes_written, Ordering::Relaxed);
                })
            })?;
        wait_for(&worker, title, total_bytes, written, cancel);
        let result = worker.join().map_err(|_| {
            AnvilZipError::Io(io::Error::other("drag-out extraction thread panicked"))
        })?;
        // A request that arrived as the work finished still has to stop the drop.
        if cancel.is_cancelled() {
            return Err(cancelled_error());
        }
        result
    })
}
