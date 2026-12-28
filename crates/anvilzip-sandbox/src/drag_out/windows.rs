mod overlay;
pub(super) mod progress;
mod shell;

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::io;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, Ordering};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, E_NOINTERFACE, E_POINTER,
    HWND, LPARAM, POINT, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows_sys::Win32::System::Ole::{
    CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_MOVE, DROPEFFECT_NONE, DoDragDrop,
    OleInitialize, OleUninitialize,
};
use windows_sys::Win32::System::SystemServices::{MK_CONTROL, MK_LBUTTON};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetActiveWindow, GetCapture};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, IDC_ARROW, LoadCursorW, PostMessageW, SetCursor, WM_LBUTTONUP,
};
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR};
use windows_sys::w;

use self::overlay::SelfHover;
use self::shell::DataObject;
use super::{DragOutEffects, DragOutOutcome, DragRequest, encode_dropfiles_payload};

const IID_IUNKNOWN: GUID = GUID::from_u128(0x0000_0000_0000_0000_C000_0000_0000_0046);
const IID_IDROPSOURCE: GUID = GUID::from_u128(0x0000_0121_0000_0000_C000_0000_0000_0046);

#[repr(C)]
pub(crate) struct UnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

pub(crate) fn check_hr(hr: HRESULT, what: &str) -> Result<()> {
    if hr >= 0 {
        return Ok(());
    }
    Err(AnvilZipError::Io(io::Error::other(format!(
        "{what} failed with HRESULT 0x{hr:08X}"
    ))))
}

/// One owned reference to a COM object provided by the system.
pub(crate) struct ComPtr(NonNull<c_void>);

impl ComPtr {
    /// # Safety
    ///
    /// When `hr` is a success code, `raw` must be an owned COM interface pointer or null.
    pub(crate) unsafe fn from_created(hr: HRESULT, raw: *mut c_void, what: &str) -> Result<Self> {
        check_hr(hr, what)?;
        NonNull::new(raw).map(Self).ok_or_else(|| {
            AnvilZipError::Io(io::Error::other(format!("{what} returned no interface")))
        })
    }

    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    /// # Safety
    ///
    /// `T` must describe a prefix of the object's vtable.
    pub(crate) unsafe fn vtbl<T>(&self) -> &T {
        // SAFETY: A COM object starts with a pointer to its vtable, which outlives the object.
        unsafe { &**self.0.as_ptr().cast::<*const T>() }
    }
}

impl Drop for ComPtr {
    fn drop(&mut self) {
        // SAFETY: Every COM vtable starts with `IUnknown`; this releases the owned reference.
        unsafe { (self.vtbl::<UnknownVtbl>().release)(self.as_ptr()) };
    }
}

trait ComRefCount {
    fn ref_count(&self) -> &AtomicU32;
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe fn com_query_interface<T: ComRefCount>(
    this: *mut c_void,
    riid: *const GUID,
    ppv_object: *mut *mut c_void,
    interface_iid: &GUID,
) -> HRESULT {
    if riid.is_null() || ppv_object.is_null() {
        return E_POINTER;
    }
    // SAFETY: Caller checked `ppv_object` and `riid` are non-null COM pointers.
    unsafe {
        *ppv_object = ptr::null_mut();
        let iid = &*riid;
        if guid_eq(iid, &IID_IUNKNOWN) || guid_eq(iid, interface_iid) {
            com_add_ref::<T>(this);
            *ppv_object = this;
            S_OK
        } else {
            E_NOINTERFACE
        }
    }
}

unsafe fn com_add_ref<T: ComRefCount>(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a valid live heap-allocated COM object of type `T`.
    let obj = unsafe { &*this.cast::<T>() };
    obj.ref_count()
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1)
}

unsafe fn com_release<T: ComRefCount>(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a valid live heap-allocated COM object of type `T`.
    let obj = unsafe { &*this.cast::<T>() };
    let prev = obj.ref_count().fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        // SAFETY: Refcount reached zero after Acquire fence; reclaiming `Box::into_raw`.
        unsafe {
            drop(Box::from_raw(this.cast::<T>()));
        }
        0
    } else {
        prev.saturating_sub(1)
    }
}

struct OleGuard;

impl OleGuard {
    fn acquire() -> Result<Self> {
        // SAFETY: OleInitialize is called on the GUI STA thread with a null reserved pointer.
        let hr = unsafe { OleInitialize(ptr::null_mut()) };
        if hr == S_OK || hr == S_FALSE {
            return Ok(Self);
        }
        if hr == RPC_E_CHANGED_MODE {
            return Err(AnvilZipError::Io(io::Error::other(
                "OLE drag-and-drop unavailable: thread initialized in incompatible COM apartment mode",
            )));
        }
        check_hr(hr, "OleInitialize").map(|()| Self)
    }
}

impl Drop for OleGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with a successful OleInitialize (S_OK or S_FALSE) on the same thread.
        unsafe {
            OleUninitialize();
        }
    }
}

fn register_format(name: PCWSTR) -> Result<u16> {
    // SAFETY: `name` is a static NUL-terminated UTF-16 literal built by `w!`.
    let format = unsafe { RegisterClipboardFormatW(name) };
    u16::try_from(format)
        .ok()
        .filter(|&format| format != 0)
        .ok_or_else(|| AnvilZipError::Io(io::Error::other("RegisterClipboardFormatW failed")))
}

fn cursor_pos() -> Option<POINT> {
    let mut point = POINT { x: 0, y: 0 };
    // SAFETY: `point` is a valid out-pointer.
    (unsafe { GetCursorPos(&raw mut point) } != 0).then_some(point)
}

type Materialize<'a> = Box<dyn FnOnce() -> Result<()> + 'a>;

enum Step<'a> {
    Continue,
    Cancel,
    Drop(Option<Materialize<'a>>),
}

/// State of one drag, owned by the `start_os_file_drag` stack frame and reached by the drop
/// source callbacks on the same thread.
struct DragSession<'a> {
    hover: SelfHover<'a>,
    materialize: Option<Materialize<'a>>,
    materializing: bool,
    last_effect: DROPEFFECT,
    released_on_self: Option<(Option<usize>, bool)>,
    error: Option<AnvilZipError>,
}

impl<'a> DragSession<'a> {
    fn step(&mut self, escape: bool, key_state: u32) -> Step<'a> {
        if self.materializing {
            return Step::Continue;
        }
        if escape {
            self.hover.leave();
            return Step::Cancel;
        }
        let ctrl = (key_state & MK_CONTROL) != 0;
        let pointer = cursor_pos();
        let over_self = pointer.and_then(|screen| self.hover.client_point(screen));
        if (key_state & MK_LBUTTON) != 0 {
            match pointer.zip(over_self) {
                Some((screen, client)) => self.hover.update(screen, client, ctrl),
                None => self.hover.leave(),
            }
            return Step::Continue;
        }
        self.hover.leave();
        if let Some(client) = over_self {
            // Cancelling keeps the drop away from the window's own drop target.
            self.released_on_self = Some((self.hover.zone_at(client), ctrl));
            return Step::Cancel;
        }
        if self.last_effect == DROPEFFECT_NONE {
            return Step::Cancel;
        }
        self.materializing = true;
        Step::Drop(self.materialize.take())
    }
}

#[repr(C)]
struct DropSourceVtbl {
    unknown: UnknownVtbl,
    query_continue_drag: unsafe extern "system" fn(*mut c_void, BOOL, u32) -> HRESULT,
    give_feedback: unsafe extern "system" fn(*mut c_void, DROPEFFECT) -> HRESULT,
}

#[repr(C)]
struct DropSource {
    vtbl: *const DropSourceVtbl,
    ref_count: AtomicU32,
    session: Cell<*const c_void>,
}

impl ComRefCount for DropSource {
    fn ref_count(&self) -> &AtomicU32 {
        &self.ref_count
    }
}

static DROP_SOURCE_VTBL: DropSourceVtbl = DropSourceVtbl {
    unknown: UnknownVtbl {
        query_interface: drop_source_qi,
        add_ref: drop_source_add_ref,
        release: drop_source_release,
    },
    query_continue_drag: drop_source_query_continue,
    give_feedback: drop_source_give_feedback,
};

unsafe extern "system" fn drop_source_qi(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    // SAFETY: `this` is a live `DropSource` COM pointer.
    unsafe { com_query_interface::<DropSource>(this, riid, ppv, &IID_IDROPSOURCE) }
}

unsafe extern "system" fn drop_source_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `DropSource` COM pointer.
    unsafe { com_add_ref::<DropSource>(this) }
}

unsafe extern "system" fn drop_source_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `DropSource` COM pointer.
    unsafe { com_release::<DropSource>(this) }
}

/// # Safety
///
/// `this` must be a live `DropSource` whose session pointer is null or points to the
/// `RefCell<DragSession>` of a `start_os_file_drag` frame that has not returned.
unsafe fn session_of<'s, 'a>(this: *mut c_void) -> Option<&'s RefCell<DragSession<'a>>> {
    // SAFETY: Guaranteed by the caller; `DropSourceGuard` nulls the pointer before the frame ends.
    unsafe {
        (*this.cast::<DropSource>())
            .session
            .get()
            .cast::<RefCell<DragSession<'a>>>()
            .as_ref()
    }
}

unsafe extern "system" fn drop_source_query_continue(
    this: *mut c_void,
    f_escape_pressed: BOOL,
    grf_key_state: u32,
) -> HRESULT {
    // SAFETY: OLE calls this on a live drop source during `DoDragDrop`.
    let Some(session) = (unsafe { session_of(this) }) else {
        return DRAGDROP_S_CANCEL;
    };
    let materialize = {
        let Ok(mut state) = session.try_borrow_mut() else {
            return S_OK;
        };
        match state.step(f_escape_pressed != 0, grf_key_state) {
            Step::Continue => return S_OK,
            Step::Cancel => return DRAGDROP_S_CANCEL,
            Step::Drop(materialize) => materialize,
        }
    };
    // Runs without holding the borrow: the work may pump messages that re-enter OLE.
    if let Some(materialize) = materialize
        && let Err(err) = materialize()
    {
        if let Ok(mut state) = session.try_borrow_mut() {
            state.error = Some(err);
        } else {
            warn!(error = %err, "drag-out preparation failed during a re-entrant call");
        }
        return DRAGDROP_S_CANCEL;
    }
    DRAGDROP_S_DROP
}

unsafe extern "system" fn drop_source_give_feedback(
    this: *mut c_void,
    effect: DROPEFFECT,
) -> HRESULT {
    // SAFETY: OLE calls this on a live drop source during `DoDragDrop`.
    let Some(session) = (unsafe { session_of(this) }) else {
        return DRAGDROP_S_USEDEFAULTCURSORS;
    };
    let Ok(mut state) = session.try_borrow_mut() else {
        return DRAGDROP_S_USEDEFAULTCURSORS;
    };
    state.last_effect = effect;
    if cursor_pos()
        .and_then(|screen| state.hover.client_point(screen))
        .is_none()
    {
        return DRAGDROP_S_USEDEFAULTCURSORS;
    }
    // The window's own drop target accepts any file, which would show a false "+" cursor.
    // SAFETY: Loading and setting a predefined system cursor.
    unsafe { SetCursor(LoadCursorW(ptr::null_mut(), IDC_ARROW)) };
    S_OK
}

struct DropSourceGuard(*mut DropSource);

impl DropSourceGuard {
    fn new(session: &RefCell<DragSession<'_>>) -> Self {
        Self(Box::into_raw(Box::new(DropSource {
            vtbl: &raw const DROP_SOURCE_VTBL,
            ref_count: AtomicU32::new(1),
            session: Cell::new(ptr::from_ref(session).cast::<c_void>()),
        })))
    }
}

impl Drop for DropSourceGuard {
    fn drop(&mut self) {
        // SAFETY: The guard owns one reference. The session is detached first so a lingering
        // COM reference cannot observe the caller's stack.
        unsafe {
            (*self.0).session.set(ptr::null());
            drop_source_release(self.0.cast::<c_void>());
        }
    }
}

fn source_window() -> Result<HWND> {
    // SAFETY: Both calls only query the calling thread's input state.
    let window = unsafe {
        let captured = GetCapture();
        if captured.is_null() {
            GetActiveWindow()
        } else {
            captured
        }
    };
    // Without it a release over our own window would drop into ourselves.
    if window.is_null() {
        return Err(AnvilZipError::Io(io::Error::other(
            "no window to drag files from",
        )));
    }
    Ok(window)
}

/// OLE consumes the button release, which would leave the window's button and mouse capture
/// stuck in the pressed state.
fn post_button_release(window: HWND) {
    let mut point = cursor_pos().unwrap_or(POINT { x: 0, y: 0 });
    // SAFETY: `point` is a valid in/out pointer and `window` belongs to this thread.
    unsafe {
        ScreenToClient(window, &raw mut point);
        let packed = (point.x.cast_unsigned() & 0xFFFF) | (point.y.cast_unsigned() << 16);
        if PostMessageW(window, WM_LBUTTONUP, 0, packed.cast_signed() as LPARAM) == 0 {
            warn!(error = %io::Error::last_os_error(), "failed to post the button release");
        }
    }
}

fn data_object(paths: &[std::path::PathBuf], effects: DragOutEffects) -> Result<DataObject> {
    let data = DataObject::create()?;
    data.set_bytes(CF_HDROP, &encode_dropfiles_payload(paths))?;
    if effects == DragOutEffects::CopyOnly {
        data.set_bytes(
            register_format(w!("Preferred DropEffect"))?,
            &DROPEFFECT_COPY.to_le_bytes(),
        )?;
    }
    Ok(data)
}

pub(super) fn start_os_file_drag(request: DragRequest<'_>) -> Result<DragOutOutcome> {
    let DragRequest {
        paths,
        first_is_dir,
        effects,
        zones,
        highlight_rgb,
        materialize,
    } = request;
    let Some(first) = paths.first() else {
        return Ok(DragOutOutcome::Cancelled);
    };
    let _ole = OleGuard::acquire()?;
    let window = source_window()?;
    let data = data_object(&paths, effects)?;
    if let Err(err) = shell::attach_drag_image(&data, first, first_is_dir) {
        warn!(error = %err, "dragging without an image");
    }
    let session = RefCell::new(DragSession {
        hover: SelfHover::new(window, &data, zones, highlight_rgb),
        materialize,
        materializing: false,
        last_effect: DROPEFFECT_NONE,
        released_on_self: None,
        error: None,
    });
    let source = DropSourceGuard::new(&session);
    let allowed = match effects {
        DragOutEffects::CopyOnly => DROPEFFECT_COPY,
        DragOutEffects::CopyOrMove => DROPEFFECT_COPY | DROPEFFECT_MOVE,
    };
    let mut effect: DROPEFFECT = DROPEFFECT_NONE;
    // SAFETY: OLE is initialized on this thread by `_ole`, and `data`/`source` are live
    // `IDataObject` and `IDropSource` pointers.
    let hr = unsafe {
        DoDragDrop(
            data.as_ptr(),
            source.0.cast::<c_void>(),
            allowed,
            &raw mut effect,
        )
    };
    drop(source);
    post_button_release(window);

    let mut session = session.into_inner();
    session.hover.leave();
    if let Some(err) = session.error {
        return Err(err);
    }
    if let Some((zone, copy)) = session.released_on_self {
        return Ok(DragOutOutcome::ReleasedOnSelf { zone, copy });
    }
    if hr == DRAGDROP_S_DROP {
        if (effect & DROPEFFECT_MOVE) != 0 {
            return Ok(DragOutOutcome::Moved);
        }
        if effect != DROPEFFECT_NONE {
            return Ok(DragOutOutcome::Copied);
        }
    } else if hr < 0 && hr != DRAGDROP_S_CANCEL {
        warn!(
            hr = format_args!("0x{hr:08X}"),
            "DoDragDrop returned error HRESULT"
        );
    }
    Ok(DragOutOutcome::Cancelled)
}
