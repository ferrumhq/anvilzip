use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::io;
use std::path::PathBuf;
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{
    DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, DV_E_FORMATETC, E_FAIL,
    E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_OUTOFMEMORY, E_POINTER, GlobalFree, HGLOBAL,
    OLE_E_ADVISENOTSUPPORTED, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows_sys::Win32::System::Com::{
    DATADIR_GET, DVASPECT_CONTENT, FORMATETC, STGMEDIUM, STGMEDIUM_0, TYMED_HGLOBAL, TYMED_NULL,
};
use windows_sys::Win32::System::DataExchange::RegisterClipboardFormatW;
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::{
    CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_MOVE, DROPEFFECT_NONE, DoDragDrop,
    OleInitialize, OleUninitialize,
};
use windows_sys::Win32::System::SystemServices::MK_LBUTTON;
use windows_sys::core::{BOOL, GUID, HRESULT};
use windows_sys::w;

use super::{DragOutEffects, DragOutOutcome, DragOutSource, encode_dropfiles_payload};

const IID_IUNKNOWN: GUID = GUID::from_u128(0x0000_0000_0000_0000_C000_0000_0000_0046);
const IID_IDROPSOURCE: GUID = GUID::from_u128(0x0000_0121_0000_0000_C000_0000_0000_0046);
const IID_IDATAOBJECT: GUID = GUID::from_u128(0x0000_010E_0000_0000_C000_0000_0000_0046);
const IID_IENUMFORMATETC: GUID = GUID::from_u128(0x0000_0103_0000_0000_C000_0000_0000_0046);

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
        let msg = if hr == RPC_E_CHANGED_MODE {
            "OLE drag-and-drop unavailable: thread initialized in incompatible COM apartment mode"
                .to_owned()
        } else {
            format!("OleInitialize failed with HRESULT 0x{hr:08X}")
        };
        Err(AnvilZipError::Io(io::Error::other(msg)))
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

fn register_preferred_drop_effect_cf() -> u16 {
    // SAFETY: `w!` produces a static NUL-terminated UTF-16 string literal.
    let cf = unsafe { RegisterClipboardFormatW(w!("Preferred DropEffect")) };
    u16::try_from(cf).unwrap_or(0)
}

fn make_formatetc(cf: u16) -> FORMATETC {
    FORMATETC {
        cfFormat: cf,
        ptd: ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT,
        lindex: -1,
        tymed: TYMED_HGLOBAL as u32,
    }
}

fn matches_hglobal_format(fmt: &FORMATETC, cf: u16) -> bool {
    fmt.cfFormat == cf
        && (fmt.dwAspect & DVASPECT_CONTENT) != 0
        && (fmt.tymed & (TYMED_HGLOBAL as u32)) != 0
        && (fmt.lindex == -1 || fmt.lindex == 0)
}

fn alloc_hglobal_from_bytes(bytes: &[u8]) -> std::result::Result<HGLOBAL, HRESULT> {
    // SAFETY: GlobalAlloc returns a movable HGLOBAL of `bytes.len()` bytes or null on OOM.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len()) };
    if hmem.is_null() {
        return Err(E_OUTOFMEMORY);
    }
    // SAFETY: `hmem` is a valid non-null movable HGLOBAL allocated above.
    let locked = unsafe { GlobalLock(hmem) };
    if locked.is_null() {
        // SAFETY: `hmem` is unlocked and owned by us; free it to prevent leaks.
        unsafe {
            GlobalFree(hmem);
        }
        return Err(E_OUTOFMEMORY);
    }
    // SAFETY: `locked` points to `bytes.len()` writable bytes; buffers do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), locked.cast::<u8>(), bytes.len());
        GlobalUnlock(hmem);
    }
    Ok(hmem)
}

#[repr(C)]
struct DropSourceVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    query_continue_drag: unsafe extern "system" fn(*mut c_void, BOOL, u32) -> HRESULT,
    give_feedback: unsafe extern "system" fn(*mut c_void, DROPEFFECT) -> HRESULT,
}

#[repr(C)]
struct DropSource {
    vtbl: *const DropSourceVtbl,
    ref_count: AtomicU32,
}

impl ComRefCount for DropSource {
    fn ref_count(&self) -> &AtomicU32 {
        &self.ref_count
    }
}

static DROP_SOURCE_VTBL: DropSourceVtbl = DropSourceVtbl {
    query_interface: drop_source_qi,
    add_ref: drop_source_add_ref,
    release: drop_source_release,
    query_continue_drag: drop_source_query_continue,
    give_feedback: drop_source_give_feedback,
};

impl DropSource {
    fn new_raw() -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const DROP_SOURCE_VTBL,
            ref_count: AtomicU32::new(1),
        }))
    }
}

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

unsafe extern "system" fn drop_source_query_continue(
    _this: *mut c_void,
    f_escape_pressed: BOOL,
    grf_key_state: u32,
) -> HRESULT {
    if f_escape_pressed != 0 {
        DRAGDROP_S_CANCEL
    } else if (grf_key_state & MK_LBUTTON) == 0 {
        DRAGDROP_S_DROP
    } else {
        S_OK
    }
}

unsafe extern "system" fn drop_source_give_feedback(
    _this: *mut c_void,
    _dw_effect: DROPEFFECT,
) -> HRESULT {
    DRAGDROP_S_USEDEFAULTCURSORS
}

#[repr(C)]
struct EnumFormatEtcVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    next: unsafe extern "system" fn(*mut c_void, u32, *mut FORMATETC, *mut u32) -> HRESULT,
    skip: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    clone: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct EnumFormatEtc {
    vtbl: *const EnumFormatEtcVtbl,
    ref_count: AtomicU32,
    formats: Vec<FORMATETC>,
    index: Cell<usize>,
}

impl ComRefCount for EnumFormatEtc {
    fn ref_count(&self) -> &AtomicU32 {
        &self.ref_count
    }
}

static ENUM_FORMAT_ETC_VTBL: EnumFormatEtcVtbl = EnumFormatEtcVtbl {
    query_interface: enum_qi,
    add_ref: enum_add_ref,
    release: enum_release,
    next: enum_next,
    skip: enum_skip,
    reset: enum_reset,
    clone: enum_clone,
};

impl EnumFormatEtc {
    fn new_raw(formats: Vec<FORMATETC>, index: usize) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const ENUM_FORMAT_ETC_VTBL,
            ref_count: AtomicU32::new(1),
            formats,
            index: Cell::new(index),
        }))
    }
}

unsafe extern "system" fn enum_qi(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    // SAFETY: `this` is a live `EnumFormatEtc` COM pointer.
    unsafe { com_query_interface::<EnumFormatEtc>(this, riid, ppv, &IID_IENUMFORMATETC) }
}

unsafe extern "system" fn enum_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `EnumFormatEtc` COM pointer.
    unsafe { com_add_ref::<EnumFormatEtc>(this) }
}

unsafe extern "system" fn enum_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `EnumFormatEtc` COM pointer.
    unsafe { com_release::<EnumFormatEtc>(this) }
}

unsafe extern "system" fn enum_next(
    this: *mut c_void,
    celt: u32,
    rgelt: *mut FORMATETC,
    pcelt_fetched: *mut u32,
) -> HRESULT {
    if rgelt.is_null() {
        return E_POINTER;
    }
    if celt > 1 && pcelt_fetched.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `this` is a valid live `EnumFormatEtc` COM pointer.
    let obj = unsafe { &*this.cast::<EnumFormatEtc>() };
    let start = obj.index.get();
    let count = obj.formats.len().saturating_sub(start).min(celt as usize);
    for offset in 0..count {
        // SAFETY: Caller guarantees `rgelt` has room for `celt >= count` `FORMATETC` values.
        unsafe {
            ptr::write(rgelt.add(offset), obj.formats[start + offset]);
        }
    }
    obj.index.set(start + count);
    if !pcelt_fetched.is_null() {
        // SAFETY: Non-null out-parameter checked above.
        unsafe {
            *pcelt_fetched = u32::try_from(count).unwrap_or(u32::MAX);
        }
    }
    if count == celt as usize {
        S_OK
    } else {
        S_FALSE
    }
}

unsafe extern "system" fn enum_skip(this: *mut c_void, celt: u32) -> HRESULT {
    // SAFETY: `this` is a valid live `EnumFormatEtc` COM pointer.
    let obj = unsafe { &*this.cast::<EnumFormatEtc>() };
    let start = obj.index.get();
    let step = celt as usize;
    if step <= obj.formats.len().saturating_sub(start) {
        obj.index.set(start + step);
        S_OK
    } else {
        obj.index.set(obj.formats.len());
        S_FALSE
    }
}

unsafe extern "system" fn enum_reset(this: *mut c_void) -> HRESULT {
    // SAFETY: `this` is a valid live `EnumFormatEtc` COM pointer.
    unsafe { &*this.cast::<EnumFormatEtc>() }.index.set(0);
    S_OK
}

unsafe extern "system" fn enum_clone(this: *mut c_void, ppenum: *mut *mut c_void) -> HRESULT {
    if ppenum.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` is a valid live `EnumFormatEtc` and `ppenum` is non-null.
    unsafe {
        let obj = &*this.cast::<EnumFormatEtc>();
        *ppenum = EnumFormatEtc::new_raw(obj.formats.clone(), obj.index.get()).cast::<c_void>();
    }
    S_OK
}

#[repr(C)]
struct DataObjectVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    get_data_here:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    query_get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC) -> HRESULT,
    get_canonical_format_etc:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut FORMATETC) -> HRESULT,
    set_data:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *const STGMEDIUM, BOOL) -> HRESULT,
    enum_format_etc: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
    d_advise: unsafe extern "system" fn(
        *mut c_void,
        *const FORMATETC,
        u32,
        *mut c_void,
        *mut u32,
    ) -> HRESULT,
    d_unadvise: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    enum_d_advise: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
}

type LazySourceFn = unsafe fn(*mut c_void) -> Option<Result<Vec<PathBuf>>>;

#[repr(C)]
struct FileDataObject {
    vtbl: *const DataObjectVtbl,
    ref_count: AtomicU32,
    effects: DragOutEffects,
    preferred_effect_cf: u16,
    lazy_ctx: Cell<*mut c_void>,
    lazy_fn: LazySourceFn,
    cached_payload: RefCell<Option<std::result::Result<Vec<u8>, ()>>>,
    error_slot: Rc<RefCell<Option<AnvilZipError>>>,
}

impl ComRefCount for FileDataObject {
    fn ref_count(&self) -> &AtomicU32 {
        &self.ref_count
    }
}

static FILE_DATA_OBJECT_VTBL: DataObjectVtbl = DataObjectVtbl {
    query_interface: data_qi,
    add_ref: data_add_ref,
    release: data_release,
    get_data: data_get_data,
    get_data_here: data_get_data_here,
    query_get_data: data_query_get_data,
    get_canonical_format_etc: data_get_canonical,
    set_data: data_set_data,
    enum_format_etc: data_enum_format_etc,
    d_advise: data_d_advise,
    d_unadvise: data_d_unadvise,
    enum_d_advise: data_enum_d_advise,
};

impl FileDataObject {
    fn new_raw(
        effects: DragOutEffects,
        preferred_effect_cf: u16,
        lazy_ctx: *mut c_void,
        lazy_fn: LazySourceFn,
        error_slot: Rc<RefCell<Option<AnvilZipError>>>,
    ) -> *mut Self {
        Box::into_raw(Box::new(Self {
            vtbl: &raw const FILE_DATA_OBJECT_VTBL,
            ref_count: AtomicU32::new(1),
            effects,
            preferred_effect_cf,
            lazy_ctx: Cell::new(lazy_ctx),
            lazy_fn,
            cached_payload: RefCell::new(None),
            error_slot,
        }))
    }

    fn supports_preferred_effect(&self) -> bool {
        self.effects == DragOutEffects::CopyOnly && self.preferred_effect_cf != 0
    }

    fn resolve_hdrop_bytes(&self) -> std::result::Result<Vec<u8>, HRESULT> {
        if let Some(cached) = self.cached_payload.borrow().as_ref() {
            return match cached {
                Ok(bytes) => Ok(bytes.clone()),
                Err(()) => Err(E_FAIL),
            };
        }
        // Detach the stack-bound source pointer before invoking the closure so re-entrant
        // queries cannot double-borrow or invoke the `FnOnce` twice.
        let ctx = self.lazy_ctx.replace(ptr::null_mut());
        if ctx.is_null() {
            *self.cached_payload.borrow_mut() = Some(Err(()));
            return Err(E_FAIL);
        }
        // SAFETY: `ctx` stays live until `DragComGuard` clears `lazy_ctx` after `DoDragDrop`.
        let outcome = unsafe { (self.lazy_fn)(ctx) };
        match outcome {
            Some(Ok(paths)) => {
                let payload = encode_dropfiles_payload(&paths);
                *self.cached_payload.borrow_mut() = Some(Ok(payload.clone()));
                Ok(payload)
            }
            Some(Err(err)) => {
                *self.error_slot.borrow_mut() = Some(err);
                *self.cached_payload.borrow_mut() = Some(Err(()));
                Err(E_FAIL)
            }
            None => {
                *self.cached_payload.borrow_mut() = Some(Err(()));
                Err(E_FAIL)
            }
        }
    }
}

unsafe extern "system" fn data_qi(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    // SAFETY: `this` is a live `FileDataObject` COM pointer.
    unsafe { com_query_interface::<FileDataObject>(this, riid, ppv, &IID_IDATAOBJECT) }
}

unsafe extern "system" fn data_add_ref(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `FileDataObject` COM pointer.
    unsafe { com_add_ref::<FileDataObject>(this) }
}

unsafe extern "system" fn data_release(this: *mut c_void) -> u32 {
    // SAFETY: `this` is a live `FileDataObject` COM pointer.
    unsafe { com_release::<FileDataObject>(this) }
}

unsafe extern "system" fn data_query_get_data(
    this: *mut c_void,
    pformatetc: *const FORMATETC,
) -> HRESULT {
    if pformatetc.is_null() {
        return E_POINTER;
    }
    // SAFETY: `this` and `pformatetc` are valid non-null pointers passed by COM.
    let (obj, fmt) = unsafe { (&*this.cast::<FileDataObject>(), &*pformatetc) };
    if matches_hglobal_format(fmt, CF_HDROP)
        || (obj.supports_preferred_effect() && matches_hglobal_format(fmt, obj.preferred_effect_cf))
    {
        S_OK
    } else {
        DV_E_FORMATETC
    }
}

unsafe extern "system" fn data_get_data(
    this: *mut c_void,
    pformatetc_in: *const FORMATETC,
    pmedium: *mut STGMEDIUM,
) -> HRESULT {
    if pformatetc_in.is_null() || pmedium.is_null() {
        return E_POINTER;
    }
    // SAFETY: Non-null `pmedium` cleared before populating or returning error.
    unsafe {
        *pmedium = STGMEDIUM {
            tymed: TYMED_NULL as u32,
            u: STGMEDIUM_0 {
                hGlobal: ptr::null_mut(),
            },
            pUnkForRelease: ptr::null_mut(),
        };
    }
    // SAFETY: `this` and `pformatetc_in` are valid non-null pointers passed by COM.
    let (obj, fmt) = unsafe { (&*this.cast::<FileDataObject>(), &*pformatetc_in) };

    let hglobal = if matches_hglobal_format(fmt, CF_HDROP) {
        let bytes = match obj.resolve_hdrop_bytes() {
            Ok(bytes) => bytes,
            Err(hr) => return hr,
        };
        match alloc_hglobal_from_bytes(&bytes) {
            Ok(hmem) => hmem,
            Err(hr) => return hr,
        }
    } else if obj.supports_preferred_effect()
        && matches_hglobal_format(fmt, obj.preferred_effect_cf)
    {
        match alloc_hglobal_from_bytes(&DROPEFFECT_COPY.to_le_bytes()) {
            Ok(hmem) => hmem,
            Err(hr) => return hr,
        }
    } else {
        return DV_E_FORMATETC;
    };

    // SAFETY: `pmedium` is non-null; ownership of `hglobal` transfers to the COM caller.
    unsafe {
        *pmedium = STGMEDIUM {
            tymed: TYMED_HGLOBAL as u32,
            u: STGMEDIUM_0 { hGlobal: hglobal },
            pUnkForRelease: ptr::null_mut(),
        };
    }
    S_OK
}

unsafe extern "system" fn data_get_data_here(
    _this: *mut c_void,
    _fmt: *const FORMATETC,
    _med: *mut STGMEDIUM,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn data_get_canonical(
    _this: *mut c_void,
    _fmt_in: *const FORMATETC,
    fmt_out: *mut FORMATETC,
) -> HRESULT {
    if !fmt_out.is_null() {
        // SAFETY: Non-null out-parameter checked above.
        unsafe {
            (*fmt_out).ptd = ptr::null_mut();
        }
    }
    E_NOTIMPL
}

unsafe extern "system" fn data_set_data(
    _this: *mut c_void,
    _fmt: *const FORMATETC,
    _med: *const STGMEDIUM,
    _release: BOOL,
) -> HRESULT {
    E_NOTIMPL
}

unsafe extern "system" fn data_enum_format_etc(
    this: *mut c_void,
    dw_direction: u32,
    ppenum_formatetc: *mut *mut c_void,
) -> HRESULT {
    if ppenum_formatetc.is_null() {
        return E_POINTER;
    }
    // SAFETY: Non-null COM out-parameter checked above.
    unsafe {
        *ppenum_formatetc = ptr::null_mut();
    }
    if dw_direction != DATADIR_GET as u32 {
        return E_NOTIMPL;
    }
    // SAFETY: `this` is a valid live `FileDataObject` COM pointer.
    let obj = unsafe { &*this.cast::<FileDataObject>() };
    let mut formats = vec![make_formatetc(CF_HDROP)];
    if obj.supports_preferred_effect() {
        formats.push(make_formatetc(obj.preferred_effect_cf));
    }
    // SAFETY: Non-null COM out-parameter checked above.
    unsafe {
        *ppenum_formatetc = EnumFormatEtc::new_raw(formats, 0).cast::<c_void>();
    }
    S_OK
}

unsafe extern "system" fn data_d_advise(
    _this: *mut c_void,
    _fmt: *const FORMATETC,
    _advf: u32,
    _sink: *mut c_void,
    _conn: *mut u32,
) -> HRESULT {
    OLE_E_ADVISENOTSUPPORTED
}

unsafe extern "system" fn data_d_unadvise(_this: *mut c_void, _conn: u32) -> HRESULT {
    OLE_E_ADVISENOTSUPPORTED
}

unsafe extern "system" fn data_enum_d_advise(
    _this: *mut c_void,
    ppenum_advise: *mut *mut c_void,
) -> HRESULT {
    if !ppenum_advise.is_null() {
        // SAFETY: Non-null COM out-parameter checked above.
        unsafe {
            *ppenum_advise = ptr::null_mut();
        }
    }
    OLE_E_ADVISENOTSUPPORTED
}

unsafe fn eval_drag_source(ctx: *mut c_void) -> Option<Result<Vec<PathBuf>>> {
    // SAFETY: `ctx` points to `source_slot` on `start_os_file_drag`'s live stack frame and is
    // taken at most once via `Cell::replace(null_mut())` on the STA thread.
    let slot = unsafe { &mut *ctx.cast::<Option<DragOutSource<'_>>>() };
    match slot.take()? {
        DragOutSource::Paths(paths) => Some(Ok(paths.to_vec())),
        DragOutSource::Lazy(factory) => Some(factory()),
    }
}

struct DragComGuard {
    data_obj: *mut FileDataObject,
    drop_source: *mut DropSource,
}

impl Drop for DragComGuard {
    fn drop(&mut self) {
        // SAFETY: Both pointers own an initial COM reference count of 1. Detach `lazy_ctx`
        // before returning so any external lingering COM reference cannot observe stack memory.
        unsafe {
            (*self.data_obj).lazy_ctx.set(ptr::null_mut());
            data_release(self.data_obj.cast::<c_void>());
            drop_source_release(self.drop_source.cast::<c_void>());
        }
    }
}

pub(super) fn start_os_file_drag(
    source: DragOutSource<'_>,
    effects: DragOutEffects,
) -> Result<DragOutOutcome> {
    let _ole = OleGuard::acquire()?;
    let preferred_cf = match effects {
        DragOutEffects::CopyOnly => register_preferred_drop_effect_cf(),
        DragOutEffects::CopyOrMove => 0,
    };

    let mut source_slot = Some(source);
    let error_slot: Rc<RefCell<Option<AnvilZipError>>> = Rc::new(RefCell::new(None));
    let data_obj = FileDataObject::new_raw(
        effects,
        preferred_cf,
        ptr::from_mut(&mut source_slot).cast::<c_void>(),
        eval_drag_source,
        Rc::clone(&error_slot),
    );
    let drop_source = DropSource::new_raw();
    let guard = DragComGuard {
        data_obj,
        drop_source,
    };

    let allowed_effects = match effects {
        DragOutEffects::CopyOnly => DROPEFFECT_COPY,
        DragOutEffects::CopyOrMove => DROPEFFECT_COPY | DROPEFFECT_MOVE,
    };
    let mut effect: DROPEFFECT = DROPEFFECT_NONE;

    // SAFETY: OLE is initialized on this thread by `_ole`, and `data_obj`/`drop_source` are
    // valid COM interface pointers implementing `IDataObject` and `IDropSource`.
    let hr = unsafe {
        DoDragDrop(
            guard.data_obj.cast::<c_void>(),
            guard.drop_source.cast::<c_void>(),
            allowed_effects,
            &raw mut effect,
        )
    };
    drop(guard);

    if let Some(err) = error_slot.borrow_mut().take() {
        return Err(err);
    }

    if hr == DRAGDROP_S_DROP {
        if (effect & DROPEFFECT_MOVE) != 0 {
            Ok(DragOutOutcome::Moved)
        } else if effect != DROPEFFECT_NONE {
            Ok(DragOutOutcome::Copied)
        } else {
            Ok(DragOutOutcome::Cancelled)
        }
    } else {
        if hr < 0 && hr != DRAGDROP_S_CANCEL {
            warn!(
                hr = format_args!("0x{hr:08X}"),
                "DoDragDrop returned error HRESULT"
            );
        }
        Ok(DragOutOutcome::Cancelled)
    }
}
