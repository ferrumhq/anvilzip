use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use anvilzip_types::{AnvilZipError, Result};
use windows_sys::Win32::Foundation::{GlobalFree, HGLOBAL, HWND, POINT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS,
    DeleteDC, DeleteObject, HBITMAP, SelectObject,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, DVASPECT_CONTENT, FORMATETC, STGMEDIUM, STGMEDIUM_0,
    TYMED_HGLOBAL,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::DROPEFFECT;
use windows_sys::Win32::UI::Shell::{
    CLSID_DragDropHelper, DROPIMAGETYPE, DSH_ALLOWDROPDESCRIPTIONTEXT, SHCreateDataObject,
    SHDRAGIMAGE, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_USEFILEATTRIBUTES, SHGetFileInfoW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DI_NORMAL, DestroyIcon, DrawIconEx, GetSystemMetrics, HICON, SM_CXICON, SM_CYICON,
};
use windows_sys::core::{BOOL, GUID, HRESULT};

use super::{ComPtr, UnknownVtbl, check_hr};

const IID_IDATAOBJECT: GUID = GUID::from_u128(0x0000_010E_0000_0000_C000_0000_0000_0046);
const IID_IDRAGSOURCEHELPER2: GUID = GUID::from_u128(0x83E0_7D0D_0C5F_4163_BF1A_60B2_7405_1E40);
const IID_IDROPTARGETHELPER: GUID = GUID::from_u128(0x4657_278B_411B_11D2_839A_00C0_4FD9_18D0);
const CLR_NONE: u32 = u32::MAX;
/// Capacity of each `DROPDESCRIPTION` string, including the terminating NUL.
const DESCRIPTION_UNITS: usize = 260;

/// Bytes of a `DROPDESCRIPTION`: the image next to the drag text, the text and its `%1` insert.
pub(super) fn drop_description(image: DROPIMAGETYPE, message: &str, insert: &str) -> Vec<u8> {
    let mut bytes = image.to_le_bytes().to_vec();
    for text in [message, insert] {
        let mut units = Vec::with_capacity(DESCRIPTION_UNITS);
        for ch in text.chars() {
            if units.len() + ch.len_utf16() >= DESCRIPTION_UNITS {
                break;
            }
            units.extend_from_slice(ch.encode_utf16(&mut [0; 2]));
        }
        units.resize(DESCRIPTION_UNITS, 0);
        bytes.extend(units.into_iter().flat_map(u16::to_le_bytes));
    }
    bytes
}

/// Prefix of the `IDataObject` vtable up to `SetData`, the only method called from here.
#[repr(C)]
struct DataObjectVtbl {
    unknown: UnknownVtbl,
    get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    get_data_here:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut STGMEDIUM) -> HRESULT,
    query_get_data: unsafe extern "system" fn(*mut c_void, *const FORMATETC) -> HRESULT,
    get_canonical_format_etc:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *mut FORMATETC) -> HRESULT,
    set_data:
        unsafe extern "system" fn(*mut c_void, *const FORMATETC, *const STGMEDIUM, BOOL) -> HRESULT,
}

fn make_formatetc(format: u16) -> FORMATETC {
    FORMATETC {
        cfFormat: format,
        ptd: ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT,
        lindex: -1,
        tymed: TYMED_HGLOBAL as u32,
    }
}

fn alloc_hglobal_from_bytes(bytes: &[u8]) -> Result<HGLOBAL> {
    let out_of_memory = || AnvilZipError::Io(io::Error::from(io::ErrorKind::OutOfMemory));
    // SAFETY: GlobalAlloc returns a movable HGLOBAL of `bytes.len()` bytes or null on OOM.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len()) };
    if hmem.is_null() {
        return Err(out_of_memory());
    }
    // SAFETY: `hmem` is a valid non-null movable HGLOBAL allocated above.
    let locked = unsafe { GlobalLock(hmem) };
    if locked.is_null() {
        // SAFETY: `hmem` is unlocked and owned by us; free it to prevent leaks.
        unsafe { GlobalFree(hmem) };
        return Err(out_of_memory());
    }
    // SAFETY: `locked` points to `bytes.len()` writable bytes; buffers do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), locked.cast::<u8>(), bytes.len());
        GlobalUnlock(hmem);
    }
    Ok(hmem)
}

/// The shell's own data object: it stores whatever formats the source and the drag helpers set.
pub(super) struct DataObject(ComPtr);

impl DataObject {
    /// Requires OLE to be initialized on the calling thread.
    pub(super) fn create() -> Result<Self> {
        let mut raw = ptr::null_mut();
        // SAFETY: A null folder with zero items yields an empty data object in `raw`.
        let hr = unsafe {
            SHCreateDataObject(
                ptr::null(),
                0,
                ptr::null(),
                ptr::null_mut(),
                &IID_IDATAOBJECT,
                &raw mut raw,
            )
        };
        // SAFETY: On success `raw` is an owned `IDataObject` reference.
        unsafe { ComPtr::from_created(hr, raw, "SHCreateDataObject") }.map(Self)
    }

    pub(super) fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }

    pub(super) fn set_bytes(&self, format: u16, bytes: &[u8]) -> Result<()> {
        let hglobal = alloc_hglobal_from_bytes(bytes)?;
        let formatetc = make_formatetc(format);
        let medium = STGMEDIUM {
            tymed: TYMED_HGLOBAL as u32,
            u: STGMEDIUM_0 { hGlobal: hglobal },
            pUnkForRelease: ptr::null_mut(),
        };
        // SAFETY: `self.0` is a live `IDataObject`; with `fRelease = TRUE` it takes ownership
        // of the medium, but only when the call succeeds.
        let hr = unsafe {
            (self.0.vtbl::<DataObjectVtbl>().set_data)(
                self.0.as_ptr(),
                &raw const formatetc,
                &raw const medium,
                1,
            )
        };
        if hr < 0 {
            // SAFETY: The failed call left the HGLOBAL owned by us.
            unsafe { GlobalFree(hglobal) };
        }
        check_hr(hr, "IDataObject::SetData")
    }
}

#[repr(C)]
struct DragSourceHelperVtbl {
    unknown: UnknownVtbl,
    initialize_from_bitmap:
        unsafe extern "system" fn(*mut c_void, *const SHDRAGIMAGE, *mut c_void) -> HRESULT,
    initialize_from_window:
        unsafe extern "system" fn(*mut c_void, HWND, *const POINT, *mut c_void) -> HRESULT,
    set_flags: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
}

fn create_helper(iid: &GUID, what: &str) -> Result<ComPtr> {
    let mut raw = ptr::null_mut();
    // SAFETY: Both GUIDs are valid for the call and `raw` receives the interface pointer.
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_DragDropHelper,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            iid,
            &raw mut raw,
        )
    };
    // SAFETY: On success `raw` is an owned reference to the requested interface.
    unsafe { ComPtr::from_created(hr, raw, what) }
}

struct Icon(HICON);

impl Drop for Icon {
    fn drop(&mut self) {
        // SAFETY: The handle came from `SHGetFileInfoW` with `SHGFI_ICON` and is owned here.
        unsafe { DestroyIcon(self.0) };
    }
}

/// The shell's large icon for a file or folder named like `path`, which need not exist.
fn shell_icon(path: &Path, is_dir: bool) -> Result<Icon> {
    let name = path.file_name().unwrap_or(path.as_os_str());
    let wide: Vec<u16> = name.encode_wide().chain([0]).collect();
    let attributes = if is_dir {
        FILE_ATTRIBUTE_DIRECTORY
    } else {
        FILE_ATTRIBUTE_NORMAL
    };
    let mut info = SHFILEINFOW::default();
    // SAFETY: `wide` is NUL-terminated and `info` is a writable struct of the passed size.
    let ok = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            attributes,
            &raw mut info,
            u32::try_from(size_of::<SHFILEINFOW>()).unwrap_or_default(),
            SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES,
        )
    };
    if ok == 0 || info.hIcon.is_null() {
        return Err(AnvilZipError::Io(io::Error::other(
            "SHGetFileInfoW returned no icon",
        )));
    }
    Ok(Icon(info.hIcon))
}

/// Renders the icon into a new premultiplied 32-bit top-down DIB owned by the caller.
fn icon_bitmap(icon: &Icon, width: i32, height: i32) -> Result<HBITMAP> {
    let failed = |what: &str| AnvilZipError::Io(io::Error::other(format!("{what} failed")));
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or_default(),
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..BITMAPINFOHEADER::default()
        },
        ..BITMAPINFO::default()
    };
    let mut bits = ptr::null_mut();
    // SAFETY: `info` describes a 32-bit DIB; the zeroed pixel memory belongs to the bitmap.
    let bitmap = unsafe {
        CreateDIBSection(
            ptr::null_mut(),
            &raw const info,
            DIB_RGB_COLORS,
            &raw mut bits,
            ptr::null_mut(),
            0,
        )
    };
    if bitmap.is_null() {
        return Err(failed("CreateDIBSection"));
    }
    // SAFETY: A memory DC compatible with the screen.
    let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    let mut drawn = false;
    if !dc.is_null() {
        // SAFETY: `dc`, `bitmap` and the icon are live; the previous object is selected back
        // before the DC is deleted.
        unsafe {
            let previous = SelectObject(dc, bitmap);
            drawn = DrawIconEx(
                dc,
                0,
                0,
                icon.0,
                width,
                height,
                0,
                ptr::null_mut(),
                DI_NORMAL,
            ) != 0;
            SelectObject(dc, previous);
            DeleteDC(dc);
        }
    }
    if !drawn {
        // SAFETY: The bitmap is owned here and not selected into any DC.
        unsafe { DeleteObject(bitmap) };
        return Err(failed("DrawIconEx"));
    }
    Ok(bitmap)
}

/// Stores a drag image showing the system icon of `path` into `data`.
pub(super) fn attach_drag_image(data: &DataObject, path: &Path, is_dir: bool) -> Result<()> {
    let icon = shell_icon(path, is_dir)?;
    // SAFETY: Querying system metrics has no preconditions.
    let (width, height) = unsafe { (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON)) };
    let helper = create_helper(&IID_IDRAGSOURCEHELPER2, "IDragSourceHelper2")?;
    // SAFETY: `helper` is a live `IDragSourceHelper2`.
    let hr = unsafe {
        (helper.vtbl::<DragSourceHelperVtbl>().set_flags)(
            helper.as_ptr(),
            DSH_ALLOWDROPDESCRIPTIONTEXT as u32,
        )
    };
    check_hr(hr, "IDragSourceHelper2::SetFlags")?;

    let bitmap = icon_bitmap(&icon, width, height)?;
    let image = SHDRAGIMAGE {
        sizeDragImage: SIZE {
            cx: width,
            cy: height,
        },
        ptOffset: POINT {
            x: width / 2,
            y: height,
        },
        hbmpDragImage: bitmap,
        crColorKey: CLR_NONE,
    };
    // SAFETY: `helper` and `data` are live; the helper owns the bitmap only on success.
    let hr = unsafe {
        (helper.vtbl::<DragSourceHelperVtbl>().initialize_from_bitmap)(
            helper.as_ptr(),
            &raw const image,
            data.as_ptr(),
        )
    };
    if hr < 0 {
        // SAFETY: The failed call left the bitmap owned by us.
        unsafe { DeleteObject(bitmap) };
    }
    check_hr(hr, "IDragSourceHelper::InitializeFromBitmap")
}

#[repr(C)]
struct DropTargetHelperVtbl {
    unknown: UnknownVtbl,
    drag_enter: unsafe extern "system" fn(
        *mut c_void,
        HWND,
        *mut c_void,
        *const POINT,
        DROPEFFECT,
    ) -> HRESULT,
    drag_leave: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    drag_over: unsafe extern "system" fn(*mut c_void, *const POINT, DROPEFFECT) -> HRESULT,
}

/// Draws the drag image over the source window, whose own drop target does not do it.
pub(super) struct DropTargetHelper(ComPtr);

impl DropTargetHelper {
    pub(super) fn create() -> Result<Self> {
        create_helper(&IID_IDROPTARGETHELPER, "IDropTargetHelper").map(Self)
    }

    pub(super) fn drag_enter(
        &self,
        window: HWND,
        data: *mut c_void,
        screen: POINT,
        effect: DROPEFFECT,
    ) -> Result<()> {
        // SAFETY: `self.0` is a live `IDropTargetHelper` and `data` a live `IDataObject`.
        let hr = unsafe {
            (self.0.vtbl::<DropTargetHelperVtbl>().drag_enter)(
                self.0.as_ptr(),
                window,
                data,
                &raw const screen,
                effect,
            )
        };
        check_hr(hr, "IDropTargetHelper::DragEnter")
    }

    pub(super) fn drag_over(&self, screen: POINT, effect: DROPEFFECT) -> Result<()> {
        // SAFETY: `self.0` is a live `IDropTargetHelper`.
        let hr = unsafe {
            (self.0.vtbl::<DropTargetHelperVtbl>().drag_over)(
                self.0.as_ptr(),
                &raw const screen,
                effect,
            )
        };
        check_hr(hr, "IDropTargetHelper::DragOver")
    }

    pub(super) fn drag_leave(&self) -> Result<()> {
        // SAFETY: `self.0` is a live `IDropTargetHelper`.
        let hr = unsafe { (self.0.vtbl::<DropTargetHelperVtbl>().drag_leave)(self.0.as_ptr()) };
        check_hr(hr, "IDropTargetHelper::DragLeave")
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use windows_sys::Win32::System::Memory::GlobalSize;
    use windows_sys::Win32::System::Ole::{CF_HDROP, ReleaseStgMedium};
    use windows_sys::Win32::UI::Shell::{DROPDESCRIPTION, DROPIMAGE_MOVE};

    use super::super::OleGuard;
    use super::*;
    use crate::drag_out::encode_dropfiles_payload;

    fn read_back(data: &DataObject, format: u16, len: usize) -> Vec<u8> {
        let formatetc = make_formatetc(format);
        let mut medium = STGMEDIUM::default();
        // SAFETY: `data` is a live `IDataObject` and both structs outlive the call.
        let hr = unsafe {
            (data.0.vtbl::<DataObjectVtbl>().get_data)(
                data.as_ptr(),
                &raw const formatetc,
                &raw mut medium,
            )
        };
        assert!(hr >= 0, "GetData failed with 0x{hr:08X}");
        // SAFETY: A successful call for `TYMED_HGLOBAL` returns an HGLOBAL of at least `len`
        // bytes, released through the medium.
        unsafe {
            let hglobal = medium.u.hGlobal;
            assert!(GlobalSize(hglobal) >= len);
            let bytes = std::slice::from_raw_parts(GlobalLock(hglobal).cast::<u8>(), len).to_vec();
            GlobalUnlock(hglobal);
            ReleaseStgMedium(&raw mut medium);
            bytes
        }
    }

    #[test]
    fn hdrop_stored_in_the_shell_data_object_reads_back_unchanged() {
        let _ole = OleGuard::acquire().unwrap();
        let data = DataObject::create().unwrap();
        let payload = encode_dropfiles_payload(&[
            PathBuf::from(r"C:\Temp\report.txt"),
            PathBuf::from(r"C:\Temp\тест"),
        ]);

        data.set_bytes(CF_HDROP, &payload).unwrap();

        assert_eq!(read_back(&data, CF_HDROP, payload.len()), payload);
    }

    #[test]
    fn drop_description_fills_the_struct_and_truncates_between_characters() {
        let name = format!("{}\u{1F600}tail", "a".repeat(258));

        let bytes = drop_description(DROPIMAGE_MOVE, "Move to %1", &name);

        assert_eq!(bytes.len(), size_of::<DROPDESCRIPTION>());
        let units: Vec<u16> = bytes[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let (message, insert) = units.split_at(DESCRIPTION_UNITS);
        assert_eq!(String::from_utf16_lossy(&message[..10]), "Move to %1");
        assert_eq!(message[10], 0);
        assert_eq!(String::from_utf16(&insert[..258]).unwrap(), "a".repeat(258));
        assert_eq!(&insert[258..], &[0, 0]);
    }
}
