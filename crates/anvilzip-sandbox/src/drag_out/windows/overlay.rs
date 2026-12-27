use std::io;
use std::ptr;

use anvilzip_types::{AnvilZipError, Result};
use tracing::warn;
use windows_sys::Win32::Foundation::{HWND, POINT};
use windows_sys::Win32::Graphics::Gdi::{
    ClientToScreen, CreateSolidBrush, DeleteObject, ScreenToClient, UpdateWindow,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Ole::{
    DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_MOVE, DROPEFFECT_NONE,
};
use windows_sys::Win32::UI::Shell::{DROPIMAGE_COPY, DROPIMAGE_INVALID, DROPIMAGE_MOVE};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GA_ROOT, GetAncestor, LWA_ALPHA,
    RegisterClassW, SW_HIDE, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOZORDER,
    SetLayeredWindowAttributes, SetWindowPos, ShowWindow, UnregisterClassW, WNDCLASSW,
    WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT, WS_POPUP,
    WindowFromPoint,
};
use windows_sys::core::PCWSTR;
use windows_sys::w;

use super::register_format;
use super::shell::{DataObject, DropTargetHelper, drop_description};
use crate::drag_out::{DragZone, DragZoneAction, hit_zone};

const CLASS_NAME: PCWSTR = w!("AnvilZipDragHighlight");
const ALPHA: u8 = 70;

/// Click-through translucent window marking the hovered zone: the GUI cannot repaint while
/// `DoDragDrop` runs its modal loop.
pub(super) struct HighlightOverlay {
    owner: HWND,
    window: HWND,
}

fn last_error(context: &str) -> AnvilZipError {
    let os = io::Error::last_os_error();
    AnvilZipError::Io(io::Error::new(os.kind(), format!("{context}: {os}")))
}

impl HighlightOverlay {
    pub(super) fn create(owner: HWND, [r, g, b]: [u8; 3]) -> Result<Self> {
        let color = u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16);
        // SAFETY: A null name returns the handle of the current executable.
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        // SAFETY: Creating a solid brush has no preconditions.
        let brush = unsafe { CreateSolidBrush(color) };
        let class = WNDCLASSW {
            lpfnWndProc: Some(DefWindowProcW),
            hInstance: instance,
            hbrBackground: brush,
            lpszClassName: CLASS_NAME,
            ..WNDCLASSW::default()
        };
        // SAFETY: `class` is fully initialized and `CLASS_NAME` is a static UTF-16 literal.
        if unsafe { RegisterClassW(&raw const class) } == 0 {
            let err = last_error("RegisterClassW failed");
            // SAFETY: The class was not registered, so the brush is still owned here.
            unsafe { DeleteObject(brush) };
            return Err(err);
        }
        // SAFETY: The class is registered and `owner` is a window of the calling thread.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                CLASS_NAME,
                ptr::null(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                owner,
                ptr::null_mut(),
                instance,
                ptr::null(),
            )
        };
        if window.is_null() {
            let err = last_error("CreateWindowExW failed");
            // SAFETY: No window of the class exists; unregistering also frees the brush.
            unsafe { UnregisterClassW(CLASS_NAME, instance) };
            return Err(err);
        }
        let overlay = Self { owner, window };
        // SAFETY: `window` is the live layered window created above.
        if unsafe { SetLayeredWindowAttributes(window, 0, ALPHA, LWA_ALPHA) } == 0 {
            return Err(last_error("SetLayeredWindowAttributes failed"));
        }
        Ok(overlay)
    }

    /// Covers `zone`, or hides the highlight when there is none.
    pub(super) fn show(&self, zone: Option<&DragZone>) {
        let Some(zone) = zone else {
            // SAFETY: `self.window` is live until drop.
            unsafe { ShowWindow(self.window, SW_HIDE) };
            return;
        };
        let mut origin = POINT {
            x: zone.left,
            y: zone.top,
        };
        // SAFETY: `origin` is a valid in/out pointer; `owner` outlives the drag.
        if unsafe { ClientToScreen(self.owner, &raw mut origin) } == 0 {
            return;
        }
        // SAFETY: `self.window` is live until drop.
        unsafe {
            SetWindowPos(
                self.window,
                ptr::null_mut(),
                origin.x,
                origin.y,
                zone.right - zone.left,
                zone.bottom - zone.top,
                SWP_NOACTIVATE | SWP_NOZORDER,
            );
            ShowWindow(self.window, SW_SHOWNOACTIVATE);
            UpdateWindow(self.window);
        }
    }
}

impl Drop for HighlightOverlay {
    fn drop(&mut self) {
        // SAFETY: The window and class were created by `create` on this thread; unregistering
        // the class also deletes its background brush.
        unsafe {
            DestroyWindow(self.window);
            UnregisterClassW(CLASS_NAME, GetModuleHandleW(ptr::null()));
        }
    }
}

const fn zone_effect(action: DragZoneAction, ctrl: bool) -> DROPEFFECT {
    match action {
        DragZoneAction::MoveOrCopy if !ctrl => DROPEFFECT_MOVE,
        DragZoneAction::MoveOrCopy | DragZoneAction::Add => DROPEFFECT_COPY,
    }
}

/// Everything shown while the pointer is over the source window.
pub(super) struct SelfHover<'d> {
    window: HWND,
    data: &'d DataObject,
    description_format: Option<u16>,
    /// Zone and Ctrl state the drag text currently describes.
    described: Option<(usize, bool)>,
    zones: Vec<DragZone>,
    highlight: Option<HighlightOverlay>,
    helper: Option<DropTargetHelper>,
    image_shown: bool,
    zone: Option<usize>,
}

impl<'d> SelfHover<'d> {
    pub(super) fn new(
        window: HWND,
        data: &'d DataObject,
        zones: Vec<DragZone>,
        highlight_rgb: [u8; 3],
    ) -> Self {
        let helper = DropTargetHelper::create()
            .map_err(|err| warn!(error = %err, "no drag image over the source window"))
            .ok();
        let highlight = (!zones.is_empty())
            .then(|| HighlightOverlay::create(window, highlight_rgb))
            .transpose()
            .unwrap_or_else(|err| {
                warn!(error = %err, "dragging without a target highlight");
                None
            });
        let description_format = register_format(w!("DropDescription"))
            .map_err(|err| warn!(error = %err, "dragging without a description"))
            .ok();
        Self {
            window,
            data,
            description_format,
            described: None,
            zones,
            highlight,
            helper,
            image_shown: false,
            zone: None,
        }
    }

    /// `screen` in client coordinates, when the source window is what lies under it.
    pub(super) fn client_point(&self, screen: POINT) -> Option<POINT> {
        // SAFETY: Hit-testing accepts any point and returns null or a window handle.
        let root = unsafe { GetAncestor(WindowFromPoint(screen), GA_ROOT) };
        if root != self.window {
            return None;
        }
        let mut client = screen;
        // SAFETY: `client` is a valid in/out pointer and the window outlives the drag.
        (unsafe { ScreenToClient(self.window, &raw mut client) } != 0).then_some(client)
    }

    pub(super) fn zone_at(&self, client: POINT) -> Option<usize> {
        hit_zone(&self.zones, client.x, client.y)
    }

    pub(super) fn update(&mut self, screen: POINT, client: POINT, ctrl: bool) {
        let zone = self.zone_at(client);
        self.mark(zone);
        self.describe(zone.map(|idx| (idx, ctrl)));
        let effect = zone
            .and_then(|idx| self.zones.get(idx))
            .map_or(DROPEFFECT_NONE, |z| zone_effect(z.action, ctrl));
        self.show_image(screen, effect);
    }

    pub(super) fn leave(&mut self) {
        self.mark(None);
        self.describe(None);
        if std::mem::take(&mut self.image_shown)
            && let Some(helper) = &self.helper
            && let Err(err) = helper.drag_leave()
        {
            warn!(error = %err, "failed to remove the drag image from the source window");
        }
    }

    fn mark(&mut self, zone: Option<usize>) {
        if zone == self.zone {
            return;
        }
        self.zone = zone;
        if let Some(highlight) = &self.highlight {
            highlight.show(zone.and_then(|idx| self.zones.get(idx)));
        }
    }

    fn describe(&mut self, hovered: Option<(usize, bool)>) {
        let Some(format) = self.description_format else {
            return;
        };
        if hovered == self.described {
            return;
        }
        self.described = hovered;
        let target = hovered.and_then(|(idx, ctrl)| Some((self.zones.get(idx)?, ctrl)));
        let bytes = match target {
            Some((zone, ctrl)) => {
                let (image, message) = match zone.action {
                    DragZoneAction::MoveOrCopy if !ctrl => (DROPIMAGE_MOVE, "Move to %1"),
                    DragZoneAction::MoveOrCopy => (DROPIMAGE_COPY, "Copy to %1"),
                    DragZoneAction::Add => (DROPIMAGE_COPY, "Add to %1"),
                };
                drop_description(image, message, &zone.name)
            }
            None => drop_description(DROPIMAGE_INVALID, "", ""),
        };
        if let Err(err) = self.data.set_bytes(format, &bytes) {
            warn!(error = %err, "failed to update the drag description");
            self.description_format = None;
        }
    }

    fn show_image(&mut self, screen: POINT, effect: DROPEFFECT) {
        let Some(helper) = &self.helper else {
            return;
        };
        let result = if self.image_shown {
            helper.drag_over(screen, effect)
        } else {
            helper.drag_enter(self.window, self.data.as_ptr(), screen, effect)
        };
        match result {
            Ok(()) => self.image_shown = true,
            Err(err) => {
                warn!(error = %err, "drag image unavailable over the source window");
                self.helper = None;
            }
        }
    }
}
