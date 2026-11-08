//! Win32 clipboard integration for Universal Device Bridge.
//!
//! Provides the live implementation of `udb_net::ClipboardBridge` on Windows using
//! `windows` crate Win32 APIs:
//! - HWND_MESSAGE message-only window for `WM_CLIPBOARDUPDATE` format listener.
//! - Registered format `UDB-Clipboard-Origin` to store device origin for loop suppression.
//! - UTF-16 text read/write on `CF_UNICODETEXT`.
//! - Bounded retries on `OpenClipboard` to handle contention with other apps.

#![cfg(windows)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    PostQuitMessage, RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLIPBOARDUPDATE, WM_DESTROY, WNDCLASSW,
};

const CF_UNICODETEXT: u32 = 13;

/// Format ID for UDB origin tracking, registered once per process.
fn origin_format_id() -> u32 {
    static FORMAT: OnceLock<u32> = OnceLock::new();
    *FORMAT.get_or_init(|| unsafe {
        RegisterClipboardFormatW(w!("UDB-Clipboard-Origin"))
    })
}

/// Run an operation while holding the clipboard open, with up to 3 attempts (25ms delay)
/// to handle transient locks by other applications (Spec §11 R-7).
fn with_clipboard<R, F: FnOnce() -> Option<R>>(f: F) -> Option<R> {
    for attempt in 0..3 {
        if unsafe { OpenClipboard(None) }.is_ok() {
            let res = f();
            let _ = unsafe { CloseClipboard() };
            return res;
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    None
}

/// Read text from the Windows clipboard as UTF-8 string.
pub fn read_clipboard_text() -> Option<String> {
    with_clipboard(|| {
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) }.ok()?;
        if handle.is_invalid() {
            return None;
        }
        let ptr = unsafe { GlobalLock(HGLOBAL(handle.0)) };
        if ptr.is_null() {
            return None;
        }
        let wide_slice = unsafe {
            let mut len = 0;
            let mut p = ptr as *const u16;
            while *p != 0 {
                len += 1;
                p = p.add(1);
            }
            std::slice::from_raw_parts(ptr as *const u16, len)
        };
        let text = String::from_utf16_lossy(wide_slice);
        let _ = unsafe { GlobalUnlock(HGLOBAL(handle.0)) };
        Some(text)
    })
}

/// Read origin marker from the Windows clipboard.
pub fn read_clipboard_origin() -> Option<String> {
    let fmt = origin_format_id();
    if fmt == 0 {
        return None;
    }
    with_clipboard(|| {
        let handle = unsafe { GetClipboardData(fmt) }.ok()?;
        if handle.is_invalid() {
            return None;
        }
        let ptr = unsafe { GlobalLock(HGLOBAL(handle.0)) };
        if ptr.is_null() {
            return None;
        }
        let wide_slice = unsafe {
            let mut len = 0;
            let mut p = ptr as *const u16;
            while *p != 0 {
                len += 1;
                p = p.add(1);
            }
            std::slice::from_raw_parts(ptr as *const u16, len)
        };
        let origin = String::from_utf16_lossy(wide_slice);
        let _ = unsafe { GlobalUnlock(HGLOBAL(handle.0)) };
        if origin.is_empty() {
            None
        } else {
            Some(origin)
        }
    })
}

/// Write text and origin marker to the Windows clipboard.
pub fn write_clipboard(text: &str, origin: &str) {
    let fmt = origin_format_id();
    with_clipboard(|| {
        let _ = unsafe { EmptyClipboard() };

        // 1. Write text in CF_UNICODETEXT format
        let wide_text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let text_bytes = wide_text.len() * std::mem::size_of::<u16>();
        if let Ok(hmem) = unsafe { GlobalAlloc(GMEM_MOVEABLE, text_bytes) } {
            let ptr = unsafe { GlobalLock(hmem) };
            if !ptr.is_null() {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        wide_text.as_ptr(),
                        ptr as *mut u16,
                        wide_text.len(),
                    );
                    let _ = GlobalUnlock(hmem);
                    if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hmem.0))).is_err() {
                        let _ = GlobalFree(Some(hmem));
                    }
                }
            } else {
                let _ = unsafe { GlobalFree(Some(hmem)) };
            }
        }

        // 2. Write origin in UDB-Clipboard-Origin format
        if fmt != 0 && !origin.is_empty() {
            let wide_orig: Vec<u16> = origin.encode_utf16().chain(std::iter::once(0)).collect();
            let orig_bytes = wide_orig.len() * std::mem::size_of::<u16>();
            if let Ok(hmem_orig) = unsafe { GlobalAlloc(GMEM_MOVEABLE, orig_bytes) } {
                let ptr = unsafe { GlobalLock(hmem_orig) };
                if !ptr.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            wide_orig.as_ptr(),
                            ptr as *mut u16,
                            wide_orig.len(),
                        );
                        let _ = GlobalUnlock(hmem_orig);
                        if SetClipboardData(fmt, Some(HANDLE(hmem_orig.0))).is_err() {
                            let _ = GlobalFree(Some(hmem_orig));
                        }
                    }
                } else {
                    let _ = unsafe { GlobalFree(Some(hmem_orig)) };
                }
            }
        }

        Some(())
    });
}

/// Live Windows clipboard bridge implementing `udb_net::ClipboardBridge`.
#[derive(Clone, Default)]
pub struct WindowsClipboardBridge;

impl udb_net::ClipboardBridge for WindowsClipboardBridge {
    fn read(&self) -> Option<String> {
        read_clipboard_text()
    }

    fn write(&self, text: &str, origin: &str) {
        write_clipboard(text, origin);
    }

    fn origin(&self) -> Option<String> {
        read_clipboard_origin()
    }
}

unsafe extern "system" fn listener_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_DESTROY => unsafe {
            let _ = RemoveClipboardFormatListener(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        },
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Handle to the background clipboard listener thread.
pub struct ClipboardListenerHandle {
    hwnd: HWND,
}

unsafe impl Send for ClipboardListenerHandle {}
unsafe impl Sync for ClipboardListenerHandle {}

impl Drop for ClipboardListenerHandle {
    fn drop(&mut self) {
        if !self.hwnd.is_invalid() {
            let _ = unsafe { DestroyWindow(self.hwnd) };
        }
    }
}

/// Start the dedicated clipboard watcher thread owning an HWND_MESSAGE window.
pub fn spawn_clipboard_listener<F>(on_change: F) -> Result<ClipboardListenerHandle, String>
where
    F: Fn() + Send + 'static,
{
    let (tx_hwnd, rx_hwnd) = std::sync::mpsc::channel::<Result<isize, String>>();

    std::thread::Builder::new()
        .name("udb-win-clip".into())
        .spawn(move || {
            let class_name = w!("UDB_Clipboard_Listener_Class");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(listener_wnd_proc),
                lpszClassName: class_name,
                ..Default::default()
            };

            unsafe {
                RegisterClassW(&wc);
            }

            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    PCWSTR::null(),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    None,
                    None,
                )
            };

            if hwnd.is_err() {
                let _ = tx_hwnd.send(Err("failed to create HWND_MESSAGE window".to_string()));
                return;
            }
            let hwnd = hwnd.unwrap();

            if unsafe { AddClipboardFormatListener(hwnd) }.is_err() {
                let _ = unsafe { DestroyWindow(hwnd) };
                let _ = tx_hwnd.send(Err("failed to register clipboard format listener".to_string()));
                return;
            }

            let _ = tx_hwnd.send(Ok(hwnd.0 as isize));

            let last_seq = AtomicU32::new(unsafe { GetClipboardSequenceNumber() });
            let mut msg = MSG::default();

            while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
                if msg.message == WM_CLIPBOARDUPDATE {
                    let seq = unsafe { GetClipboardSequenceNumber() };
                    if seq != last_seq.swap(seq, Ordering::Relaxed) {
                        on_change();
                    }
                }
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        })
        .map_err(|e| format!("failed to spawn clipboard listener thread: {e}"))?;

    let raw = rx_hwnd
        .recv()
        .map_err(|_| "clipboard listener thread hung up during initialization".to_string())??;

    Ok(ClipboardListenerHandle {
        hwnd: HWND(raw as *mut core::ffi::c_void),
    })
}
