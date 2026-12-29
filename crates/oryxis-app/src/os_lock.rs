//! Windows telling us the user left: the session locked (Win+L, the lid, a
//! screen saver with a password), or the machine goes to sleep or comes
//! back. Each reaches the app as `SettingsMessage::OsLocked`.
//!
//! Both are window messages, so a thread owns a hidden window for them. A
//! top-level one: a message-only window gets no power broadcast. The app's
//! own window is not used because it may be hidden to the tray, closed for
//! another one, or behind a UI thread that is busy.

use std::sync::Mutex;

use iced::futures::channel::mpsc::{unbounded, UnboundedSender};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, PostQuitMessage, RegisterClassW,
    DEVICE_NOTIFY_WINDOW_HANDLE, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND, WM_DESTROY, WM_POWERBROADCAST,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WS_OVERLAPPED,
};

use crate::app::Message;
use crate::messages::SettingsMessage;

/// Who hears of it: the stream of the mounted subscription, replaced when it
/// mounts again.
static LISTENER: Mutex<Option<UnboundedSender<()>>> = Mutex::new(None);

/// One message per time the user left. The watching thread starts with the
/// first subscriber and stays for the life of the process.
pub(crate) fn events() -> impl iced::futures::Stream<Item = Message> {
    use iced::futures::StreamExt as _;
    static WATCHING: std::sync::Once = std::sync::Once::new();
    let (tx, rx) = unbounded();
    *LISTENER.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    WATCHING.call_once(|| {
        let started = std::thread::Builder::new().name("os-lock".into()).spawn(watch);
        if let Err(e) = started {
            tracing::warn!("the OS session lock is not watched: {e}");
        }
    });
    rx.map(|()| Message::Settings(SettingsMessage::OsLocked))
}

/// Whether window message `msg` says the user left or was away. A resume
/// counts: on some machines the suspend is only announced afterwards.
fn user_left(msg: u32, wparam: WPARAM) -> bool {
    match msg {
        WM_WTSSESSION_CHANGE => {
            matches!(wparam as u32, WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT)
        }
        WM_POWERBROADCAST => matches!(wparam as u32, PBT_APMSUSPEND | PBT_APMRESUMEAUTOMATIC),
        _ => false,
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if user_left(msg, wparam) {
        if let Some(tx) = LISTENER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.unbounded_send(());
        }
        return 1;
    }
    if msg == WM_DESTROY {
        // SAFETY: plain calls on the window this procedure belongs to.
        unsafe {
            WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
        }
        return 0;
    }
    // SAFETY: the arguments are the ones the system called with.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// The hidden window's class, one per process.
fn class_name() -> Vec<u16> {
    format!("CryptimusSessionWatch-{}\0", std::process::id()).encode_utf16().collect()
}

fn watch() {
    let class = class_name();
    // SAFETY: `class` outlives the window made from it (this function runs
    // until the window is gone), the class struct is zeroed where unset, and
    // every handle is checked before it is used.
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            tracing::warn!("the OS session lock is not watched: {}", std::io::Error::last_os_error());
            return;
        }
        if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
            tracing::warn!("no session lock notifications: {}", std::io::Error::last_os_error());
        }
        // A machine with modern standby sends no suspend broadcast to a
        // window that did not ask.
        RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
        DestroyWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SendMessageW, PBT_APMPOWERSTATUSCHANGE, WTS_SESSION_UNLOCK,
    };

    /// The real window, on its own thread, with the messages Windows sends.
    #[test]
    fn a_locked_session_and_a_suspend_reach_the_stream() {
        use iced::futures::{FutureExt as _, StreamExt as _};
        let mut events = Box::pin(events());
        let class = class_name();
        let mut hwnd = std::ptr::null_mut();
        for _ in 0..200 {
            // SAFETY: a NUL-terminated class name and no title.
            hwnd = unsafe { FindWindowW(class.as_ptr(), std::ptr::null()) };
            if !hwnd.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!hwnd.is_null(), "no window to tell");
        let mut heard = |msg: u32, wparam: u32| {
            // SAFETY: a message with no pointers, to our own window; it is
            // handled before the call returns.
            unsafe { SendMessageW(hwnd, msg, wparam as WPARAM, 0) };
            events.next().now_or_never().flatten().is_some()
        };
        assert!(heard(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK));
        assert!(!heard(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK));
        assert!(heard(WM_POWERBROADCAST, PBT_APMSUSPEND));
        assert!(heard(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC));
        assert!(!heard(WM_POWERBROADCAST, PBT_APMPOWERSTATUSCHANGE));
    }
}
