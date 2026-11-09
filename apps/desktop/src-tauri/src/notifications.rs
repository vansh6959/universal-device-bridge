//! Memory-only notification store and native toast integration for desktop.
//! Zero text persistence to SQLite or disk. All state is cleared on app exit or revocation.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use udb_proto::messages::{NotificationAction, NotifyPushPayload};

pub const MAX_NOTIFICATIONS_PER_DEVICE: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopNotification {
    pub id: String,
    pub device_id: String,
    pub key_hash: String,
    pub generation: u64,
    pub pkg: String,
    pub app_name: String,
    pub title: String,
    pub text: String,
    pub sub_text: Option<String>,
    pub posted_at: u64,
    pub category: Option<String>,
    pub is_clearable: bool,
    pub is_ongoing: bool,
    pub actions: Vec<NotificationAction>,
    pub icon_png_b64: Option<String>,
    pub unread: bool,
}

impl DesktopNotification {
    pub fn from_payload(device_id: &str, p: NotifyPushPayload) -> Self {
        Self {
            id: p.id,
            device_id: device_id.to_string(),
            key_hash: p.key_hash,
            generation: p.generation,
            pkg: p.pkg,
            app_name: p.app_name,
            title: p.title,
            text: p.text,
            sub_text: p.sub_text,
            posted_at: p.posted_at,
            category: p.category,
            is_clearable: p.is_clearable,
            is_ongoing: p.is_ongoing,
            actions: p.actions,
            icon_png_b64: p.icon_png_b64,
            unread: true,
        }
    }
}

pub struct NotificationStore {
    items: Mutex<HashMap<String, VecDeque<DesktopNotification>>>,
}

impl Default for NotificationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationStore {
    pub fn new() -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
        }
    }

    /// Add or coalesce incoming notification.
    /// If key_hash matches an existing item for this device, updates in place.
    pub fn add(&self, notif: DesktopNotification) {
        if let Ok(mut map) = self.items.lock() {
            let deque = map.entry(notif.device_id.clone()).or_default();
            // Check if key_hash already exists to coalesce rapid updates
            if let Some(existing) = deque.iter_mut().find(|n| n.key_hash == notif.key_hash) {
                *existing = notif;
                return;
            }
            if deque.len() >= MAX_NOTIFICATIONS_PER_DEVICE {
                deque.pop_back();
            }
            deque.push_front(notif);
        }
    }

    pub fn dismiss(&self, device_id: &str, key_hash: &str) -> Option<DesktopNotification> {
        let mut map = self.items.lock().ok()?;
        let deque = map.get_mut(device_id)?;
        if let Some(pos) = deque.iter().position(|n| n.key_hash == key_hash) {
            return deque.remove(pos);
        }
        None
    }

    pub fn dismiss_by_id(&self, device_id: &str, notification_id: &str) -> Option<DesktopNotification> {
        let mut map = self.items.lock().ok()?;
        let deque = map.get_mut(device_id)?;
        if let Some(pos) = deque.iter().position(|n| n.id == notification_id) {
            return deque.remove(pos);
        }
        None
    }

    pub fn mark_all_read(&self) {
        if let Ok(mut map) = self.items.lock() {
            for deque in map.values_mut() {
                for item in deque.iter_mut() {
                    item.unread = false;
                }
            }
        }
    }

    pub fn list_all(&self) -> Vec<DesktopNotification> {
        let Ok(map) = self.items.lock() else {
            return Vec::new();
        };
        let mut all: Vec<DesktopNotification> = map.values().flatten().cloned().collect();
        all.sort_by(|a, b| b.posted_at.cmp(&a.posted_at));
        all
    }

    pub fn clear_device(&self, device_id: &str) {
        if let Ok(mut map) = self.items.lock() {
            map.remove(device_id);
        }
    }

    pub fn clear_all(&self) {
        if let Ok(mut map) = self.items.lock() {
            map.clear();
        }
    }
}

#[cfg(windows)]
pub fn show_desktop_toast(title: &str, body: &str, app_name: &str) {
    let t = title.replace('"', "`\"").replace('\n', " ");
    let b = body.replace('"', "`\"").replace('\n', " ");
    let a = app_name.replace('"', "`\"").replace('\n', " ");
    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
        $template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
        $textNodes = $template.GetElementsByTagName('text'); \
        $textNodes.Item(0).AppendChild($template.CreateTextNode(\"{a}: {t}\")) > $null; \
        $textNodes.Item(1).AppendChild($template.CreateTextNode(\"{b}\")) > $null; \
        $toast = [Windows.UI.Notifications.ToastNotification]::new($template); \
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('app.udb.desktop').Show($toast);"
    );
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .spawn();
}

#[cfg(not(windows))]
pub fn show_desktop_toast(_title: &str, _body: &str, _app_name: &str) {}

