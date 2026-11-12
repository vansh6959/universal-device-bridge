import { useState } from "react";
import { DesktopNotificationDto, DeviceView } from "../types";
import {
  IconBell,
  IconCheck,
  IconX,
  IconSend,
  IconShield,
  IconPhone,
} from "../components/Icons";

interface NotificationsViewProps {
  notifications: DesktopNotificationDto[];
  devices: DeviceView[];
  notificationBusy: boolean;
  onDismiss: (notif: DesktopNotificationDto) => void;
  onReply: (notif: DesktopNotificationDto, actionId: string, text: string) => void;
  onExecuteAction: (notif: DesktopNotificationDto, actionId: string) => void;
  onMarkAllRead: () => void;
}

export function NotificationsView({
  notifications,
  devices,
  notificationBusy,
  onDismiss,
  onReply,
  onExecuteAction,
  onMarkAllRead,
}: NotificationsViewProps) {
  const [replyInputs, setReplyInputs] = useState<Record<string, string>>({});
  const [filterDevice, setFilterDevice] = useState<string>("all");

  const unreadCount = notifications.filter((n) => n.unread).length;

  const filteredNotifications = notifications.filter((n) => {
    if (filterDevice === "all") return true;
    return n.device_id === filterDevice;
  });

  const handleSendReply = (notif: DesktopNotificationDto, actionId: string) => {
    const text = (replyInputs[notif.id] || "").trim();
    if (!text) return;
    onReply(notif, actionId, text);
    setReplyInputs((prev) => ({ ...prev, [notif.id]: "" }));
  };

  return (
    <div className="view-container">
      {/* Header & Global Controls */}
      <div className="section-header-row">
        <div>
          <div className="row" style={{ gap: "8px", alignItems: "center" }}>
            <h2 className="page-title">Notification Center</h2>
            {unreadCount > 0 && (
              <span className="badge-count">{unreadCount} New</span>
            )}
          </div>
          <p className="page-subtitle">
            Forwarded live from paired Android devices with genuine PendingIntent execution and inline reply support.
          </p>
        </div>
        <div className="header-actions">
          {unreadCount > 0 && (
            <button
              className="btn btn-secondary"
              onClick={onMarkAllRead}
              disabled={notificationBusy}
            >
              <IconCheck size={14} />
              <span>Mark All as Read</span>
            </button>
          )}
        </div>
      </div>

      {/* Filter Tabs by Device */}
      {devices.filter((d) => d.paired).length > 1 && (
        <div className="tab-pills">
          <button
            className={`tab-pill ${filterDevice === "all" ? "active" : ""}`}
            onClick={() => setFilterDevice("all")}
          >
            All Devices ({notifications.length})
          </button>
          {devices
            .filter((d) => d.paired)
            .map((dev) => (
              <button
                key={dev.device_id}
                className={`tab-pill ${filterDevice === dev.device_id ? "active" : ""}`}
                onClick={() => setFilterDevice(dev.device_id)}
              >
                {dev.name} (
                {notifications.filter((n) => n.device_id === dev.device_id).length})
              </button>
            ))}
        </div>
      )}

      {/* Notification Cards List */}
      <div className="notif-feed">
        {filteredNotifications.length === 0 ? (
          <div className="empty-box">
            <div className="empty-icon">
              <IconBell size={32} />
            </div>
            <div className="empty-title">All caught up</div>
            <p className="empty-desc">
              When notifications arrive on your Android device, they will appear here with rich interactive controls.
            </p>
          </div>
        ) : (
          filteredNotifications.map((n) => {
            const dev = devices.find((d) => d.device_id === n.device_id);
            const devName = dev?.name ?? "Android Device";

            return (
              <div
                key={n.id}
                className={`notif-card-full ${n.unread ? "unread" : ""}`}
              >
                <div className="notif-full-header">
                  <div className="notif-full-app">
                    {n.icon_png_b64 ? (
                      <img
                        src={`data:image/png;base64,${n.icon_png_b64}`}
                        alt={n.app_name}
                        className="notif-full-icon"
                      />
                    ) : (
                      <div className="notif-icon-fallback">
                        <IconPhone size={14} />
                      </div>
                    )}
                    <span className="notif-app-title">{n.app_name}</span>
                    {n.sub_text && <span className="notif-subtext">· {n.sub_text}</span>}
                    <span className="notif-device-tag">from {devName}</span>
                  </div>
                  <div className="notif-full-time mono">
                    {new Date(n.posted_at).toLocaleTimeString([], {
                      hour: "2-digit",
                      minute: "2-digit",
                    })}
                  </div>
                </div>

                <div className="notif-full-body">
                  <div className="notif-main-title">{n.title}</div>
                  <div className="notif-main-text">{n.text}</div>
                </div>

                {/* Actions and Inline Reply */}
                <div className="notif-full-footer">
                  <div className="notif-full-actions">
                    {n.actions.map((act) =>
                      act.action_type === "reply" ? null : (
                        <button
                          key={act.id}
                          className="btn btn-sm btn-secondary"
                          onClick={() => onExecuteAction(n, act.id)}
                          disabled={notificationBusy}
                        >
                          {act.title}
                        </button>
                      )
                    )}

                    {n.is_clearable && (
                      <button
                        className="btn btn-sm btn-ghost"
                        onClick={() => onDismiss(n)}
                        disabled={notificationBusy}
                      >
                        <IconX size={12} />
                        <span>Dismiss</span>
                      </button>
                    )}
                  </div>

                  {/* Inline Reply Input if available */}
                  {n.actions.some((a) => a.action_type === "reply") && (
                    <div className="notif-reply-section">
                      {n.actions
                        .filter((a) => a.action_type === "reply")
                        .map((act) => (
                          <div key={act.id} className="reply-input-bar">
                            <input
                              type="text"
                              className="reply-input"
                              placeholder={act.placeholder || "Type a reply to Android…"}
                              value={replyInputs[n.id] || ""}
                              onChange={(e) =>
                                setReplyInputs({
                                  ...replyInputs,
                                  [n.id]: e.target.value,
                                })
                              }
                              onKeyDown={(e) => {
                                if (e.key === "Enter") handleSendReply(n, act.id);
                              }}
                            />
                            <button
                              className="btn btn-sm btn-primary"
                              onClick={() => handleSendReply(n, act.id)}
                              disabled={notificationBusy || !(replyInputs[n.id] || "").trim()}
                            >
                              <IconSend size={12} />
                              <span>Reply</span>
                            </button>
                          </div>
                        ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Sensitive App Defense Architecture Callout */}
      <div className="glass-card privacy-card" style={{ marginTop: "24px" }}>
        <div className="privacy-header">
          <IconShield size={20} />
          <h4>Milestone 7 Multi-Layer Sensitive App Defense</h4>
        </div>
        <p className="privacy-text" style={{ fontSize: "13px", margin: "4px 0 10px" }}>
          To prevent unauthorized exposure of confidential credentials, 2FA codes, or payment prompts, UDB applies 5 defense layers on Android:
        </p>
        <ul className="privacy-list">
          <li>
            <strong>Layer 0 & 1 (Exclusion Registry):</strong> Authenticator apps (Google Authenticator, Microsoft Authenticator), password managers (1Password, Bitwarden, KeePass, LastPass), and payment apps (Google Pay, PayPal) are blocked at the source.
          </li>
          <li>
            <strong>Layer 2 (Keyword Segments):</strong> Package names matching sensitive keywords (e.g. <code>.bank.</code>, <code>.wallet.</code>, <code>.crypto.</code>) are filtered.
          </li>
          <li>
            <strong>Layer 3 & 4 (Category & Ongoing):</strong> Android system notifications and ongoing background service notices are excluded.
          </li>
          <li>
            <strong>Layer 5 (Best-Effort Secondary OTP Redaction):</strong> One-time passcode patterns in messages are detected and redacted into <code>[REDACTED-CODE]</code>.
          </li>
        </ul>
      </div>
    </div>
  );
}
