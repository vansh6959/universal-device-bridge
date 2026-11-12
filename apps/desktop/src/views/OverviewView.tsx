import {
  DeviceView,
  TransferUpdate,
  IncomingOffer,
  DesktopNotificationDto,
  ClipboardActivityItem,
  IdentityInfo,
  RuntimeInfo,
} from "../types";
import {
  IconDevices,
  IconTransfers,
  IconClipboard,
  IconBell,
  IconSend,
  IconQrCode,
  IconPause,
  IconPlay,
  IconX,
  IconCheck,
  IconPhone,
  IconLaptop,
} from "../components/Icons";

interface OverviewViewProps {
  identity: IdentityInfo | null;
  runtime: RuntimeInfo | null;
  devices: DeviceView[];
  transfer: TransferUpdate | null;
  incoming: IncomingOffer | null;
  notifications: DesktopNotificationDto[];
  clipboardPaused: boolean;
  clipboardActivity: ClipboardActivityItem[];
  transferBusy: boolean;
  receiveBusy: boolean;
  controlBusy: boolean;
  onNavigate: (tab: string) => void;
  onOpenPairing: () => void;
  onSendFile: (deviceId?: string) => void;
  onAcceptIncoming: () => void;
  onDeclineIncoming: () => void;
  onControlTransfer: (action: "pause" | "resume" | "cancel") => void;
  onResumeInterrupted: () => void;
}

export function OverviewView({
  identity,
  runtime,
  devices,
  transfer,
  incoming,
  notifications,
  clipboardPaused,
  clipboardActivity,
  transferBusy,
  receiveBusy,
  controlBusy,
  onNavigate,
  onOpenPairing,
  onSendFile,
  onAcceptIncoming,
  onDeclineIncoming,
  onControlTransfer,
  onResumeInterrupted,
}: OverviewViewProps) {
  const paired = devices.filter((d) => d.paired);
  const connected = devices.filter((d) => d.state === "connected");
  const unreadNotifs = notifications.filter((n) => n.unread);

  return (
    <div className="view-container">
      {/* Welcome Hero / Status Header */}
      <div className="hero-banner">
        <div className="hero-content">
          <div className="hero-badge">
            <span className={`status-dot ${connected.length > 0 ? "active" : ""}`} />
            <span>
              {connected.length > 0
                ? `${connected.length} device${connected.length > 1 ? "s" : ""} connected`
                : "Bridge active — awaiting connections"}
            </span>
          </div>
          <h2 className="hero-title">Universal Device Bridge</h2>
          <p className="hero-subtitle">
            Seamless peer-to-peer file transfer, universal clipboard, and notification synchronization between {identity?.name || "Windows"} and Android over local Wi-Fi.
          </p>
        </div>
        <div className="hero-actions">
          <button
            className="btn btn-primary"
            onClick={() => onSendFile()}
            disabled={connected.length === 0 || transferBusy}
          >
            <IconSend size={15} />
            <span>Send File</span>
          </button>
          <button className="btn btn-secondary" onClick={onOpenPairing} disabled={!runtime}>
            <IconQrCode size={15} />
            <span>Pair Device</span>
          </button>
        </div>
      </div>

      {/* Metric Cards Grid */}
      <div className="metrics-grid">
        <div className="metric-card" onClick={() => onNavigate("devices")}>
          <div className="metric-header">
            <span className="metric-label">Devices</span>
            <div className="metric-icon-wrap">
              <IconDevices size={16} />
            </div>
          </div>
          <div className="metric-value">{paired.length}</div>
          <div className="metric-sub">
            <span className={connected.length > 0 ? "text-success" : "text-muted"}>
              {connected.length} active on LAN
            </span>
          </div>
        </div>

        <div className="metric-card" onClick={() => onNavigate("transfers")}>
          <div className="metric-header">
            <span className="metric-label">Transfers</span>
            <div className="metric-icon-wrap">
              <IconTransfers size={16} />
            </div>
          </div>
          <div className="metric-value">
            {transfer && transfer.stage !== "done" && transfer.stage !== "failed"
              ? transfer.stage === "paused"
                ? "Paused"
                : "Active"
              : incoming
              ? "1 Incoming"
              : "Idle"}
          </div>
          <div className="metric-sub">
            {transfer ? (
              <span>
                {Math.round(
                  ((transfer.direction === "from_android"
                    ? transfer.bytes_received
                    : transfer.bytes_sent) *
                    100) /
                    (transfer.total_bytes || 1)
                )}
                % · {transfer.name}
              </span>
            ) : incoming ? (
              <span className="text-accent">{incoming.name}</span>
            ) : (
              <span className="text-muted">M0–M5 verified engine</span>
            )}
          </div>
        </div>

        <div className="metric-card" onClick={() => onNavigate("clipboard")}>
          <div className="metric-header">
            <span className="metric-label">Clipboard</span>
            <div className="metric-icon-wrap">
              <IconClipboard size={16} />
            </div>
          </div>
          <div className="metric-value">
            <span className={clipboardPaused ? "text-warn" : "text-success"}>
              {clipboardPaused ? "Paused" : "Synced"}
            </span>
          </div>
          <div className="metric-sub">
            <span>
              {clipboardActivity.length > 0
                ? `${clipboardActivity.length} recent event${clipboardActivity.length > 1 ? "s" : ""}`
                : "In-memory sync active"}
            </span>
          </div>
        </div>

        <div className="metric-card" onClick={() => onNavigate("notifications")}>
          <div className="metric-header">
            <span className="metric-label">Notifications</span>
            <div className="metric-icon-wrap">
              <IconBell size={16} />
            </div>
          </div>
          <div className="metric-value">
            {unreadNotifs.length > 0 ? (
              <span className="text-accent">{unreadNotifs.length} Unread</span>
            ) : (
              <span>{notifications.length} Total</span>
            )}
          </div>
          <div className="metric-sub">
            <span>Android $\rightarrow$ Windows live bridge</span>
          </div>
        </div>
      </div>

      {/* Incoming Transfer Prompt (if any) */}
      {incoming && (
        <div className="banner-prompt">
          <div className="prompt-icon">
            <IconTransfers size={24} />
          </div>
          <div className="prompt-body">
            <div className="prompt-title">Incoming File Transfer</div>
            <div className="prompt-desc">
              <strong>
                {devices.find((d) => d.device_id === incoming.device_id)?.name ?? "Paired device"}
              </strong>{" "}
              wants to send <strong>{incoming.name}</strong> (
              {(incoming.size / (1024 * 1024)).toFixed(2)} MB)
            </div>
          </div>
          <div className="prompt-actions">
            <button
              className="btn btn-primary"
              onClick={onAcceptIncoming}
              disabled={receiveBusy}
            >
              <IconCheck size={14} />
              <span>{receiveBusy ? "Choosing save path…" : "Accept & Save"}</span>
            </button>
            <button
              className="btn btn-danger-outline"
              onClick={onDeclineIncoming}
              disabled={receiveBusy}
            >
              <IconX size={14} />
              <span>Decline</span>
            </button>
          </div>
        </div>
      )}

      {/* Active Transfer Card (if any in flight) */}
      {transfer && (
        <div className="glass-card active-transfer-card">
          <div className="card-top">
            <div>
              <span className="card-badge">
                {transfer.stage === "paused"
                  ? "Transfer Paused"
                  : transfer.stage === "done"
                  ? "Transfer Completed"
                  : transfer.stage === "failed"
                  ? "Transfer Failed"
                  : "Active Transfer"}
              </span>
              <h3 className="transfer-title">{transfer.name}</h3>
            </div>
            <div className="transfer-direction">
              {transfer.direction === "from_android" ? (
                <span>Android → This PC</span>
              ) : (
                <span>This PC → Android</span>
              )}
            </div>
          </div>

          {/* Progress Bar */}
          {(() => {
            const bytes =
              transfer.direction === "from_android"
                ? transfer.bytes_received
                : transfer.bytes_sent;
            const pct =
              transfer.total_bytes > 0
                ? Math.min(100, Math.round((bytes * 100) / transfer.total_bytes))
                : 0;
            const moving = [
              "streaming",
              "receiving",
              "resuming",
              "hashing",
              "awaiting accept",
              "awaiting result",
              "verifying",
            ].includes(transfer.stage);
            const canPause =
              (moving || transfer.stage === "pausing") &&
              transfer.peer_controls &&
              !controlBusy;
            const canResume =
              transfer.stage === "paused" &&
              transfer.peer_controls &&
              !controlBusy;
            const canRestart =
              transfer.stage === "interrupted" &&
              transfer.direction === "to_android" &&
              !controlBusy;
            const canCancel =
              !["done", "cancelled", "failed"].includes(transfer.stage) &&
              !controlBusy;

            return (
              <>
                <div className="progress-container">
                  <div className="progress-bar-bg">
                    <div
                      className={`progress-bar-fill ${
                        transfer.stage === "paused" ? "paused" : ""
                      }`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <div className="progress-stats">
                    <span className="mono">
                      {(bytes / (1024 * 1024)).toFixed(1)} /{" "}
                      {(transfer.total_bytes / (1024 * 1024)).toFixed(1)} MB ({pct}%)
                    </span>
                    <span className="mono text-muted">
                      {transfer.stage}
                      {transfer.verified ? " · SHA-256 Verified" : ""}
                    </span>
                  </div>
                </div>

                <div className="transfer-controls">
                  {canPause && (
                    <button
                      className="btn btn-sm btn-secondary"
                      onClick={() => onControlTransfer("pause")}
                    >
                      <IconPause size={13} />
                      <span>Pause</span>
                    </button>
                  )}
                  {canResume && (
                    <button
                      className="btn btn-sm btn-primary"
                      onClick={() => onControlTransfer("resume")}
                    >
                      <IconPlay size={13} />
                      <span>Resume</span>
                    </button>
                  )}
                  {canRestart && (
                    <button
                      className="btn btn-sm btn-primary"
                      onClick={onResumeInterrupted}
                    >
                      <IconPlay size={13} />
                      <span>Resume on this PC</span>
                    </button>
                  )}
                  {canCancel && (
                    <button
                      className="btn btn-sm btn-danger-outline"
                      onClick={() => onControlTransfer("cancel")}
                    >
                      <IconX size={13} />
                      <span>Cancel</span>
                    </button>
                  )}
                </div>
              </>
            );
          })()}
        </div>
      )}

      {/* Connected Devices Strip */}
      <div className="glass-card">
        <div className="section-header">
          <div>
            <h3 className="section-title">Connected Devices</h3>
            <p className="section-subtitle">Paired devices available for peer operations</p>
          </div>
          <button className="btn btn-sm btn-secondary" onClick={() => onNavigate("devices")}>
            Manage Devices
          </button>
        </div>

        {paired.length === 0 ? (
          <div className="empty-box">
            <div className="empty-icon">
              <IconDevices size={32} />
            </div>
            <div className="empty-title">No paired devices</div>
            <p className="empty-desc">
              Pair your Android phone or tablet to start transferring files, sharing clipboard, and receiving notifications.
            </p>
            <button className="btn btn-primary" onClick={onOpenPairing}>
              <IconQrCode size={14} />
              <span>Show Pairing Code</span>
            </button>
          </div>
        ) : (
          <div className="device-cards-grid">
            {paired.map((dev) => (
              <div key={dev.device_id} className="device-summary-card">
                <div className="device-summary-icon">
                  {dev.platform.toLowerCase().includes("android") ? (
                    <IconPhone size={20} />
                  ) : (
                    <IconLaptop size={20} />
                  )}
                </div>
                <div className="device-summary-info">
                  <div className="device-summary-name">{dev.name}</div>
                  <div className="device-summary-meta">
                    <span className={`status-pill ${dev.state}`}>
                      {dev.state === "connected" ? "Connected" : dev.state}
                    </span>
                    <span className="device-platform">{dev.platform}</span>
                  </div>
                </div>
                <div className="device-summary-actions">
                  {dev.state === "connected" && (
                    <button
                      className="btn btn-sm btn-primary"
                      onClick={() => onSendFile(dev.device_id)}
                      disabled={transferBusy}
                    >
                      <IconSend size={13} />
                      <span>Send</span>
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Two Column Section: Recent Notifications & Recent Clipboard */}
      <div className="two-col-grid">
        {/* Recent Notifications Widget */}
        <div className="glass-card">
          <div className="section-header">
            <div>
              <h3 className="section-title">Recent Notifications</h3>
              <p className="section-subtitle">Synced from Android</p>
            </div>
            <button
              className="btn btn-sm btn-ghost"
              onClick={() => onNavigate("notifications")}
            >
              View All ({notifications.length})
            </button>
          </div>

          {notifications.length === 0 ? (
            <div className="empty-mini">
              <IconBell size={24} />
              <span>No notifications yet</span>
            </div>
          ) : (
            <div className="mini-feed">
              {notifications.slice(0, 3).map((n) => (
                <div key={n.id} className={`mini-notif-item ${n.unread ? "unread" : ""}`}>
                  {n.icon_png_b64 ? (
                    <img
                      src={`data:image/png;base64,${n.icon_png_b64}`}
                      alt={n.app_name}
                      className="mini-notif-icon"
                    />
                  ) : (
                    <div className="mini-notif-icon-fallback">📱</div>
                  )}
                  <div className="mini-notif-content">
                    <div className="mini-notif-header">
                      <span className="mini-notif-app">{n.app_name}</span>
                      <span className="mini-notif-time">
                        {new Date(n.posted_at).toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </span>
                    </div>
                    <div className="mini-notif-title">{n.title}</div>
                    <div className="mini-notif-text">{n.text}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent Clipboard Activity Widget */}
        <div className="glass-card">
          <div className="section-header">
            <div>
              <h3 className="section-title">Clipboard Activity</h3>
              <p className="section-subtitle">
                {clipboardPaused ? "Sync is paused" : "Universal sync active"}
              </p>
            </div>
            <button
              className="btn btn-sm btn-ghost"
              onClick={() => onNavigate("clipboard")}
            >
              Activity Log
            </button>
          </div>

          {clipboardActivity.length === 0 ? (
            <div className="empty-mini">
              <IconClipboard size={24} />
              <span>No clipboard events recorded</span>
            </div>
          ) : (
            <div className="mini-feed">
              {clipboardActivity.slice(0, 4).map((item, idx) => (
                <div key={idx} className="mini-clip-item">
                  <span
                    className={`clip-dir-badge ${
                      item.direction === "sent" ? "out" : "in"
                    }`}
                  >
                    {item.direction === "sent" ? "↑ OUT" : "↓ IN"}
                  </span>
                  <div className="mini-clip-info">
                    <span className="mono">
                      {item.bytes} bytes · {item.digest_prefix}…
                    </span>
                    <span className="text-muted">
                      {item.peer_name || item.peer_id.slice(0, 8)}
                    </span>
                  </div>
                  <span className="mini-clip-time mono">
                    {new Date(item.timestamp_ms).toLocaleTimeString([], {
                      hour: "2-digit",
                      minute: "2-digit",
                    })}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
