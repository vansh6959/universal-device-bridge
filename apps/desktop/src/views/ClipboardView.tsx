import { DeviceView, ClipboardActivityItem } from "../types";
import {
  IconClipboard,
  IconShield,
  IconPhone,
  IconLaptop,
} from "../components/Icons";

interface ClipboardViewProps {
  devices: DeviceView[];
  clipboardPaused: boolean;
  clipboardGrants: Record<string, boolean>;
  clipboardActivity: ClipboardActivityItem[];
  clipboardBusy: boolean;
  onTogglePause: () => void;
  onToggleDeviceGrant: (deviceId: string) => void;
  onClearActivity: () => void;
}

export function ClipboardView({
  devices,
  clipboardPaused,
  clipboardGrants,
  clipboardActivity,
  clipboardBusy,
  onTogglePause,
  onToggleDeviceGrant,
  onClearActivity,
}: ClipboardViewProps) {
  const paired = devices.filter((d) => d.paired);

  return (
    <div className="view-container">
      {/* Header & Global Control */}
      <div className="section-header-row">
        <div>
          <h2 className="page-title">Universal Clipboard</h2>
          <p className="page-subtitle">
            Bidirectional clipboard synchronization using in-memory Lamport revisions and digest loop prevention.
          </p>
        </div>
        <div className="header-actions">
          <button
            className={`btn ${clipboardPaused ? "btn-primary" : "btn-secondary"}`}
            onClick={onTogglePause}
            disabled={clipboardBusy}
          >
            <IconClipboard size={15} />
            <span>{clipboardPaused ? "Resume Global Sync" : "Pause Global Sync"}</span>
          </button>
        </div>
      </div>

      {/* Sync Status Hero */}
      <div className="glass-card">
        <div className="card-top">
          <div className="row" style={{ gap: "12px" }}>
            <div className="metric-icon-wrap" style={{ width: "42px", height: "42px" }}>
              <IconClipboard size={22} />
            </div>
            <div>
              <div className="row" style={{ gap: "8px", alignItems: "center" }}>
                <h3 className="section-title" style={{ margin: 0 }}>
                  Synchronization Status
                </h3>
                <span
                  className={`status-pill ${
                    clipboardPaused ? "connection_failed" : "connected"
                  }`}
                >
                  {clipboardPaused ? "Paused" : "Active & Listening"}
                </span>
              </div>
              <p className="section-subtitle" style={{ margin: "2px 0 0" }}>
                {clipboardPaused
                  ? "Local clipboard changes are not being broadcast to peers."
                  : "Changes to Windows clipboard are broadcast over pinned TLS to granted peers."}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Privacy & Android Honesty Banner */}
      <div className="glass-card privacy-card">
        <div className="privacy-header">
          <IconShield size={20} />
          <h4>Privacy & OS Architecture Guarantees</h4>
        </div>
        <ul className="privacy-list">
          <li>
            <strong>100% Memory-Only Invariant:</strong> Clipboard text is strictly ephemeral. It is never persisted to SQLite, never written to temporary files, and never printed in logs or traces.
          </li>
          <li>
            <strong>Android 10+ Background Restriction:</strong> Android restricts background clipboard capture for privacy. UDB captures clipboard when open in foreground, or via manual "Send to PC" / "Paste from Windows".
          </li>
          <li>
            <strong>Loop Prevention & Deduplication:</strong> SHA-256 digests and monotonic Lamport floor tracking ensure copied text never echoes in a feedback loop.
          </li>
        </ul>
      </div>

      {/* Per-Device Sync Grants */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <h3 className="section-title">Per-Device Synchronization Grants</h3>
            <p className="section-subtitle">
              Authorize specific paired peers to send and receive clipboard updates.
            </p>
          </div>
        </div>

        {paired.length === 0 ? (
          <p className="empty-mini-text">No paired devices found.</p>
        ) : (
          <div className="grant-list">
            {paired.map((dev) => {
              const supports = dev.capabilities.includes("clipboard");
              const granted = !!clipboardGrants[dev.device_id];

              return (
                <div key={dev.device_id} className="grant-row">
                  <div className="grant-info">
                    <div className="device-avatar small">
                      {dev.platform.toLowerCase().includes("android") ? (
                        <IconPhone size={16} />
                      ) : (
                        <IconLaptop size={16} />
                      )}
                    </div>
                    <div>
                      <div className="grant-device-name">{dev.name}</div>
                      <div className="mono text-muted" style={{ fontSize: "11px" }}>
                        {dev.platform} · {dev.device_id.slice(0, 16)}…
                      </div>
                    </div>
                  </div>

                  <div className="grant-controls">
                    {!supports ? (
                      <span className="status-pill offline">Unsupported</span>
                    ) : (
                      <>
                        <span
                          className={`status-pill ${
                            granted && !clipboardPaused ? "connected" : "offline"
                          }`}
                        >
                          {granted ? (clipboardPaused ? "Paused" : "Enabled") : "Disabled"}
                        </span>
                        <button
                          className={`btn btn-sm ${granted ? "btn-secondary" : "btn-primary"}`}
                          onClick={() => onToggleDeviceGrant(dev.device_id)}
                          disabled={clipboardBusy}
                        >
                          {granted ? "Disable" : "Enable"}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Live Clipboard Activity Feed */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <h3 className="section-title">Recent Clipboard Activity</h3>
            <p className="section-subtitle">
              Real-time audit log of exchanged digests (content is never displayed).
            </p>
          </div>
          {clipboardActivity.length > 0 && (
            <button className="btn btn-sm btn-ghost" onClick={onClearActivity}>
              Clear Activity
            </button>
          )}
        </div>

        {clipboardActivity.length === 0 ? (
          <div className="empty-box" style={{ padding: "32px 0" }}>
            <p className="empty-desc">No clipboard events recorded in this session.</p>
          </div>
        ) : (
          <div className="activity-table">
            {clipboardActivity.map((item, idx) => (
              <div key={idx} className="activity-row">
                <div className="activity-dir">
                  <span
                    className={`dir-badge ${item.direction === "sent" ? "out" : "in"}`}
                  >
                    {item.direction === "sent" ? "↑ SENT" : "↓ RCVD"}
                  </span>
                </div>
                <div className="activity-main">
                  <span className="mono">
                    {item.bytes} bytes · digest {item.digest_prefix}…
                  </span>
                  <span className="text-muted" style={{ fontSize: "12px", marginLeft: "8px" }}>
                    {item.peer_name || item.peer_id.slice(0, 8)}
                  </span>
                </div>
                <div className="activity-time mono">
                  {new Date(item.timestamp_ms).toLocaleTimeString([], {
                    hour: "2-digit",
                    minute: "2-digit",
                    second: "2-digit",
                  })}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
