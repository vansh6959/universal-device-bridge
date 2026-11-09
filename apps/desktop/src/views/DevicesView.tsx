import { useState } from "react";
import { DeviceView, Peer, QrOffer, STATE_LABELS } from "../types";
import {
  IconDevices,
  IconSend,
  IconQrCode,
  IconPhone,
  IconLaptop,
  IconCheck,
  IconX,
  IconCopy,
  IconShield,
  IconWifi,
} from "../components/Icons";

interface DevicesViewProps {
  devices: DeviceView[];
  offer: QrOffer | null;
  qrSvg: string | null;
  remaining: number;
  copyState: "idle" | "copying" | "done" | "error";
  pending: Peer | null;
  decisionBusy: boolean;
  actionError: string | null;
  pairingFailure: string | null;
  offerError: string | null;
  transferBusy: boolean;
  clipboardGrants: Record<string, boolean>;
  notificationSyncGrants: Record<string, boolean>;
  onOpenOffer: () => void;
  onCloseOffer: () => void;
  onCopyOfferLink: () => void;
  onDecidePairing: (approve: boolean) => void;
  onAct: (command: string, deviceId: string) => void;
  onSendFile: (deviceId: string) => void;
  onToggleClipboardSync: (deviceId: string) => void;
  onToggleNotificationSync: (deviceId: string) => void;
}

export function DevicesView({
  devices,
  offer,
  qrSvg,
  remaining,
  copyState,
  pending,
  decisionBusy,
  actionError,
  pairingFailure,
  offerError,
  transferBusy,
  clipboardGrants,
  notificationSyncGrants,
  onOpenOffer,
  onCloseOffer,
  onCopyOfferLink,
  onDecidePairing,
  onAct,
  onSendFile,
  onToggleClipboardSync,
  onToggleNotificationSync,
}: DevicesViewProps) {
  const [filter, setFilter] = useState<"all" | "connected" | "offline">("all");
  const paired = devices.filter((d) => d.paired);
  const nearby = devices.filter((d) => !d.paired);

  const filteredPaired = paired.filter((d) => {
    if (filter === "connected") return d.state === "connected";
    if (filter === "offline") return d.state !== "connected";
    return true;
  });

  return (
    <div className="view-container">
      {/* Top Header & Actions */}
      <div className="section-header-row">
        <div>
          <h2 className="page-title">Devices & Pairing</h2>
          <p className="page-subtitle">
            Manage cryptographically verified peers, local mDNS discovery, and cross-device synchronization capabilities.
          </p>
        </div>
        <div className="header-actions">
          <button className="btn btn-primary" onClick={onOpenOffer}>
            <IconQrCode size={15} />
            <span>Add / Pair Device</span>
          </button>
        </div>
      </div>

      {actionError && <div className="banner banner-error">{actionError}</div>}
      {pairingFailure && <div className="banner banner-error">{pairingFailure}</div>}

      {/* Filter Tabs for Paired Devices */}
      <div className="tab-pills">
        <button
          className={`tab-pill ${filter === "all" ? "active" : ""}`}
          onClick={() => setFilter("all")}
        >
          All Paired ({paired.length})
        </button>
        <button
          className={`tab-pill ${filter === "connected" ? "active" : ""}`}
          onClick={() => setFilter("connected")}
        >
          Connected ({paired.filter((d) => d.state === "connected").length})
        </button>
        <button
          className={`tab-pill ${filter === "offline" ? "active" : ""}`}
          onClick={() => setFilter("offline")}
        >
          Offline ({paired.filter((d) => d.state !== "connected").length})
        </button>
      </div>

      {/* Paired Devices Section */}
      <div className="devices-section">
        {filteredPaired.length === 0 ? (
          <div className="empty-box">
            <div className="empty-icon">
              <IconDevices size={32} />
            </div>
            <div className="empty-title">
              {filter === "all"
                ? "No paired devices"
                : filter === "connected"
                ? "No devices currently connected"
                : "No offline devices"}
            </div>
            <p className="empty-desc">
              Pair your Android device by generating a QR code or entering a direct pairing link.
            </p>
            {filter === "all" && (
              <button className="btn btn-primary" onClick={onOpenOffer}>
                <IconQrCode size={14} />
                <span>Show Pairing QR</span>
              </button>
            )}
          </div>
        ) : (
          <div className="devices-grid">
            {filteredPaired.map((dev) => {
              const connected = dev.state === "connected";
              const supportsClip = dev.capabilities.includes("clipboard");
              const supportsNotif = dev.capabilities.includes("notifications");
              const clipActive = !!clipboardGrants[dev.device_id];
              const notifActive = !!notificationSyncGrants[dev.device_id];

              return (
                <div key={dev.device_id} className="device-detail-card">
                  <div className="device-card-header">
                    <div className="device-avatar">
                      {dev.platform.toLowerCase().includes("android") ? (
                        <IconPhone size={22} />
                      ) : (
                        <IconLaptop size={22} />
                      )}
                    </div>
                    <div className="device-main-info">
                      <div className="device-title-row">
                        <span className="device-name">{dev.name}</span>
                        <span className={`status-pill ${dev.state}`}>
                          {STATE_LABELS[dev.state] || dev.state}
                        </span>
                      </div>
                      <div className="device-platform-badge">
                        {dev.platform} · Protocol v{dev.protocol_version}
                      </div>
                    </div>
                  </div>

                  <div className="device-meta-rows">
                    <div className="device-meta-row">
                      <span className="meta-label">Device ID</span>
                      <span className="meta-value mono" title={dev.device_id}>
                        {dev.device_id.slice(0, 16)}…{dev.device_id.slice(-8)}
                      </span>
                    </div>
                    {dev.endpoint && (
                      <div className="device-meta-row">
                        <span className="meta-label">Endpoint</span>
                        <span className="meta-value mono">{dev.endpoint}</span>
                      </div>
                    )}
                    <div className="device-meta-row">
                      <span className="meta-label">Last Seen</span>
                      <span className="meta-value">
                        {dev.last_seen > 0
                          ? new Date(dev.last_seen * 1000).toLocaleString()
                          : "Never"}
                      </span>
                    </div>
                  </div>

                  {/* Capabilities & Toggles */}
                  <div className="capabilities-box">
                    <span className="cap-label">Capabilities & Sync Grants:</span>
                    <div className="cap-chips">
                      <span className="cap-chip active">
                        <IconShield size={12} />
                        <span>Pinned TLS</span>
                      </span>

                      {supportsClip ? (
                        <button
                          className={`cap-toggle-btn ${clipActive ? "enabled" : "disabled"}`}
                          onClick={() => onToggleClipboardSync(dev.device_id)}
                        >
                          <span>Clipboard: {clipActive ? "On" : "Off"}</span>
                        </button>
                      ) : (
                        <span className="cap-chip unsupported">No Clipboard</span>
                      )}

                      {supportsNotif ? (
                        <button
                          className={`cap-toggle-btn ${notifActive ? "enabled" : "disabled"}`}
                          onClick={() => onToggleNotificationSync(dev.device_id)}
                        >
                          <span>Notifs: {notifActive ? "On" : "Off"}</span>
                        </button>
                      ) : (
                        <span className="cap-chip unsupported">No Notifications</span>
                      )}
                    </div>
                  </div>

                  {/* Card Actions */}
                  <div className="device-card-actions">
                    {connected ? (
                      <>
                        <button
                          className="btn btn-sm btn-primary"
                          onClick={() => onSendFile(dev.device_id)}
                          disabled={transferBusy}
                        >
                          <IconSend size={13} />
                          <span>Send File</span>
                        </button>
                        <button
                          className="btn btn-sm btn-secondary"
                          onClick={() => onAct("disconnect_device", dev.device_id)}
                        >
                          Disconnect
                        </button>
                      </>
                    ) : (
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={() => onAct("connect_device", dev.device_id)}
                      >
                        Connect
                      </button>
                    )}

                    <button
                      className="btn btn-sm btn-danger-outline"
                      onClick={() => onAct("revoke_device", dev.device_id)}
                      title="Deletes stored certificates and removes trust immediately"
                    >
                      Revoke
                    </button>
                    <button
                      className="btn btn-sm btn-ghost"
                      onClick={() => onAct("forget_device", dev.device_id)}
                      title="Forgets device from local preferences and paired store"
                    >
                      Forget
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Discovered LAN Devices (mDNS) */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <div className="row" style={{ gap: "8px" }}>
              <IconWifi size={18} />
              <h3 className="section-title">Nearby LAN Devices (mDNS Discovery)</h3>
            </div>
            <p className="section-subtitle">
              Discovered advertising UDB service over local network multicast.
            </p>
          </div>
        </div>

        {nearby.length === 0 ? (
          <p className="empty-mini-text">
            No unpaired devices discovered on the local network right now. When an unlinked device launches UDB, it will appear here.
          </p>
        ) : (
          <div className="nearby-list">
            {nearby.map((d) => (
              <div key={d.device_id} className="nearby-row">
                <div className="nearby-info">
                  <span className="nearby-name">{d.name}</span>
                  <span className="mono nearby-id">{d.device_id.slice(0, 24)}…</span>
                </div>
                <div className="nearby-right">
                  <span className="nearby-platform">{d.platform}</span>
                  <span className="status-pill available">Available</span>
                  <button className="btn btn-sm btn-secondary" onClick={onOpenOffer}>
                    Pair
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Pairing QR Dialog */}
      {offer && (
        <div className="overlay" role="dialog" aria-label="Pairing QR">
          <div className="dialog">
            <div className="dialog-header">
              <h2>Pair New Device</h2>
              <button className="btn-close" onClick={onCloseOffer}>
                <IconX size={16} />
              </button>
            </div>
            <p className="dialog-desc">
              Scan this QR code from UDB on your Android device to initiate an authenticating SPAKE2+ handshake.
            </p>
            <div className="qr-container">
              {qrSvg ? (
                <div dangerouslySetInnerHTML={{ __html: qrSvg }} />
              ) : (
                <p className="muted">Generating pairing token…</p>
              )}
            </div>
            <div className="countdown-badge">Expires in {remaining} seconds</div>
            <div className="pin-info">
              <span className="mono-label">PIN Digest:</span>
              <span className="mono">{offer.pin_sha256}</span>
            </div>

            <div className="link-fallback-box">
              <label className="label" htmlFor="pairing-link">
                Pairing Link (Camera-free alternative)
              </label>
              <div className="row" style={{ gap: "8px" }}>
                <textarea
                  id="pairing-link"
                  className="mono link-textarea"
                  readOnly
                  value={offer.qr_text}
                  rows={2}
                  onFocus={(e) => e.currentTarget.select()}
                />
                <button
                  className="btn btn-secondary"
                  onClick={onCopyOfferLink}
                  disabled={copyState === "copying"}
                >
                  <IconCopy size={13} />
                  <span>
                    {copyState === "done"
                      ? "Copied"
                      : copyState === "error"
                      ? "Retry"
                      : "Copy"}
                  </span>
                </button>
              </div>
            </div>

            {offerError && <div className="banner banner-error">{offerError}</div>}

            <div className="dialog-footer">
              <button className="btn btn-secondary" onClick={onCloseOffer}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Incoming Pairing Approval Dialog */}
      {pending && (
        <div className="overlay" role="dialog" aria-label="Approve Pairing">
          <div className="dialog">
            <div className="dialog-header">
              <h2>Pairing Request</h2>
            </div>
            <p className="dialog-desc">
              A device is requesting to pair with this PC. Compare these details with the other screen before approving:
            </p>
            <div className="approval-details">
              <div className="detail-row">
                <span className="label">Device Name</span>
                <span className="value">{pending.name}</span>
              </div>
              <div className="detail-row">
                <span className="label">Platform</span>
                <span className="value">{pending.platform}</span>
              </div>
              <div className="detail-row">
                <span className="label">Device ID</span>
                <span className="mono">{pending.device_id}</span>
              </div>
              <div className="detail-row">
                <span className="label">Capabilities</span>
                <span className="value">
                  {pending.capabilities.join(", ") || "None"}
                </span>
              </div>
            </div>
            <p className="security-notice">
              The TLS certificate is cryptographically bound to this session. An identity substitution will fail and be rejected.
            </p>
            <div className="dialog-footer">
              <button
                className="btn btn-secondary"
                onClick={() => onDecidePairing(false)}
                disabled={decisionBusy}
              >
                Reject
              </button>
              <button
                className="btn btn-primary"
                onClick={() => onDecidePairing(true)}
                disabled={decisionBusy}
              >
                <IconCheck size={14} />
                <span>{decisionBusy ? "Authenticating…" : "Approve & Pair"}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
