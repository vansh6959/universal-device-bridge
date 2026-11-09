import { NavTab } from "./Sidebar";
import { IconSend, IconQrCode, IconBell } from "./Icons";
import { DeviceView } from "../types";

interface TopBarProps {
  currentTab: NavTab;
  devices: DeviceView[];
  unreadNotifications: number;
  transferBusy: boolean;
  onSendFile: () => void;
  onOpenPairing: () => void;
  onToggleDrawer: () => void;
}

const TAB_TITLES: Record<NavTab, string> = {
  overview: "Overview Dashboard",
  devices: "Devices & Pairing",
  transfers: "File Transfers & Recovery",
  clipboard: "Universal Clipboard",
  notifications: "Notification Center",
  settings: "Settings & System Diagnostics",
};

export function TopBar({
  currentTab,
  devices,
  unreadNotifications,
  transferBusy,
  onSendFile,
  onOpenPairing,
  onToggleDrawer,
}: TopBarProps) {
  const connected = devices.filter((d) => d.state === "connected");

  return (
    <header className="app-topbar">
      <div className="topbar-title-area">
        <h1 className="topbar-title">{TAB_TITLES[currentTab]}</h1>
        <div className="topbar-connection-status">
          <span className={`status-dot ${connected.length > 0 ? "active" : ""}`} />
          <span>
            {connected.length > 0
              ? `${connected.length} device${connected.length > 1 ? "s" : ""} connected`
              : "0 devices connected"}
          </span>
        </div>
      </div>

      <div className="topbar-actions">
        <button
          className="btn btn-sm btn-primary"
          onClick={onSendFile}
          disabled={connected.length === 0 || transferBusy}
          title={connected.length === 0 ? "Connect a device to send files" : "Send file to connected peer"}
        >
          <IconSend size={13} />
          <span>Send File</span>
        </button>

        <button className="btn btn-sm btn-secondary" onClick={onOpenPairing}>
          <IconQrCode size={13} />
          <span>Pair</span>
        </button>

        <button className="btn-icon-notif" onClick={onToggleDrawer} title="Quick Notifications Drawer">
          <IconBell size={16} />
          {unreadNotifications > 0 && (
            <span className="notif-badge-bubble">{unreadNotifications}</span>
          )}
        </button>
      </div>
    </header>
  );
}
