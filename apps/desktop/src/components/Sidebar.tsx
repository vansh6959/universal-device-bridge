import {
  IconOverview,
  IconDevices,
  IconTransfers,
  IconClipboard,
  IconBell,
  IconSettings,
} from "./Icons";
import { DeviceView, IdentityInfo } from "../types";

export type NavTab =
  | "overview"
  | "devices"
  | "transfers"
  | "clipboard"
  | "notifications"
  | "settings";

interface SidebarProps {
  currentTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  devices: DeviceView[];
  activeTransfer: boolean;
  unreadNotifications: number;
  identity: IdentityInfo | null;
  runtimePort: number | null;
}

export function Sidebar({
  currentTab,
  onSelectTab,
  devices,
  activeTransfer,
  unreadNotifications,
  identity,
  runtimePort,
}: SidebarProps) {
  const connectedCount = devices.filter((d) => d.state === "connected").length;

  const navItems = [
    {
      id: "overview" as NavTab,
      label: "Overview",
      icon: <IconOverview size={18} />,
    },
    {
      id: "devices" as NavTab,
      label: "Devices",
      icon: <IconDevices size={18} />,
      badge: connectedCount > 0 ? `${connectedCount}` : undefined,
      badgeType: "connected",
    },
    {
      id: "transfers" as NavTab,
      label: "Transfers",
      icon: <IconTransfers size={18} />,
      dot: activeTransfer,
    },
    {
      id: "clipboard" as NavTab,
      label: "Clipboard",
      icon: <IconClipboard size={18} />,
    },
    {
      id: "notifications" as NavTab,
      label: "Notifications",
      icon: <IconBell size={18} />,
      badge: unreadNotifications > 0 ? `${unreadNotifications}` : undefined,
      badgeType: "accent",
    },
    {
      id: "settings" as NavTab,
      label: "Settings",
      icon: <IconSettings size={18} />,
    },
  ];

  return (
    <aside className="app-sidebar">
      {/* Brand Header */}
      <div className="sidebar-brand">
        <div className="brand-logo">
          <div className="brand-badge">U</div>
          <div className="brand-info">
            <span className="brand-text">UDB</span>
            <span className="brand-caption">Device Bridge</span>
          </div>
        </div>
      </div>

      {/* Nav List */}
      <nav className="sidebar-nav">
        {navItems.map((item) => {
          const isActive = currentTab === item.id;
          return (
            <button
              key={item.id}
              className={`nav-item ${isActive ? "active" : ""}`}
              onClick={() => onSelectTab(item.id)}
            >
              <div className="nav-icon">{item.icon}</div>
              <span className="nav-label">{item.label}</span>

              {item.dot && <span className="nav-active-dot" />}
              {item.badge && (
                <span className={`nav-badge ${item.badgeType || ""}`}>
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Sidebar Footer / Device Identity */}
      <div className="sidebar-footer">
        <div className="footer-status-dot" />
        <div className="footer-device-info">
          <div className="footer-device-name">
            {identity?.name || "Windows PC"}
          </div>
          <div className="footer-port mono">
            {runtimePort ? `Port ${runtimePort}` : "Starting…"}
          </div>
        </div>
      </div>
    </aside>
  );
}
