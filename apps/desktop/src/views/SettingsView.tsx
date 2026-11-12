import { useState } from "react";
import { IdentityInfo, RuntimeInfo } from "../types";
import {
  IconShield,
  IconRefresh,
  IconCheck,
  IconCopy,
} from "../components/Icons";

interface SettingsViewProps {
  identity: IdentityInfo | null;
  runtime: RuntimeInfo | null;
  runtimeError: string | null;
  selftestBusy: boolean;
  selftestResult: string | null;
  onRunSelfTest: () => void;
  onRestartRuntime: () => void;
}

export function SettingsView({
  identity,
  runtime,
  runtimeError,
  selftestBusy,
  selftestResult,
  onRunSelfTest,
  onRestartRuntime,
}: SettingsViewProps) {
  const [copied, setCopied] = useState(false);

  const copyDeviceId = () => {
    if (!identity?.device_id) return;
    navigator.clipboard.writeText(identity.device_id);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="view-container">
      {/* Header */}
      <div className="section-header-row">
        <div>
          <h2 className="page-title">Settings & Diagnostics</h2>
          <p className="page-subtitle">
            Local device identity, cryptographic verification state, runtime networking configuration, and system self-tests.
          </p>
        </div>
      </div>

      {runtimeError && <div className="banner banner-error">{runtimeError}</div>}
      {runtime?.firewall_note && (
        <div className="banner banner-warn">{runtime.firewall_note}</div>
      )}

      {/* Local Device Identity */}
      <div className="glass-card">
        <div className="section-header">
          <div>
            <h3 className="section-title">Local Device Identity</h3>
            <p className="section-subtitle">
              Permanent cryptographic Ed25519 identity key used for mutual TLS peer authentication.
            </p>
          </div>
          <span className="status-pill connected">DPAPI Sealed</span>
        </div>

        <div className="settings-grid">
          <div className="setting-item">
            <span className="setting-label">Device Name</span>
            <span className="setting-value">{identity?.name ?? "Windows PC"}</span>
          </div>

          <div className="setting-item">
            <span className="setting-label">Platform</span>
            <span className="setting-value">{identity?.platform ?? "windows"}</span>
          </div>

          <div className="setting-item full-width">
            <span className="setting-label">Public Identity Key (Device ID)</span>
            <div className="id-copy-row">
              <span className="mono setting-value-code">
                {identity?.device_id ?? "Generating identity…"}
              </span>
              <button
                className="btn btn-sm btn-secondary"
                onClick={copyDeviceId}
                disabled={!identity?.device_id}
              >
                <IconCopy size={13} />
                <span>{copied ? "Copied" : "Copy"}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Runtime Network Configuration */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <h3 className="section-title">Runtime & Network Listener</h3>
            <p className="section-subtitle">
              Local TCP socket listener and mDNS service advertisement endpoint.
            </p>
          </div>
          <button className="btn btn-sm btn-secondary" onClick={onRestartRuntime}>
            <IconRefresh size={13} />
            <span>Restart Listener</span>
          </button>
        </div>

        <div className="settings-grid">
          <div className="setting-item">
            <span className="setting-label">Listen Address</span>
            <span className="setting-value mono">
              {runtime?.host ? `${runtime.host}:${runtime.port}` : "Offline"}
            </span>
          </div>

          <div className="setting-item">
            <span className="setting-label">mDNS Discovery</span>
            <span className="setting-value">_udb._tcp.local</span>
          </div>

          <div className="setting-item">
            <span className="setting-label">TLS Cipher Suites</span>
            <span className="setting-value">TLS 1.3 (RFC 8446) / rustls</span>
          </div>

          <div className="setting-item">
            <span className="setting-label">Database Engine</span>
            <span className="setting-value">SQLite 3 (WAL mode, Schema v4)</span>
          </div>
        </div>
      </div>

      {/* Networking & Transfer Self-Test */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <h3 className="section-title">End-to-End Cryptographic Self-Test</h3>
            <p className="section-subtitle">
              Executes a full in-memory pinned TLS handshake, SPAKE2+ key schedule, and chunked SHA-256 verified file transfer.
            </p>
          </div>
          <button
            className="btn btn-sm btn-primary"
            onClick={onRunSelfTest}
            disabled={selftestBusy}
          >
            <IconShield size={13} />
            <span>{selftestBusy ? "Running Test…" : "Run Self-Test"}</span>
          </button>
        </div>

        {selftestResult ? (
          <div
            className={`selftest-box ${
              selftestResult.includes("verified") ? "success" : "failed"
            }`}
          >
            <div className="selftest-icon">
              {selftestResult.includes("verified") ? (
                <IconCheck size={20} />
              ) : (
                <IconShield size={20} />
              )}
            </div>
            <div className="selftest-text">{selftestResult}</div>
          </div>
        ) : (
          <p className="empty-mini-text">
            Click Run Self-Test to verify local cryptographic primitives and transfer engine integrity.
          </p>
        )}
      </div>

      {/* Security & Architectural Invariants */}
      <div className="glass-card privacy-card" style={{ marginTop: "24px" }}>
        <div className="privacy-header">
          <IconShield size={20} />
          <h4>Universal Device Bridge Security Invariants</h4>
        </div>
        <ul className="privacy-list">
          <li>
            <strong>SPAKE2+ Identity Handshake:</strong> Pairing requires scanning a 120-second dynamic QR code or link. Mutual zero-knowledge proof verifies the exchange without exposing secret material.
          </li>
          <li>
            <strong>Pinned Peer TLS Certificates:</strong> Unpaired certificates cannot connect. A substituted identity is rejected fail-closed during the TLS handshake.
          </li>
          <li>
            <strong>Memory-Only Ephemeral State:</strong> Clipboard contents and forwarded notifications are never stored on disk. Restarting the app completely purges all notification cards and cached actions.
          </li>
          <li>
            <strong>Durable Transfer Persistence:</strong> File transfer checkpoints are recorded in SQLite under WAL mode, enabling verifiable crash recovery without duplicating already transmitted bytes.
          </li>
        </ul>
      </div>
    </div>
  );
}
