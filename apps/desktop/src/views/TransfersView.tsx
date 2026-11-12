import { useState } from "react";
import {
  DeviceView,
  TransferUpdate,
  IncomingOffer,
  HistoryRow,
  RESUMABLE_STAGES,
} from "../types";
import {
  IconSend,
  IconDownload,
  IconPause,
  IconPlay,
  IconX,
  IconCheck,
  IconRefresh,
} from "../components/Icons";

interface TransfersViewProps {
  devices: DeviceView[];
  transfer: TransferUpdate | null;
  incoming: IncomingOffer | null;
  history: HistoryRow[];
  historyBusy: boolean;
  historyError: string | null;
  transferBusy: boolean;
  receiveBusy: boolean;
  controlBusy: boolean;
  transferError: string | null;
  recentRate: number;
  etaSeconds: number | null;
  onSendFile: (deviceId?: string) => void;
  onAcceptIncoming: () => void;
  onDeclineIncoming: () => void;
  onControlTransfer: (action: "pause" | "resume" | "cancel") => void;
  onResumeInterrupted: () => void;
  onRefreshHistory: () => void;
}

export function TransfersView({
  devices,
  transfer,
  incoming,
  history,
  historyBusy,
  historyError,
  transferBusy,
  receiveBusy,
  controlBusy,
  transferError,
  recentRate,
  etaSeconds,
  onSendFile,
  onAcceptIncoming,
  onDeclineIncoming,
  onControlTransfer,
  onResumeInterrupted,
  onRefreshHistory,
}: TransfersViewProps) {
  const [historyFilter, setHistoryFilter] = useState<
    "all" | "sending" | "receiving" | "completed" | "failed" | "interrupted"
  >("all");
  const [targetDevice, setTargetDevice] = useState<string>("");

  const connectedDevices = devices.filter((d) => d.paired && d.state === "connected");

  const filteredHistory = history.filter((h) => {
    if (historyFilter === "sending") return h.direction === "sent";
    if (historyFilter === "receiving") return h.direction === "received";
    if (historyFilter === "completed") return h.stage === "completed";
    if (historyFilter === "failed") return h.stage === "failed" || h.stage === "recovery_required";
    if (historyFilter === "interrupted") return RESUMABLE_STAGES.includes(h.stage);
    return true;
  });

  return (
    <div className="view-container">
      {/* Top Header & Send Trigger */}
      <div className="section-header-row">
        <div>
          <h2 className="page-title">File Transfers</h2>
          <p className="page-subtitle">
            Reliable, chunk-framed, SHA-256 verified file transport with dynamic backpressure and persistent checkpoint recovery.
          </p>
        </div>
        <div className="header-actions">
          {connectedDevices.length > 0 && (
            <select
              className="device-select"
              value={targetDevice || connectedDevices[0]?.device_id || ""}
              onChange={(e) => setTargetDevice(e.target.value)}
            >
              {connectedDevices.map((d) => (
                <option key={d.device_id} value={d.device_id}>
                  Send to: {d.name} ({d.platform})
                </option>
              ))}
            </select>
          )}
          <button
            className="btn btn-primary"
            onClick={() => onSendFile(targetDevice || connectedDevices[0]?.device_id)}
            disabled={connectedDevices.length === 0 || transferBusy}
          >
            <IconSend size={15} />
            <span>{transferBusy ? "Transferring…" : "Send File"}</span>
          </button>
        </div>
      </div>

      {transferError && <div className="banner banner-error">{transferError}</div>}

      {/* Incoming Offer Banner */}
      {incoming && (
        <div className="banner-prompt">
          <div className="prompt-icon">
            <IconDownload size={24} />
          </div>
          <div className="prompt-body">
            <div className="prompt-title">Incoming File Transfer Offer</div>
            <div className="prompt-desc">
              From{" "}
              <strong>
                {devices.find((d) => d.device_id === incoming.device_id)?.name ?? incoming.device_id}
              </strong>
              : <strong>{incoming.name}</strong> ({(incoming.size / (1024 * 1024)).toFixed(2)} MB)
            </div>
            <div className="mono text-muted" style={{ fontSize: "11px", marginTop: "2px" }}>
              SHA-256: {incoming.file_sha256}
            </div>
          </div>
          <div className="prompt-actions">
            <button className="btn btn-primary" onClick={onAcceptIncoming} disabled={receiveBusy}>
              <IconCheck size={14} />
              <span>{receiveBusy ? "Choosing save destination…" : "Accept & Save"}</span>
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

      {/* In-Flight / Active Transfer Card */}
      {transfer ? (
        <div className="glass-card active-transfer-card">
          <div className="card-top">
            <div>
              <span className="card-badge">
                {transfer.stage === "paused"
                  ? "Transfer Paused"
                  : transfer.stage === "done"
                  ? "Transfer Finished"
                  : transfer.stage === "failed"
                  ? "Transfer Failed"
                  : "Active Transfer In Progress"}
              </span>
              <h3 className="transfer-title">{transfer.name}</h3>
            </div>
            <div className="transfer-direction">
              {transfer.direction === "from_android" ? (
                <span className="dir-tag in">
                  <IconDownload size={14} /> Android → Windows
                </span>
              ) : (
                <span className="dir-tag out">
                  <IconSend size={14} /> Windows → Android
                </span>
              )}
            </div>
          </div>

          {(() => {
            const bytes =
              transfer.direction === "from_android"
                ? transfer.bytes_received
                : transfer.bytes_sent;
            const pct =
              transfer.total_bytes > 0
                ? Math.min(100, Math.round((bytes * 100) / transfer.total_bytes))
                : 0;
            const live = transfer.stage !== "done" && transfer.stage !== "failed";
            const avg =
              transfer.elapsed_ms > 0 ? bytes / transfer.elapsed_ms / 1024 : 0;
            const currentSpeedMiB = (recentRate / (1024 * 1024)) || (avg / 1024);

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
                      {(bytes / (1024 * 1024)).toFixed(2)} /{" "}
                      {(transfer.total_bytes / (1024 * 1024)).toFixed(2)} MB ({pct}%)
                    </span>
                    {live && bytes > 0 && (
                      <span className="mono text-accent">
                        {currentSpeedMiB > 0
                          ? `${currentSpeedMiB.toFixed(1)} MiB/s`
                          : "Measuring…"}
                        {avg > 0 ? ` · ${avg.toFixed(0)} KiB/s avg` : ""}
                        {etaSeconds !== null ? ` · ~${etaSeconds}s left` : ""}
                      </span>
                    )}
                    <span className="mono text-muted">
                      Status: {transfer.stage}
                      {transfer.verified ? " · Verified by peer" : ""}
                    </span>
                  </div>
                </div>

                <div className="digests-box">
                  <span className="mono-label">Independent SHA-256 Verification:</span>
                  <div className="mono-digests">
                    <span>This PC: {transfer.sha256 || "Computing…"}</span>
                    <span>Peer: {transfer.peer_sha256 || "Awaiting verification…"}</span>
                  </div>
                </div>

                <div className="transfer-controls">
                  {canPause && (
                    <button
                      className="btn btn-sm btn-secondary"
                      onClick={() => onControlTransfer("pause")}
                    >
                      <IconPause size={13} />
                      <span>Pause Transfer</span>
                    </button>
                  )}
                  {canResume && (
                    <button
                      className="btn btn-sm btn-primary"
                      onClick={() => onControlTransfer("resume")}
                    >
                      <IconPlay size={13} />
                      <span>Resume Transfer</span>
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
      ) : null}

      {/* Persistent Transfer History (M5) */}
      <div className="glass-card" style={{ marginTop: "24px" }}>
        <div className="section-header">
          <div>
            <h3 className="section-title">Persistent Transfer History</h3>
            <p className="section-subtitle">
              SQLite journal of all historical transfers and startup recovery states.
            </p>
          </div>
          <button
            className="btn btn-sm btn-secondary"
            onClick={onRefreshHistory}
            disabled={historyBusy}
          >
            <IconRefresh size={13} />
            <span>{historyBusy ? "Refreshing…" : "Refresh"}</span>
          </button>
        </div>

        {/* Filter Pills */}
        <div className="tab-pills">
          <button
            className={`tab-pill ${historyFilter === "all" ? "active" : ""}`}
            onClick={() => setHistoryFilter("all")}
          >
            All ({history.length})
          </button>
          <button
            className={`tab-pill ${historyFilter === "sending" ? "active" : ""}`}
            onClick={() => setHistoryFilter("sending")}
          >
            Sending ({history.filter((h) => h.direction === "sent").length})
          </button>
          <button
            className={`tab-pill ${historyFilter === "receiving" ? "active" : ""}`}
            onClick={() => setHistoryFilter("receiving")}
          >
            Receiving ({history.filter((h) => h.direction === "received").length})
          </button>
          <button
            className={`tab-pill ${historyFilter === "completed" ? "active" : ""}`}
            onClick={() => setHistoryFilter("completed")}
          >
            Completed ({history.filter((h) => h.stage === "completed").length})
          </button>
          <button
            className={`tab-pill ${historyFilter === "interrupted" ? "active" : ""}`}
            onClick={() => setHistoryFilter("interrupted")}
          >
            Resumable / Interrupted (
            {history.filter((h) => RESUMABLE_STAGES.includes(h.stage)).length})
          </button>
          <button
            className={`tab-pill ${historyFilter === "failed" ? "active" : ""}`}
            onClick={() => setHistoryFilter("failed")}
          >
            Failed ({history.filter((h) => h.stage === "failed" || h.stage === "recovery_required").length})
          </button>
        </div>

        {historyError && <div className="banner banner-error">{historyError}</div>}

        {filteredHistory.length === 0 ? (
          <div className="empty-box" style={{ padding: "32px 0" }}>
            <p className="empty-desc">No transfers match the selected filter.</p>
          </div>
        ) : (
          <div className="history-table">
            {filteredHistory.map((h) => {
              const peerName =
                devices.find((d) => d.device_id === h.device_id)?.name ??
                `${h.device_id.slice(0, 8)}…`;
              const canResumeRow =
                RESUMABLE_STAGES.includes(h.stage) && h.direction === "sent";

              return (
                <div key={`${h.device_id}-${h.stream_id}`} className="history-row">
                  <div className="history-col-dir">
                    <span
                      className={`dir-badge ${h.direction === "sent" ? "out" : "in"}`}
                    >
                      {h.direction === "sent" ? "↑ SENT" : "↓ RCVD"}
                    </span>
                  </div>
                  <div className="history-col-main">
                    <div className="history-file-name">{h.name}</div>
                    <div className="history-sub-info">
                      <span>{h.direction === "sent" ? "To" : "From"} {peerName}</span>
                      <span>•</span>
                      <span>
                        {h.proven.toLocaleString()} of {h.size.toLocaleString()} bytes proved
                      </span>
                      {h.updated_at > 0 && (
                        <>
                          <span>•</span>
                          <span>
                            {new Date(h.updated_at * 1000).toLocaleString([], {
                              month: "short",
                              day: "numeric",
                              hour: "2-digit",
                              minute: "2-digit",
                            })}
                          </span>
                        </>
                      )}
                    </div>
                    {h.reason && <div className="history-reason">{h.reason}</div>}
                  </div>
                  <div className="history-col-status">
                    <span
                      className={`status-pill ${
                        h.stage === "completed"
                          ? "connected"
                          : h.stage === "failed" || h.stage === "recovery_required"
                          ? "connection_failed"
                          : "reconnecting"
                      }`}
                    >
                      {h.stage}
                    </span>
                    {canResumeRow && (
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={onResumeInterrupted}
                        style={{ marginLeft: "8px" }}
                      >
                        Resume
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
