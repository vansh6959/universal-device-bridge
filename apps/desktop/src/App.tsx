import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import "./App.css";

import {
  DeviceView,
  Peer,
  QrOffer,
  IdentityInfo,
  RuntimeInfo,
  SelfTest,
  TransferUpdate,
  TransferStatus,
  HistoryRow,
  DesktopNotificationDto,
  ClipboardActivityItem,
  ClipboardStateDto,
  IncomingOffer,
  UiEvent,
  FAILURE_TEXT,
} from "./types";

import { Sidebar, NavTab } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { OverviewView } from "./views/OverviewView";
import { DevicesView } from "./views/DevicesView";
import { TransfersView } from "./views/TransfersView";
import { ClipboardView } from "./views/ClipboardView";
import { NotificationsView } from "./views/NotificationsView";
import { SettingsView } from "./views/SettingsView";
import { IconX } from "./components/Icons";

function recentRate(samples: Array<{ ms: number; bytes: number }>, windowMs: number) {
  if (samples.length < 2) return 0;
  const end = samples[samples.length - 1];
  const start =
    [...samples].reverse().find((s) => end.ms - s.ms >= windowMs) ?? samples[0];
  const elapsed = end.ms - start.ms;
  if (elapsed <= 0) return 0;
  return ((end.bytes - start.bytes) / elapsed) * 1000;
}

function etaSeconds(t: TransferUpdate, bytes: number) {
  if (t.elapsed_ms < 1000 || bytes <= 0 || t.total_bytes <= bytes) return null;
  const avg = bytes / t.elapsed_ms;
  if (avg <= 0) return null;
  return Math.round((t.total_bytes - bytes) / avg / 1000);
}

export default function App() {
  const [currentTab, setCurrentTab] = useState<NavTab>("overview");
  const [identity, setIdentity] = useState<IdentityInfo | null>(null);
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);
  const [devices, setDevices] = useState<DeviceView[]>([]);

  // Pairing State
  const [offer, setOffer] = useState<QrOffer | null>(null);
  const [offerError, setOfferError] = useState<string | null>(null);
  const [qrSvg, setQrSvg] = useState<string | null>(null);
  const [remaining, setRemaining] = useState(0);
  const [copyState, setCopyState] = useState<"idle" | "copying" | "done" | "error">("idle");
  const [pending, setPending] = useState<Peer | null>(null);
  const [decisionBusy, setDecisionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pairingFailure, setPairingFailure] = useState<string | null>(null);

  const offerRef = useRef<QrOffer | null>(null);
  offerRef.current = offer;
  const pendingRef = useRef<Peer | null>(null);
  pendingRef.current = pending;

  // Self-test State
  const [selftestBusy, setSelftestBusy] = useState(false);
  const [selftestResult, setSelftestResult] = useState<string | null>(null);

  // Transfer State
  const [transfer, setTransfer] = useState<TransferUpdate | null>(null);
  const paceRef = useRef<Array<{ ms: number; bytes: number; total: number }>>([]);
  const [transferBusy, setTransferBusy] = useState(false);
  const [controlBusy, setControlBusy] = useState(false);
  const [transferError, setTransferError] = useState<string | null>(null);
  const [incoming, setIncoming] = useState<IncomingOffer | null>(null);
  const [receiveBusy, setReceiveBusy] = useState(false);

  // History State
  const [history, setHistory] = useState<HistoryRow[]>([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  // Clipboard State
  const [clipboardPaused, setClipboardPaused] = useState(false);
  const [clipboardGrants, setClipboardGrants] = useState<Record<string, boolean>>({});
  const [clipboardActivity, setClipboardActivity] = useState<ClipboardActivityItem[]>([]);
  const [clipboardBusy, setClipboardBusy] = useState(false);

  // Notifications State
  const [notifications, setNotifications] = useState<DesktopNotificationDto[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [notificationSyncGrants, setNotificationSyncGrants] = useState<Record<string, boolean>>({});
  const [notificationBusy, setNotificationBusy] = useState(false);

  const loadClipboardState = useCallback(async () => {
    try {
      const state = await invoke<ClipboardStateDto>("clipboard_state");
      setClipboardPaused(state.paused);
      setClipboardGrants(state.device_grants);
      const activity = await invoke<ClipboardActivityItem[]>("clipboard_activity");
      setClipboardActivity(activity);
    } catch (_e) {}
  }, []);

  const toggleClipboardPause = async () => {
    try {
      setClipboardBusy(true);
      const next = !clipboardPaused;
      await invoke("set_clipboard_paused", { paused: next });
      setClipboardPaused(next);
      await loadClipboardState();
    } finally {
      setClipboardBusy(false);
    }
  };

  const toggleDeviceGrant = async (deviceId: string) => {
    try {
      setClipboardBusy(true);
      const next = !clipboardGrants[deviceId];
      await invoke("set_clipboard_enabled", { deviceId, enabled: next });
      setClipboardGrants((prev) => ({ ...prev, [deviceId]: next }));
      await loadClipboardState();
    } finally {
      setClipboardBusy(false);
    }
  };

  const clearActivity = async () => {
    try {
      await invoke("clear_clipboard_activity");
      setClipboardActivity([]);
    } catch (_e) {}
  };

  const loadNotifications = useCallback(async () => {
    try {
      const notifs = await invoke<DesktopNotificationDto[]>("get_active_notifications");
      setNotifications(notifs);
    } catch (_e) {}
  }, []);

  const loadNotificationSync = useCallback(async (deviceId: string) => {
    try {
      const enabled = await invoke<boolean>("get_notification_sync", { deviceId });
      setNotificationSyncGrants((prev) => ({ ...prev, [deviceId]: enabled }));
    } catch (_e) {}
  }, []);

  const handleDismissNotification = async (notif: DesktopNotificationDto) => {
    try {
      setNotificationBusy(true);
      await invoke("dismiss_notification", {
        deviceId: notif.device_id,
        keyHash: notif.key_hash,
        generation: notif.generation,
        notificationId: notif.id,
      });
      await loadNotifications();
    } finally {
      setNotificationBusy(false);
    }
  };

  const handleReplyNotification = async (
    notif: DesktopNotificationDto,
    actionId: string,
    replyText: string
  ) => {
    try {
      setNotificationBusy(true);
      await invoke("reply_notification", {
        deviceId: notif.device_id,
        keyHash: notif.key_hash,
        generation: notif.generation,
        notificationId: notif.id,
        actionId,
        replyText,
      });
      await loadNotifications();
    } finally {
      setNotificationBusy(false);
    }
  };

  const handleExecuteAction = async (notif: DesktopNotificationDto, actionId: string) => {
    try {
      setNotificationBusy(true);
      await invoke("execute_notification_action", {
        deviceId: notif.device_id,
        keyHash: notif.key_hash,
        generation: notif.generation,
        notificationId: notif.id,
        actionId,
      });
      await loadNotifications();
    } finally {
      setNotificationBusy(false);
    }
  };

  const markAllNotificationsRead = async () => {
    try {
      setNotificationBusy(true);
      await invoke("mark_notifications_read");
      await loadNotifications();
    } finally {
      setNotificationBusy(false);
    }
  };

  const toggleNotificationSync = async (deviceId: string) => {
    try {
      const next = !notificationSyncGrants[deviceId];
      await invoke("set_notification_sync", { deviceId, enabled: next });
      setNotificationSyncGrants((prev) => ({ ...prev, [deviceId]: next }));
    } catch (_e) {}
  };

  const loadHistory = useCallback(async () => {
    setHistoryBusy(true);
    try {
      const rows = await invoke<HistoryRow[]>("transfer_history", { limit: 50, offset: 0 });
      setHistory(rows);
      setHistoryError(null);
    } catch (e) {
      setHistoryError(String(e));
    } finally {
      setHistoryBusy(false);
    }
  }, []);

  const unlistenRef = useRef<UnlistenFn | null>(null);

  const upsertDevice = useCallback((view: DeviceView) => {
    setDevices((prev) => {
      const next = prev.filter((d) => d.device_id !== view.device_id);
      next.push(view);
      return next.sort((a, b) => a.name.localeCompare(b.name));
    });
  }, []);

  const start = useCallback(async () => {
    setRuntimeError(null);
    try {
      const info = await invoke<RuntimeInfo>("start_runtime");
      setRuntime(info);
      setIdentity(info.identity);
      const devs = await invoke<DeviceView[]>("device_states");
      setDevices(devs);
      await loadClipboardState();
      for (const d of devs) {
        if (d.paired) {
          loadNotificationSync(d.device_id);
        }
      }
    } catch (e) {
      setRuntimeError(String(e));
    }
  }, [loadClipboardState, loadNotificationSync]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const unlisten = await listen<UiEvent>("udb-event", (event) => {
        const e = event.payload;
        if (e.kind === "device") upsertDevice(e.view);
        else if (e.kind === "removed")
          setDevices((prev) => prev.filter((d) => d.device_id !== e.device_id));
        else if (e.kind === "pairing_request") {
          setPairingFailure(null);
          setPending(e.peer);
        } else if (e.kind === "auth_failure")
          setActionError(`Authentication failed: ${e.code}`);
        else if (e.kind === "pairing_failure") {
          const text = FAILURE_TEXT[e.category] ?? "Internal application error";
          setPairingFailure(`${text} (code: ${e.code})`);
          const p = pendingRef.current;
          if (p && e.device_id === p.device_id) setPending(null);
          const o = offerRef.current;
          if (o && e.session_id === o.sid) {
            setOffer(null);
            setOfferError(`${text}. Generate a new code to try again.`);
          }
        } else if (e.kind === "transfer_offer")
          setIncoming({
            device_id: e.device_id,
            stream_id: e.stream_id,
            name: e.name,
            size: e.size,
            file_sha256: e.file_sha256,
          });
        else if (e.kind === "transfer_cancelled")
          setIncoming((cur) =>
            cur && cur.stream_id === e.stream_id && cur.device_id === e.device_id ? null : cur
          );
        else if (
          e.kind === "clipboard_received" ||
          e.kind === "clipboard_sent" ||
          e.kind === "clipboard_state_changed" ||
          e.kind === "clipboard_grant_changed"
        ) {
          loadClipboardState();
        } else if (
          e.kind === "notification_received" ||
          e.kind === "notification_dismissed"
        ) {
          loadNotifications();
        }
      });
      if (cancelled) {
        unlisten();
        return;
      }
      unlistenRef.current = unlisten;
      try {
        setIdentity(await invoke<IdentityInfo>("device_identity"));
      } catch {}
      await start();
      await loadNotifications();
    })();
    return () => {
      cancelled = true;
      unlistenRef.current?.();
    };
  }, [start, upsertDevice, loadClipboardState, loadNotifications]);

  // Pairing QR countdown timer
  useEffect(() => {
    if (!offer) return;
    const tick = () => {
      const rem = Math.max(0, offer.expires_at - Math.floor(Date.now() / 1000));
      setRemaining(rem);
      if (rem === 0) {
        invoke("cancel_pairing_offer").catch(() => {});
        setOffer(null);
        setQrSvg(null);
        setOfferError("Offer expired. Generate a new QR code to try again.");
      }
    };
    tick();
    const id = window.setInterval(tick, 1000);
    return () => window.clearInterval(id);
  }, [offer]);

  async function openOffer() {
    setOfferError(null);
    setActionError(null);
    setPairingFailure(null);
    try {
      const o = await invoke<QrOffer>("pairing_offer", { ttlSecs: 120 });
      setOffer(o);
      setQrSvg(await QRCode.toString(o.qr_text, { type: "svg", margin: 1 }));
      setCopyState("idle");
    } catch (e) {
      setOfferError(String(e));
    }
  }

  async function copyOfferLink() {
    if (!offer) return;
    setCopyState("copying");
    try {
      await navigator.clipboard.writeText(offer.qr_text);
      setCopyState("done");
    } catch {
      try {
        (document.getElementById("pairing-link") as HTMLTextAreaElement | null)?.select();
        const ok = document.execCommand("copy");
        setCopyState(ok ? "done" : "error");
      } catch {
        setCopyState("error");
      }
    }
  }

  async function closeOffer() {
    try {
      await invoke("cancel_pairing_offer");
    } catch {}
    setOffer(null);
    setQrSvg(null);
  }

  async function decidePairing(approve: boolean) {
    if (!pending) return;
    setDecisionBusy(true);
    setActionError(null);
    try {
      if (approve) await invoke("approve_pairing");
      else await invoke("reject_pairing", { reason: "Rejected by user" });
      setPending(null);
    } catch (e) {
      setActionError(String(e));
    } finally {
      setDecisionBusy(false);
    }
  }

  async function act(command: string, deviceId: string) {
    setActionError(null);
    try {
      await invoke(command, { deviceId });
      const devs = await invoke<DeviceView[]>("device_states");
      setDevices(devs);
      await loadClipboardState();
      for (const d of devs) {
        if (d.paired) {
          loadNotificationSync(d.device_id);
        }
      }
    } catch (e) {
      setActionError(String(e));
    }
  }

  // Transfer listener
  useEffect(() => {
    let unlisten: UnlistenFn | null = null;
    let cancelled = false;
    listen<TransferUpdate>("udb-transfer", (e) => {
      if (cancelled) return;
      const t = e.payload;
      const bytes = t.direction === "from_android" ? t.bytes_received : t.bytes_sent;
      const last = paceRef.current[paceRef.current.length - 1];
      if (!last || bytes < last.bytes || last.bytes === last.total) {
        paceRef.current = [];
      }
      paceRef.current.push({ ms: t.elapsed_ms, bytes, total: t.total_bytes });
      setTransfer(t);
      if (["done", "failed", "cancelled", "paused", "interrupted"].includes(t.stage)) {
        void loadHistory();
      }
    }).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [loadHistory]);

  // Recovery listener
  useEffect(() => {
    void loadHistory();
    let unlisten: UnlistenFn | null = null;
    let cancelled = false;
    const adoptResumableSend = () =>
      invoke<TransferUpdate | null>("resumable_send")
        .then((offer) => {
          if (cancelled || !offer) return;
          setTransfer((current) => (current ? current : offer));
        })
        .catch(() => {});
    adoptResumableSend();
    listen<HistoryRow[]>("udb-history", () => {
      if (!cancelled) {
        void loadHistory();
        adoptResumableSend();
      }
    }).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [loadHistory]);

  async function sendToDevice(deviceId?: string) {
    setTransferError(null);
    setTransfer(null);
    const targetId =
      deviceId || devices.find((d) => d.paired && d.state === "connected")?.device_id;
    if (!targetId) {
      setTransferError("No connected device available to send file.");
      return;
    }
    let chosen: string | null;
    try {
      chosen = await open({ multiple: false, directory: false, title: "Choose a file to send" });
    } catch (e) {
      setTransferError(`Could not open file picker: ${e}`);
      return;
    }
    if (typeof chosen !== "string") return;
    setTransferBusy(true);
    try {
      const done = await invoke<TransferUpdate>("send_file_to_device", {
        deviceId: targetId,
        path: chosen,
      });
      setTransfer(done);
    } catch (e) {
      setTransferError(String(e));
    } finally {
      setTransferBusy(false);
    }
  }

  async function controlTransfer(action: "pause" | "resume" | "cancel") {
    if (!transfer) return;
    setTransferError(null);
    setControlBusy(true);
    try {
      const status = await invoke<TransferStatus>("control_transfer", {
        deviceId: transfer.device_id,
        streamId: transfer.stream_id,
        action,
      });
      setTransfer({ ...transfer, stage: status.stage, paused_offset: status.offset });
    } catch (e) {
      setTransferError(String(e));
    } finally {
      setControlBusy(false);
    }
  }

  async function resumeInterruptedSend() {
    if (!transfer) return;
    setTransferError(null);
    setTransferBusy(true);
    try {
      const done = await invoke<TransferUpdate>("resume_paused_send", {
        streamId: transfer.stream_id,
      });
      setTransfer(done);
    } catch (e) {
      setTransferError(String(e));
    } finally {
      setTransferBusy(false);
    }
  }

  async function acceptIncoming() {
    if (!incoming) return;
    setTransferError(null);
    const target = await save({ title: "Choose where to save", defaultPath: incoming.name });
    if (typeof target !== "string") return;
    setReceiveBusy(true);
    setTransfer(null);
    try {
      const done = await invoke<TransferUpdate>("accept_incoming_transfer", {
        deviceId: incoming.device_id,
        streamId: incoming.stream_id,
        destPath: target,
      });
      setTransfer(done);
    } catch (e) {
      setTransferError(String(e));
    } finally {
      setReceiveBusy(false);
      setIncoming(null);
    }
  }

  async function declineIncoming() {
    if (!incoming) return;
    setTransferError(null);
    try {
      await invoke("decline_incoming_transfer", {
        deviceId: incoming.device_id,
        streamId: incoming.stream_id,
      });
    } catch (e) {
      setTransferError(String(e));
    }
    setIncoming(null);
  }

  async function runSelfTest() {
    setSelftestBusy(true);
    setSelftestResult(null);
    try {
      const r = await invoke<SelfTest>("selftest_transfer");
      setSelftestResult(
        r.sha_ok && r.pinned_handshake
          ? `Self-test passed: Verified ${r.bytes.toLocaleString()} bytes over pinned TLS and SHA-256 chunked stream.`
          : `Self-test failed: integrity=${r.sha_ok} pinning=${r.pinned_handshake}`
      );
    } catch (e) {
      setSelftestResult(`Self-test error: ${e}`);
    } finally {
      setSelftestBusy(false);
    }
  }

  const unreadCount = useMemo(
    () => notifications.filter((n) => n.unread).length,
    [notifications]
  );

  const activeTransferRate = useMemo(
    () => recentRate(paceRef.current, 2000),
    [paceRef.current.length, transfer?.elapsed_ms]
  );

  const activeTransferEta = useMemo(() => {
    if (!transfer) return null;
    const bytes =
      transfer.direction === "from_android"
        ? transfer.bytes_received
        : transfer.bytes_sent;
    return etaSeconds(transfer, bytes);
  }, [transfer]);

  return (
    <div className="app-layout">
      {/* Sidebar Navigation */}
      <Sidebar
        currentTab={currentTab}
        onSelectTab={setCurrentTab}
        devices={devices}
        activeTransfer={!!transfer && transfer.stage !== "done" && transfer.stage !== "failed"}
        unreadNotifications={unreadCount}
        identity={identity}
        runtimePort={runtime?.port || null}
      />

      {/* Main Container */}
      <main className="app-main">
        <TopBar
          currentTab={currentTab}
          devices={devices}
          unreadNotifications={unreadCount}
          transferBusy={transferBusy}
          onSendFile={() => sendToDevice()}
          onOpenPairing={openOffer}
          onToggleDrawer={() => setDrawerOpen(!drawerOpen)}
        />

        <div className="content-scroll">
          {currentTab === "overview" && (
            <OverviewView
              identity={identity}
              runtime={runtime}
              devices={devices}
              transfer={transfer}
              incoming={incoming}
              notifications={notifications}
              clipboardPaused={clipboardPaused}
              clipboardActivity={clipboardActivity}
              transferBusy={transferBusy}
              receiveBusy={receiveBusy}
              controlBusy={controlBusy}
              onNavigate={(tab) => setCurrentTab(tab as NavTab)}
              onOpenPairing={openOffer}
              onSendFile={sendToDevice}
              onAcceptIncoming={acceptIncoming}
              onDeclineIncoming={declineIncoming}
              onControlTransfer={controlTransfer}
              onResumeInterrupted={resumeInterruptedSend}
            />
          )}

          {currentTab === "devices" && (
            <DevicesView
              devices={devices}
              offer={offer}
              qrSvg={qrSvg}
              remaining={remaining}
              copyState={copyState}
              pending={pending}
              decisionBusy={decisionBusy}
              actionError={actionError}
              pairingFailure={pairingFailure}
              offerError={offerError}
              transferBusy={transferBusy}
              clipboardGrants={clipboardGrants}
              notificationSyncGrants={notificationSyncGrants}
              onOpenOffer={openOffer}
              onCloseOffer={closeOffer}
              onCopyOfferLink={copyOfferLink}
              onDecidePairing={decidePairing}
              onAct={act}
              onSendFile={sendToDevice}
              onToggleClipboardSync={toggleDeviceGrant}
              onToggleNotificationSync={toggleNotificationSync}
            />
          )}

          {currentTab === "transfers" && (
            <TransfersView
              devices={devices}
              transfer={transfer}
              incoming={incoming}
              history={history}
              historyBusy={historyBusy}
              historyError={historyError}
              transferBusy={transferBusy}
              receiveBusy={receiveBusy}
              controlBusy={controlBusy}
              transferError={transferError}
              recentRate={activeTransferRate}
              etaSeconds={activeTransferEta}
              onSendFile={sendToDevice}
              onAcceptIncoming={acceptIncoming}
              onDeclineIncoming={declineIncoming}
              onControlTransfer={controlTransfer}
              onResumeInterrupted={resumeInterruptedSend}
              onRefreshHistory={loadHistory}
            />
          )}

          {currentTab === "clipboard" && (
            <ClipboardView
              devices={devices}
              clipboardPaused={clipboardPaused}
              clipboardGrants={clipboardGrants}
              clipboardActivity={clipboardActivity}
              clipboardBusy={clipboardBusy}
              onTogglePause={toggleClipboardPause}
              onToggleDeviceGrant={toggleDeviceGrant}
              onClearActivity={clearActivity}
            />
          )}

          {currentTab === "notifications" && (
            <NotificationsView
              notifications={notifications}
              devices={devices}
              notificationBusy={notificationBusy}
              onDismiss={handleDismissNotification}
              onReply={handleReplyNotification}
              onExecuteAction={handleExecuteAction}
              onMarkAllRead={markAllNotificationsRead}
            />
          )}

          {currentTab === "settings" && (
            <SettingsView
              identity={identity}
              runtime={runtime}
              runtimeError={runtimeError}
              selftestBusy={selftestBusy}
              selftestResult={selftestResult}
              onRunSelfTest={runSelfTest}
              onRestartRuntime={start}
            />
          )}
        </div>
      </main>

      {/* Slide-out Notification Drawer */}
      {drawerOpen && (
        <div className="overlay" onClick={() => setDrawerOpen(false)}>
          <div
            className="dialog"
            style={{ maxWidth: "480px", maxHeight: "85vh" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="dialog-header">
              <h2>Quick Notifications ({notifications.length})</h2>
              <button className="btn-close" onClick={() => setDrawerOpen(false)}>
                <IconX size={16} />
              </button>
            </div>
            <div className="notif-feed" style={{ maxHeight: "65vh", overflowY: "auto" }}>
              {notifications.length === 0 ? (
                <p className="empty-mini-text" style={{ padding: "30px 0", textAlign: "center" }}>
                  No active notifications right now.
                </p>
              ) : (
                notifications.map((n) => (
                  <div key={n.id} className={`notif-card-full ${n.unread ? "unread" : ""}`}>
                    <div className="notif-full-header">
                      <div className="notif-full-app">
                        {n.icon_png_b64 ? (
                          <img
                            src={`data:image/png;base64,${n.icon_png_b64}`}
                            alt={n.app_name}
                            className="notif-full-icon"
                          />
                        ) : (
                          <span>📱</span>
                        )}
                        <span className="notif-app-title">{n.app_name}</span>
                      </div>
                      <span className="notif-full-time mono">
                        {new Date(n.posted_at).toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </span>
                    </div>
                    <div className="notif-main-title">{n.title}</div>
                    <div className="notif-main-text">{n.text}</div>
                    <div className="notif-full-actions" style={{ marginTop: "4px" }}>
                      {n.is_clearable && (
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={() => handleDismissNotification(n)}
                          disabled={notificationBusy}
                        >
                          Dismiss
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>
            <div className="dialog-footer">
              <button
                className="btn btn-secondary"
                onClick={() => {
                  setDrawerOpen(false);
                  setCurrentTab("notifications");
                }}
              >
                Open Full Notification Center
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
