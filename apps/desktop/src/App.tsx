import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import "./App.css";

type DeviceState =
  | "offline"
  | "discovering"
  | "available"
  | "pairing"
  | "awaiting_approval"
  | "authenticating"
  | "connected"
  | "reconnecting"
  | "connection_failed"
  | "unpaired";

interface IdentityInfo {
  device_id: string;
  name: string;
  platform: string;
}

interface DeviceView {
  device_id: string;
  name: string;
  platform: string;
  state: DeviceState;
  endpoint: string | null;
  last_seen: number;
  last_connected_at: number;
  capabilities: string[];
  protocol_version: number;
  note: string | null;
  /** A trusted record exists. This, not `state`, decides which list a device
   * belongs in, so one device can never read `Connected` and `Offline` at once. */
  paired: boolean;
}

interface Peer {
  device_id: string;
  name: string;
  platform: string;
  capabilities: string[];
  protocol_version: number;
}

interface QrOffer {
  sid: string;
  secret_b64: string;
  host: string;
  port: number;
  device_id: string;
  name: string;
  platform: string;
  pin_sha256: string;
  expires_at: number;
  qr_text: string;
}

type UiEvent =
  | { kind: "device"; view: DeviceView }
  | { kind: "removed"; device_id: string }
  | { kind: "pairing_request"; peer: Peer }
  | { kind: "auth_failure"; device_id: string | null; code: string }
  | {
      kind: "pairing_failure";
      session_id: string;
      device_id: string | null;
      phase: string;
      message_type: string;
      code: string;
      category: string;
    }
  | {
      kind: "transfer_offer";
      device_id: string;
      stream_id: number;
      name: string;
      size: number;
      chunk_size: number;
      file_sha256: string;
      resume_from: number;
    }
  | { kind: "transfer_cancelled"; device_id: string; stream_id: number }
  | {
      kind: "clipboard_received";
      device_id: string;
      rev: number;
      sha256: string;
      bytes: number;
      sensitive: boolean;
    }
  | { kind: "clipboard_sent"; bytes: number; sha256: string }
  | { kind: "clipboard_state_changed"; paused: boolean }
  | { kind: "clipboard_grant_changed"; device_id: string; enabled: boolean }
  | {
      kind: "notification_received";
      device_id: string;
      id: string;
      key_hash: string;
      generation: number;
      pkg: string;
      app_name: string;
    }
  | {
      kind: "notification_dismissed";
      device_id: string;
      notification_id: string;
      key_hash: string;
    };

interface NotificationActionDto {
  id: string;
  title: string;
  action_type: string;
  placeholder?: string | null;
}

interface DesktopNotificationDto {
  id: string;
  device_id: string;
  key_hash: string;
  generation: number;
  pkg: string;
  app_name: string;
  title: string;
  text: string;
  sub_text?: string | null;
  posted_at: number;
  category?: string | null;
  is_clearable: boolean;
  is_ongoing: boolean;
  actions: NotificationActionDto[];
  icon_png_b64?: string | null;
  unread: boolean;
}

interface ClipboardActivityItem {
  digest_prefix: string;
  bytes: number;
  direction: string;
  peer_id: string;
  peer_name: string | null;
  timestamp_ms: number;
}

interface ClipboardStateDto {
  paused: boolean;
  device_grants: Record<string, boolean>;
}

/** An incoming file, exactly as the sender described it. Unverified until it arrives. */
type IncomingOffer = {
  device_id: string;
  stream_id: number;
  name: string;
  size: number;
  file_sha256: string;
};

/**
 * One honest sentence per failure category. The runtime classifies the coarse
 * code, so an unknown code can never be silently reported as "unreachable".
 */
const FAILURE_TEXT: Record<string, string> = {
  pairing_rejected: "Pairing rejected",
  identity_verification_failed: "Identity verification failed",
  protocol_incompatibility: "Protocol incompatibility",
  connection_lost: "Connection lost",
  internal_application_error: "Internal application error",
};

interface RuntimeInfo {
  identity: IdentityInfo;
  host: string;
  port: number;
  firewall_note: string | null;
}

interface SelfTest {
  bytes: number;
  sha_ok: boolean;
  pinned_handshake: boolean;
}

/**
 * One progress or outcome update from `send_file_to_device`. Every number is
 * measured: bytes framed onto the session and the file's real length. `verified`
 * is the peer's own verdict after it hashed the bytes it wrote.
 */
type TransferUpdate = {
  device_id: string;
  name: string;
  stage: string;
  direction: string;
  bytes_sent: number;
  bytes_received: number;
  total_bytes: number;
  elapsed_ms: number;
  sha256: string;
  peer_sha256: string;
  verified: boolean;
  message: string;
  stream_id: number;
  /** The epoch the receiving device opened. Zero means it cannot pause at all. */
  generation: number;
  /** Bytes proved: framed here when sending, on disk here when receiving. */
  paused_offset: number;
  peer_controls: boolean;
};

/** What this device's engine says about a transfer, on request. */
type TransferStatus = {
  stream_id: number;
  stage: string;
  offset: number;
  generation: number;
  peer_controls: boolean;
  message: string;
};

/**
 * One row of transfer history, read back from this device's own database.
 *
 * `stage` is the stored status - the same word a startup recovery pass wrote - not a
 * rendering hint, so what the list says and what a resume may do cannot disagree. `proven`
 * is bytes this side can account for, which is never more than the disk will vouch for.
 */
type HistoryRow = {
  device_id: string;
  stream_id: number;
  name: string;
  direction: string;
  stage: string;
  size: number;
  proven: number;
  reason: string;
  updated_at: number;
};

/** A transfer a restart may honestly be continued. Every other state needs a new transfer. */
const RESUMABLE_STAGES = ["paused", "interrupted", "completing"];

/** Bytes per second over the most recent `windowMs` of samples. With too few
 * samples to measure a window, the overall rate is the honest answer. */
function recentRate(samples: Array<{ ms: number; bytes: number }>, windowMs: number) {
  if (samples.length < 2) return 0;
  const end = samples[samples.length - 1];
  const start =
    [...samples].reverse().find((s) => end.ms - s.ms >= windowMs) ?? samples[0];
  const elapsed = end.ms - start.ms;
  if (elapsed <= 0) return 0;
  return ((end.bytes - start.bytes) / elapsed) * 1000;
}

/** A finish estimate, and only once there are enough real bytes to base one on. */
function etaSeconds(t: TransferUpdate, bytes: number) {
  if (t.elapsed_ms < 1000 || bytes <= 0 || t.total_bytes <= bytes) return null;
  const avg = bytes / t.elapsed_ms;
  if (avg <= 0) return null;
  return Math.round((t.total_bytes - bytes) / avg / 1000);
}

const STATE_LABELS: Record<DeviceState, string> = {  offline: "Offline",
  discovering: "Discovering",
  available: "Available",
  pairing: "Pairing",
  awaiting_approval: "Awaiting approval",
  authenticating: "Authenticating",
  connected: "Connected",
  reconnecting: "Reconnecting",
  connection_failed: "Connection failed",
  unpaired: "Not paired",
};

export default function App() {
  const [identity, setIdentity] = useState<IdentityInfo | null>(null);
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [runtimeError, setRuntimeError] = useState<string | null>(null);
  const [starting, setStarting] = useState(true);
  const [devices, setDevices] = useState<DeviceView[]>([]);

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

  const [selftestBusy, setSelftestBusy] = useState(false);
  const [selftestResult, setSelftestResult] = useState<string | null>(null);

  const [transfer, setTransfer] = useState<TransferUpdate | null>(null);
  // The transfer's own (elapsed ms, bytes) history. Every number in the rate and
  // the estimate is measured from these and from real byte counts.
  const paceRef = useRef<Array<{ ms: number; bytes: number; total: number }>>([]);
  const [transferBusy, setTransferBusy] = useState(false);
  const [controlBusy, setControlBusy] = useState(false);
  const [transferError, setTransferError] = useState<string | null>(null);
  const [incoming, setIncoming] = useState<IncomingOffer | null>(null);
  const [receiveBusy, setReceiveBusy] = useState(false);

  const [history, setHistory] = useState<HistoryRow[]>([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const [clipboardPaused, setClipboardPaused] = useState(false);
  const [clipboardGrants, setClipboardGrants] = useState<Record<string, boolean>>({});
  const [clipboardActivity, setClipboardActivity] = useState<ClipboardActivityItem[]>([]);
  const [clipboardBusy, setClipboardBusy] = useState(false);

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

  const [notifications, setNotifications] = useState<DesktopNotificationDto[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [replyInputs, setReplyInputs] = useState<Record<string, string>>({});
  const [notificationSyncGrants, setNotificationSyncGrants] = useState<Record<string, boolean>>({});
  const [notificationBusy, setNotificationBusy] = useState(false);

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

  const handleReplyNotification = async (notif: DesktopNotificationDto, actionId: string) => {
    const text = (replyInputs[notif.id] || "").trim();
    if (!text) return;
    try {
      setNotificationBusy(true);
      await invoke("reply_notification", {
        deviceId: notif.device_id,
        keyHash: notif.key_hash,
        generation: notif.generation,
        notificationId: notif.id,
        actionId,
        replyText: text,
      });
      setReplyInputs((prev) => ({ ...prev, [notif.id]: "" }));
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

  const toggleNotificationDrawer = async () => {
    const next = !drawerOpen;
    setDrawerOpen(next);
    if (next) {
      await invoke("mark_notifications_read");
      await loadNotifications();
    }
  };

  const toggleNotificationSync = async (deviceId: string) => {
    try {
      const next = !notificationSyncGrants[deviceId];
      await invoke("set_notification_sync", { deviceId, enabled: next });
      setNotificationSyncGrants((prev) => ({ ...prev, [deviceId]: next }));
    } catch (_e) {}
  };

  /** Read this device's own transfer history back. These are the stored numbers, so a row
   * that says `interrupted` at 4 MiB is what recovery proved on disk - not what a progress
   * bar once showed, and never a byte count the peer supplied. */
  const loadHistory = useCallback(async () => {
    setHistoryBusy(true);
    try {
      setHistory(await invoke<HistoryRow[]>("transfer_history", { limit: 50, offset: 0 }));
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
    setStarting(true);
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
    } finally {
      setStarting(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      // Subscribe first so no event between start and listener is missed.
      const unlisten = await listen<UiEvent>("udb-event", (event) => {
        const e = event.payload;
        if (e.kind === "device") upsertDevice(e.view);
        else if (e.kind === "removed")
          setDevices((prev) => prev.filter((d) => d.device_id !== e.device_id));
        else if (e.kind === "pairing_request") {
          setPairingFailure(null);
          setPending(e.peer);
        }
        else if (e.kind === "auth_failure")
          setActionError(`Authentication failed: ${e.code}`);
        else if (e.kind === "pairing_failure") {
          const text = FAILURE_TEXT[e.category] ?? "Internal application error";
          setPairingFailure(`${text} (code: ${e.code})`);
          // The pending consent dialog belongs to this run only if the failure
          // names the same peer; an unattributed failure must not close a
          // request the user is still looking at.
          const p = pendingRef.current;
          if (p && e.device_id === p.device_id) setPending(null);
          // Our own QR code was consumed or refused: keep showing it would offer
          // a link that can no longer pair anything.
          const o = offerRef.current;
          if (o && e.session_id === o.sid) {
            setOffer(null);
            setOfferError(`${text}. Generate a new code to try again.`);
          }
        }
        else if (e.kind === "transfer_offer")
          setIncoming({
            device_id: e.device_id,
            stream_id: e.stream_id,
            name: e.name,
            size: e.size,
            file_sha256: e.file_sha256,
          });
        else if (e.kind === "transfer_cancelled")
          setIncoming((cur) =>
            cur && cur.stream_id === e.stream_id && cur.device_id === e.device_id ? null : cur,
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
      } catch {
        /* identity surfaces via runtime info below */
      }
      await start();
      await loadNotifications();
    })();
    return () => {
      cancelled = true;
      unlistenRef.current?.();
    };
  }, [start, upsertDevice]);

  // Offer countdown.
  useEffect(() => {
    if (!offer) return;
    const tick = () => {
      const rem = Math.max(0, offer.expires_at - Math.floor(Date.now() / 1000));
      setRemaining(rem);
      if (rem === 0) {
        invoke("cancel_pairing_offer").catch(() => {});
        setOffer(null);
        setQrSvg(null);
        setOfferError("Offer expired. Generate a new QR to try again.");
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
      // WebView2 can refuse the async clipboard without focus; selecting the
      // field still lets a user copy by hand, so report that rather than lying.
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
    } catch {
      /* best effort */
    }
    setOffer(null);
    setQrSvg(null);
  }

  async function decide(approve: boolean) {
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

  // Progress of a running transfer arrives on its own event, so the byte counts
  // shown are the ones the sender actually framed onto the session.
  useEffect(() => {
    let unlisten: UnlistenFn | null = null;
    let cancelled = false;
    listen<TransferUpdate>("udb-transfer", (e) => {
      if (cancelled) return;
      const t = e.payload;
      const bytes = t.direction === "from_android" ? t.bytes_received : t.bytes_sent;
      const last = paceRef.current[paceRef.current.length - 1];
      // Bytes going backwards, or a finished count, means a new transfer started.
      if (!last || bytes < last.bytes || last.bytes === last.total) {
        paceRef.current = [];
      }
      paceRef.current.push({ ms: t.elapsed_ms, bytes, total: t.total_bytes });
      setTransfer(t);
      // A state the database has now been told about is a state the history has to show.
      // Progress ticks do not re-read the table: nothing in it changes per chunk.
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

  // The startup recovery pass reports once it has decided every row a restart left behind.
  useEffect(() => {
    void loadHistory();
    let unlisten: UnlistenFn | null = null;
    let cancelled = false;
    // A send this PC stopped before it was restarted belongs to no live transfer, so nothing
    // would render the card its Resume lives on. It is asked for whenever the history is
    // re-read - which is how the recovery pass says it has finished - rather than assumed to
    // have arrived before this page was listening.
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

  /** Choose a real file with the native picker, then send it over the session. */
  async function sendToDevice(deviceId: string) {
    setTransferError(null);
    setTransfer(null);
    let chosen: string | null;
    try {
      chosen = await open({ multiple: false, directory: false, title: "Choose a file to send" });
    } catch (e) {
      // A refused or failed picker must say so; otherwise the button looks broken.
      setTransferError(`Could not open the file picker: ${e}`);
      return;
    }
    if (typeof chosen !== "string") return; // the user cancelled the picker
    setTransferBusy(true);
    try {
      const done = await invoke<TransferUpdate>("send_file_to_device", { deviceId, path: chosen });
      setTransfer(done);
    } catch (e) {
      setTransferError(String(e));
    } finally {
      setTransferBusy(false);
    }
  }

  /**
   * Ask the running transfer to pause, resume or cancel, then show what the engine
   * actually reached. The reply is the transfer's own state, not the click: a
   * transfer is `paused` only once the other device has confirmed an offset.
   */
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

  /** Resume a send the session cut short, in this run of the application. */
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

  /**
   * Accept an offered file. The destination is chosen first, and nothing is
   * asked for until that choice exists: declining the picker leaves the offer
   * pending rather than half-received.
   */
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

  /** Refuse it: the sender is told before it can put one byte on the session. */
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
          ? `Transfer verified: ${r.bytes} bytes, SHA-256 match, pinned TLS handshake.`
          : `Self-test failed: integrity=${r.sha_ok} pinning=${r.pinned_handshake}`,
      );
    } catch (e) {
      setSelftestResult(`Self-test error: ${e}`);
    } finally {
      setSelftestBusy(false);
    }
  }

  const paired = useMemo(() => devices.filter((d) => d.paired), [devices]);
  const nearby = useMemo(() => devices.filter((d) => !d.paired), [devices]);

  return (
    <div className="app">
      <header>
        <div className="header-top">
          <div>
            <h1>Universal Device Bridge</h1>
            <p>Windows and Android over local Wi-Fi and direct peer links.</p>
          </div>
          <button className="btn-notif" onClick={toggleNotificationDrawer}>
            🔔 Notifications
            {notifications.filter((n) => n.unread).length > 0 && (
              <span className="badge-unread">
                {notifications.filter((n) => n.unread).length}
              </span>
            )}
          </button>
        </div>
      </header>

      <section className="card">
        <div className="row">
          <span className="label">This device</span>
          <span className="value">{identity ? identity.name : "Windows"}</span>
        </div>
        <div>
          <span className="label">Device ID</span>
          <div className="mono">{identity?.device_id ?? "unavailable"}</div>
        </div>
        <div className="row">
          <span className="label">Runtime</span>
          {starting ? (
            <span className="muted">Starting…</span>
          ) : runtime ? (
            <span className="value mono">
              {runtime.host}:{runtime.port}
            </span>
          ) : (
            <button onClick={start}>Retry</button>
          )}
        </div>
        {runtimeError && <span className="status err">{runtimeError}</span>}
        {runtime?.firewall_note && (
          <div className="banner">{runtime.firewall_note}</div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <span className="label">Paired devices</span>
          <button onClick={openOffer} disabled={!runtime}>
            Add device
          </button>
        </div>
        <div className="scroll">
          {devices.length === 0 ? (
            <p className="muted">
              No paired devices yet. Select Add device to show a pairing QR for
              another device to scan.
            </p>
          ) : (
            paired.map((d) => (
              <DeviceRow
                key={d.device_id}
                device={d}
                onAct={act}
                onSend={sendToDevice}
                sendBusy={transferBusy}
                notificationSyncEnabled={!!notificationSyncGrants[d.device_id]}
                onToggleNotificationSync={() => toggleNotificationSync(d.device_id)}
              />
            ))
          )}
        </div>
        {actionError && <span className="status err">{actionError}</span>}
        {pairingFailure && <span className="status err">{pairingFailure}</span>}
      </section>

      <section className="card">
        <span className="label">File transfer</span>
        {incoming && (
          <div className="row">
            <span className="value">
              {devices.find((d) => d.device_id === incoming.device_id)?.name ?? "A paired device"}{" "}
              wants to send {incoming.name}
            </span>
            <span className="muted mono">{incoming.size.toLocaleString()} bytes</span>
            <div className="actions">
              <button className="primary" onClick={acceptIncoming} disabled={receiveBusy}>
                {receiveBusy ? "Choosing…" : "Accept"}
              </button>
              <button onClick={declineIncoming} disabled={receiveBusy}>
                Decline
              </button>
            </div>
          </div>
        )}
        {!transfer && !transferBusy && !transferError && !incoming ? (
          <p className="muted">
            Use Send file on a connected device. Nothing is sent until that device
            accepts, and the file is only called delivered when its SHA-256 matches
            the one this device computed.
          </p>
        ) : (
          <div className="row">
            <span className="value">{transfer?.name ?? "Transfer"}</span>
            {transfer && (
              <span className="muted mono">
                {(transfer.direction === "from_android"
                  ? transfer.bytes_received
                  : transfer.bytes_sent
                ).toLocaleString()}{" "}
                / {transfer.total_bytes.toLocaleString()} bytes
              </span>
            )}
            {transfer &&
              (() => {
                const bytes =
                  transfer.direction === "from_android"
                    ? transfer.bytes_received
                    : transfer.bytes_sent;
                const live =
                  transfer.stage !== "done" && transfer.stage !== "failed";
                const avg =
                  transfer.elapsed_ms > 0
                    ? bytes / transfer.elapsed_ms / 1024
                    : 0;
                const eta = etaSeconds(transfer, bytes);
                const now =
                  recentRate(paceRef.current, 2000) / (1024 * 1024) || avg;
                if (!live || bytes === 0) return null;
                return (
                  <span className="muted mono">
                    {" · "}
                    {`${now.toFixed(1)} MiB/s now`}
                    {avg > 0 ? ` · ${avg.toFixed(1)} MiB/s average` : ""}
                    {eta !== null ? ` · ${eta}s left` : ""}
                  </span>
                );
              })()}
            <span className={`status ${transfer?.verified ? "ok" : "err"}`}>
              {transferBusy || receiveBusy
                ? `${transfer?.stage ?? "receiving"}…`
                : transfer?.verified
                  ? transfer.direction === "from_android"
                    ? "Verified here"
                    : "Verified by the device"
                  : transferError || transfer?.message || transfer?.stage || ""}
            </span>
          </div>
        )}
        {transfer &&
          (() => {
            const bytes =
              transfer.direction === "from_android"
                ? transfer.bytes_received
                : transfer.bytes_sent;
            const percent =
              transfer.total_bytes > 0
                ? Math.min(100, Math.round((bytes * 100) / transfer.total_bytes))
                : 0;
            const peer = devices.find((d) => d.device_id === transfer.device_id);
            const from = transfer.direction === "from_android" ? peer?.name ?? "Device" : "This PC";
            const to = transfer.direction === "from_android" ? "This PC" : peer?.name ?? "Device";
            const stage = transfer.stage;
            const moving =
              stage === "streaming" ||
              stage === "receiving" ||
              stage === "resuming" ||
              stage === "hashing" ||
              stage === "awaiting accept" ||
              stage === "awaiting result" ||
              stage === "verifying";
            const paused = stage === "paused";
            const ended = ["done", "cancelled", "failed", "interrupted"].includes(stage);
            // A pause is only offered when the peer proved it can honour one, and a
            // resume only when there is a confirmed offset to come back to. An
            // interrupted send is the one other thing this screen can restart, and
            // only this side can do that. `transferBusy`/`receiveBusy` mean a whole
            // file is in flight - which is exactly what these controls exist for - so
            // only a second *command* has to wait.
            const busy = controlBusy;
            const canPause = (moving || stage === "pausing") && transfer.peer_controls && !busy;
            const canResume = paused && transfer.peer_controls && !busy;
            const canRestart =
              stage === "interrupted" && transfer.direction === "to_android" && !busy;
            const canCancel = !ended && !busy;
            return (
              <>
                <div className="sub mono">
                  {from} → {to} · {percent}% of {transfer.total_bytes.toLocaleString()} bytes
                  {paused
                    ? ` · paused at ${transfer.paused_offset.toLocaleString()} bytes, confirmed by ${to}`
                    : ""}
                  {stage === "pausing" ? " · waiting for the other device to confirm" : ""}
                  {stage === "interrupted" && transfer.direction === "from_android"
                    ? " · the bytes this side proved are kept; the other device must send it again"
                    : ""}
                </div>
                <div className="row">
                  <button onClick={() => controlTransfer("pause")} disabled={!canPause}>
                    Pause
                  </button>
                  <button
                    onClick={() => (canRestart ? resumeInterruptedSend() : controlTransfer("resume"))}
                    disabled={!(canResume || canRestart)}
                  >
                    {canRestart ? "Resume on this PC" : "Resume"}
                  </button>
                  <button onClick={() => controlTransfer("cancel")} disabled={!canCancel}>
                    Cancel
                  </button>
                </div>
              </>
            );
          })()}
        {transfer && (
          <div className="sub mono" title="Both digests, computed independently">
            this device {transfer.sha256 || "—"} · device {transfer.peer_sha256 || "—"}
          </div>
        )}
      </section>

      <section className="card">
        <div className="row" style={{ alignItems: "center", justifyContent: "space-between" }}>
          <div className="row" style={{ alignItems: "center", gap: "8px" }}>
            <span className="label">Clipboard</span>
            <span className={`chip ${clipboardPaused ? "chip-connection_failed" : "chip-connected"}`}>
              {clipboardPaused ? "Paused" : "On"}
            </span>
          </div>
          <div className="actions">
            <button onClick={toggleClipboardPause} disabled={clipboardBusy}>
              {clipboardPaused ? "Resume" : "Pause"}
            </button>
          </div>
        </div>

        <div className="scroll">
          {devices
            .filter((d) => d.paired)
            .map((dev) => {
              const supports = dev.capabilities.includes("clipboard");
              const granted = !!clipboardGrants[dev.device_id];
              return (
                <div
                  className="row"
                  key={dev.device_id}
                  style={{ alignItems: "center", justifyContent: "space-between", padding: "6px 0" }}
                >
                  <div>
                    <span className="value">{dev.name}</span>
                    <span className="muted mono" style={{ marginLeft: "8px" }}>
                      {dev.platform}
                    </span>
                  </div>
                  <div className="row" style={{ alignItems: "center", gap: "8px" }}>
                    {!supports ? (
                      <span className="chip" style={{ opacity: 0.6 }}>
                        Not supported
                      </span>
                    ) : (
                      <>
                        <span
                          className={`chip ${
                            granted && !clipboardPaused ? "chip-connected" : "chip-connection_failed"
                          }`}
                        >
                          {granted ? (clipboardPaused ? "Paused" : "On") : "Off"}
                        </span>
                        <button
                          onClick={() => toggleDeviceGrant(dev.device_id)}
                          disabled={clipboardBusy}
                        >
                          {granted ? "Stop" : "Sync"}
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
        </div>

        {clipboardActivity.length > 0 && (
          <>
            <div className="row" style={{ marginTop: "12px", justifyContent: "space-between" }}>
              <span className="label" style={{ fontSize: "12px" }}>
                Recent activity
              </span>
              <button
                className="sub"
                onClick={clearActivity}
                style={{ background: "none", border: "none", cursor: "pointer", padding: 0 }}
              >
                Clear
              </button>
            </div>
            <div className="scroll" style={{ maxHeight: "160px" }}>
              {clipboardActivity.map((item, idx) => {
                const dirArrow = item.direction === "sent" ? "→" : "←";
                const timeStr = new Date(item.timestamp_ms).toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                });
                return (
                  <div
                    className="row mono"
                    key={idx}
                    style={{
                      fontSize: "12px",
                      fontVariantNumeric: "tabular-nums",
                      justifyContent: "space-between",
                      padding: "4px 0",
                    }}
                  >
                    <span>
                      {item.bytes} B {item.digest_prefix}… {dirArrow} {item.peer_name || item.peer_id.slice(0, 8)}
                    </span>
                    <span className="muted">
                      {item.direction} · {timeStr}
                    </span>
                  </div>
                );
              })}
            </div>
          </>
        )}

        <p className="muted" style={{ fontSize: "12px", marginTop: "8px" }}>
          Android must be open to send its clipboard. Clipboard history is not stored on this device.
        </p>
      </section>

      <section className="card">
        <span className="label">Transfer history</span>
        <p className="muted">
          What this device's own database holds, including what startup recovery decided
          after a restart. A transfer is shown as resumable only where the bytes on disk
          still reproduce what this side promised.
        </p>
        <div className="row">
          <button onClick={loadHistory} disabled={historyBusy}>
            {historyBusy ? "Reading…" : "Refresh"}
          </button>
          {historyError && <span className="status err">{historyError}</span>}
        </div>
        <div className="scroll">
          {history.length === 0 ? (
            <p className="muted">
              {historyError
                ? "History could not be read."
                : "No transfer has been recorded on this device yet."}
            </p>
          ) : (
            history.map((h) => (
              <div className="row device-row" key={`${h.device_id}-${h.stream_id}`}>
                <div>
                  <span className="value">{h.name}</span>
                  <div className="sub mono">
                    {h.direction === "sent" ? "to " : "from "}
                    {devices.find((d) => d.device_id === h.device_id)?.name ?? h.device_id} ·{" "}
                    {h.proven.toLocaleString()} of {h.size.toLocaleString()} bytes proved here
                    {RESUMABLE_STAGES.includes(h.stage)
                      ? " · a resume can continue from those bytes"
                      : ""}
                  </div>
                  {h.reason && <div className="sub">{h.reason}</div>}
                </div>
                <span
                  className={`status ${
                    h.stage === "completed"
                      ? "ok"
                      : h.stage === "recovery_required" || h.stage === "failed"
                        ? "err"
                        : ""
                  }`}
                >
                  {h.stage}
                </span>
              </div>
            ))
          )}
        </div>
      </section>

      <section className="card">
        <span className="label">Nearby devices (discovered on the LAN)</span>
        <div className="scroll">
          {nearby.length === 0 ? (
            <p className="muted">
              No unpaired devices discovered yet. This list is populated only by
              real mDNS results.
            </p>
          ) : (
            nearby.map((d) => (
              <div className="row device-row" key={d.device_id}>
                <div>
                  <span className="value">{d.name}</span>
                  <div className="sub mono">{d.device_id}</div>
                </div>
                <div className="row">
                  <span className="muted">{d.platform}</span>
                  <StateChip state={d.state} />
                </div>
              </div>
            ))
          )}
        </div>
      </section>

      <section className="card">
        <span className="label">Networking self-test</span>
        <p className="muted">
          Runs the real TLS + pinned handshake and a chunked, SHA-256 verified
          file transfer over an in-memory link.
        </p>
        <div className="row">
          <button onClick={runSelfTest} disabled={selftestBusy}>
            {selftestBusy ? "Running…" : "Run self-test"}
          </button>
          {selftestResult && (
            <span
              className={`status ${selftestResult.includes("verified") ? "ok" : "err"}`}
            >
              {selftestResult}
            </span>
          )}
        </div>
      </section>

      {offer && (
        <div className="overlay" role="dialog" aria-label="Pairing QR">
          <div className="dialog">
            <h2>Show this QR to the other device</h2>
            <div className="qr">
              {qrSvg ? <div dangerouslySetInnerHTML={{ __html: qrSvg }} /> : <p className="muted">Generating…</p>}
            </div>
            <p className="countdown">Expires in {remaining}s</p>
            <div className="sub mono">Pin: {offer.pin_sha256}</div>
            {/* No-camera fallback: the same payload the QR carries, as text the
                user can copy to the other device. It is the pairing link, so it
                is shown only while the offer is live and expires with it. */}
            <label className="label" htmlFor="pairing-link">
              Pairing link
            </label>
            <div className="row">
              <textarea
                id="pairing-link"
                className="mono"
                readOnly
                value={offer.qr_text}
                rows={2}
                onFocus={(e) => e.currentTarget.select()}
              />
              <button onClick={copyOfferLink} disabled={copyState === "copying"}>
                {copyState === "done" ? "Copied" : copyState === "error" ? "Retry" : "Copy"}
              </button>
            </div>
            <div className="row">
              <button onClick={closeOffer}>Cancel</button>
            </div>
            {offerError && <span className="status err">{offerError}</span>}
          </div>
        </div>
      )}

      {pending && (
        <div className="overlay" role="dialog" aria-label="Approve pairing">
          <div className="dialog">
            <h2>Pairing request</h2>
            <p className="muted">Approve only if these details match the device in front of you.</p>
            <div className="kv"><span className="label">Name</span><span className="value">{pending.name}</span></div>
            <div className="kv"><span className="label">Platform</span><span className="value">{pending.platform}</span></div>
            <div className="kv"><span className="label">Device ID</span><div className="mono">{pending.device_id}</div></div>
            <div className="kv"><span className="label">Capabilities</span><span className="value">{pending.capabilities.join(", ") || "none"}</span></div>
            <p className="muted">
              The TLS certificate pin is cryptographically bound to this session;
              a substituted identity fails pairing.
            </p>
            <div className="row">
              <button onClick={() => decide(false)} disabled={decisionBusy}>Reject</button>
              <button className="primary" onClick={() => decide(true)} disabled={decisionBusy}>
                {decisionBusy ? "Working…" : "Approve"}
              </button>
            </div>
          </div>
        </div>
      )}

      {drawerOpen && (
        <div className="notif-drawer-overlay" onClick={() => setDrawerOpen(false)}>
          <div className="notif-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="notif-drawer-header">
              <h3>Notifications ({notifications.length})</h3>
              <button onClick={() => setDrawerOpen(false)}>Close</button>
            </div>
            <div className="notif-drawer-body">
              {notifications.length === 0 ? (
                <p className="muted" style={{ padding: "20px 0", textAlign: "center" }}>
                  No active notifications
                </p>
              ) : (
                notifications.map((n) => (
                  <div key={n.id} className={`notif-card ${n.unread ? "unread" : ""}`}>
                    <div className="notif-card-meta">
                      {n.icon_png_b64 ? (
                        <img
                          src={`data:image/png;base64,${n.icon_png_b64}`}
                          alt={n.app_name}
                          className="notif-icon"
                        />
                      ) : (
                        <span>📱</span>
                      )}
                      <span className="notif-app-name">{n.app_name}</span>
                      {n.sub_text && <span>• {n.sub_text}</span>}
                      <span className="notif-time">{new Date(n.posted_at).toLocaleTimeString()}</span>
                    </div>
                    <div className="notif-title">{n.title}</div>
                    <div className="notif-text">{n.text}</div>
                    <div className="notif-actions">
                      {n.actions.map((act) =>
                        act.action_type === "reply" ? (
                          <div key={act.id} className="notif-reply-box">
                            <input
                              type="text"
                              placeholder={act.placeholder || "Type a reply…"}
                              value={replyInputs[n.id] || ""}
                              onChange={(e) =>
                                setReplyInputs({ ...replyInputs, [n.id]: e.target.value })
                              }
                              onKeyDown={(e) => {
                                if (e.key === "Enter") handleReplyNotification(n, act.id);
                              }}
                            />
                            <button
                              className="notif-btn-reply"
                              onClick={() => handleReplyNotification(n, act.id)}
                              disabled={notificationBusy}
                            >
                              Reply
                            </button>
                          </div>
                        ) : (
                          <button
                            key={act.id}
                            className="notif-btn-action"
                            onClick={() => handleExecuteAction(n, act.id)}
                            disabled={notificationBusy}
                          >
                            {act.title}
                          </button>
                        ),
                      )}
                      {n.is_clearable && (
                        <button
                          className="notif-btn-dismiss"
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
          </div>
        </div>
      )}
    </div>
  );
}

function StateChip({ state }: { state: DeviceState }) {
  return <span className={`chip chip-${state}`}>{STATE_LABELS[state]}</span>;
}

function DeviceRow({
  device,
  onAct,
  onSend,
  sendBusy,
  notificationSyncEnabled,
  onToggleNotificationSync,
}: {
  device: DeviceView;
  onAct: (c: string, id: string) => void;
  onSend: (id: string) => void;
  sendBusy: boolean;
  notificationSyncEnabled?: boolean;
  onToggleNotificationSync?: () => void;
}) {
  const connected = device.state === "connected";
  return (
    <div className="row device-row">
      <div>
        <span className="value">{device.name}</span>
        <div className="sub mono">{device.device_id}</div>
        {device.note && <div className="sub">{device.note}</div>}
      </div>
      <div className="row">
        <span className="muted">{device.platform}</span>
        <StateChip state={device.state} />
        <div className="actions">
          {connected ? (
            <>
              <button onClick={() => onSend(device.device_id)} disabled={sendBusy}>
                {sendBusy ? "Sending…" : "Send file"}
              </button>
              <button onClick={() => onAct("disconnect_device", device.device_id)}>Disconnect</button>
            </>
          ) : (
            <button onClick={() => onAct("connect_device", device.device_id)}>Connect</button>
          )}
          {device.capabilities.includes("notifications") && onToggleNotificationSync && (
            <button
              onClick={onToggleNotificationSync}
              style={{
                borderColor: notificationSyncEnabled ? "var(--accent)" : "var(--border)",
                color: notificationSyncEnabled ? "var(--accent)" : "var(--text-muted)",
              }}
            >
              {notificationSyncEnabled ? "Notif: On" : "Notif: Off"}
            </button>
          )}
          <button onClick={() => onAct("revoke_device", device.device_id)}>Revoke</button>
          <button onClick={() => onAct("forget_device", device.device_id)}>Forget</button>
        </div>
      </div>
    </div>
  );
}
