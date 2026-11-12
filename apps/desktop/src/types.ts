export type DeviceState =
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

export interface IdentityInfo {
  device_id: string;
  name: string;
  platform: string;
}

export interface DeviceView {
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
  paired: boolean;
}

export interface Peer {
  device_id: string;
  name: string;
  platform: string;
  capabilities: string[];
  protocol_version: number;
}

export interface QrOffer {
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

export type UiEvent =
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

export interface NotificationActionDto {
  id: string;
  title: string;
  action_type: string;
  placeholder?: string | null;
}

export interface DesktopNotificationDto {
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

export interface ClipboardActivityItem {
  digest_prefix: string;
  bytes: number;
  direction: string;
  peer_id: string;
  peer_name: string | null;
  timestamp_ms: number;
}

export interface ClipboardStateDto {
  paused: boolean;
  device_grants: Record<string, boolean>;
}

export type IncomingOffer = {
  device_id: string;
  stream_id: number;
  name: string;
  size: number;
  file_sha256: string;
};

export interface RuntimeInfo {
  identity: IdentityInfo;
  host: string;
  port: number;
  firewall_note: string | null;
}

export interface SelfTest {
  bytes: number;
  sha_ok: boolean;
  pinned_handshake: boolean;
}

export type TransferUpdate = {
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
  generation: number;
  paused_offset: number;
  peer_controls: boolean;
};

export type TransferStatus = {
  stream_id: number;
  stage: string;
  offset: number;
  generation: number;
  peer_controls: boolean;
  message: string;
};

export type HistoryRow = {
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

export const RESUMABLE_STAGES = ["paused", "interrupted", "completing"];

export const STATE_LABELS: Record<DeviceState, string> = {
  offline: "Offline",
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

export const FAILURE_TEXT: Record<string, string> = {
  pairing_rejected: "Pairing rejected",
  identity_verification_failed: "Identity verification failed",
  protocol_incompatibility: "Protocol incompatibility",
  connection_lost: "Connection lost",
  internal_application_error: "Internal application error",
};

