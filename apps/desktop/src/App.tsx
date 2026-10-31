import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import "./App.css";

interface IdentityInfo {
  device_id: string;
  name: string;
  platform: string;
}

interface DeviceDto {
  id: string;
  name: string;
  platform: string;
  paired: boolean;
  public_key: string;
}

interface SelfTest {
  bytes: number;
  sha_ok: boolean;
  pinned_handshake: boolean;
}

export default function App() {
  const [identity, setIdentity] = useState<IdentityInfo | null>(null);
  const [devices, setDevices] = useState<DeviceDto[]>([]);
  const [result, setResult] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  async function refresh() {
    try {
      setIdentity(await invoke<IdentityInfo>("device_identity"));
      setDevices(await invoke<DeviceDto[]>("list_devices"));
    } catch (e) {
      setResult(String(e));
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function runSelfTest() {
    setRunning(true);
    setResult(null);
    try {
      const r = await invoke<SelfTest>("selftest_transfer");
      setResult(
        r.sha_ok && r.pinned_handshake
          ? `Transfer verified: ${r.bytes} bytes, SHA-256 match, pinned TLS handshake.`
          : `Self-test failed: integrity=${r.sha_ok} pinning=${r.pinned_handshake}`,
      );
    } catch (e) {
      setResult(`Self-test error: ${e}`);
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="app">
      <header>
        <h1>Universal Device Bridge</h1>
        <p>Windows ⇄ Android over local Wi-Fi and direct peer links.</p>
      </header>

      <section className="card">
        <div className="row">
          <span className="label">This device</span>
          <span className="value">{identity ? identity.name : "loading…"}</span>
        </div>
        <div>
          <span className="label">Device ID</span>
          <div className="mono">{identity?.device_id ?? "—"}</div>
        </div>
      </section>

      <section className="card">
        <span className="label">Paired devices</span>
        {devices.length === 0 ? (
          <span className="muted">
            None yet. Pairing and discovery arrive in Phase 1.
          </span>
        ) : (
          devices.map((d) => (
            <div className="row" key={d.id}>
              <span className="value">{d.name}</span>
              <span className="muted">{d.platform}</span>
            </div>
          ))
        )}
      </section>

      <section className="card">
        <span className="label">Networking self-test</span>
        <p className="muted">
          Runs the real TLS + pinned handshake and a chunked, SHA-256 verified
          file transfer over an in-memory link.
        </p>
        <div className="row">
          <button onClick={runSelfTest} disabled={running}>
            {running ? "Running…" : "Run self-test"}
          </button>
          {result && (
            <span className={`status ${result.includes("verified") ? "ok" : "err"}`}>
              {result}
            </span>
          )}
        </div>
      </section>
    </div>
  );
}
