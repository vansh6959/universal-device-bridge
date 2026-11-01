# 8. Discovery is an advertisement, never an identity

Date: 2026-11-01
Status: accepted

## Context
mDNS/NSD on a LAN is unauthenticated and trivially spoofable. If a discovered
advertisement were allowed to imply anything about a device, an attacker could
claim a paired device's name or id and the UI would present a trusted-looking
target. The Phase 1 brief also requires handling disappearance, duplicate
advertisements, address changes and network reconnects.

## Decision
Discovery data is input to the *transport*, never to trust:

- TXT records are parsed by `parse_service`, which rejects anything malformed
  rather than coercing it: 64-hex device id, numeric protocol version, port in
  range, `platform` in the known set, name truncated to 64 chars, at most 32
  capabilities. The advertised port is taken from the SRV record, not TXT.
- `DiscoveryRoster` deduplicates by device id (a repeat advertisement refreshes
  silently), treats an address change as a replacement plus one event, expires
  entries that go stale (`STALE_AFTER_SECS`), and attributes removals per
  instance name so a device advertised twice is only lost when the last
  advertisement disappears.
- Discovered devices are held in memory only. The SQLite store records devices
  once their identity is known, so a passer-by cannot accumulate rows.
- Nothing is ever auto-paired from discovery, and nothing displays `Available`
  until a real TCP probe succeeds. `Connected` additionally requires pinned TLS,
  a verified identity signature and a live heartbeat (ADR 6, 7).
- Windows firewall state is checked at startup and surfaced to the user, because
  inbound mDNS being blocked looks identical to "no devices nearby".

## Consequences
A spoofed advertisement can at worst make a device appear in the nearby list
under an attacker's own claimed name — which pairing then refuses to promote to
trust, because the identity and pin must survive the PAKE transcript. Android
uses `NsdManager`, which requires `CHANGE_WIFI_MULTICAST_STATE` (plus a multicast
lock) and, depending on API level, nearby-device/location permission; those are
requested only while discovery is in use.

Known limitation: the Android emulator's NAT does not forward multicast, so
Android-side discovery cannot be verified without a physical device. The
unverifiable path must not be reported as working.
