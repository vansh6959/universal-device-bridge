# 4. SQLite as the only persistence

Date: 2026-11-01
Status: accepted

## Context
Both platforms need durable local state: paired devices, transfer history,
clipboard history, permission grants.

## Decision
Use SQLite on both platforms (rusqlite bundled on desktop, framework SQLite /
Room on Android). Migrations are numbered SQL applied in a `schema_version`
table. No ORM, no cloud store.

## Consequences
Same engine on both sides, offline-first, transactional. Schema parity is a
manual discipline; the devices/transfers tables are kept identical in shape.
