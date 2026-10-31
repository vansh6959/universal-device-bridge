# 1. Record architecture decisions

Date: 2026-11-01
Status: accepted

## Context
UDB spans Rust (desktop), Kotlin (Android) and a shared wire protocol. Decisions
must be durable and reviewable across platforms and future sessions.

## Decision
Keep Architecture Decision Records in `docs/adr/`, one file per decision, in
MADR-lite form (context / decision / consequences). Number them sequentially.

## Consequences
Cheap, local, version-controlled rationale. Contributors are expected to read
the ADR index before changing protocol, crypto or storage.
