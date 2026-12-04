# NEXORA — Two-Demo Implementation Packet

**Who this is for:** the **working/coding agent with access to your actual `D:/PES-capstone` repository**. The documents are built from its `NEXORA_DEMO_AUDIT_REPORT.md` dated 2026-12-03. They are phase-specific implementation instructions, **not** guesses about missing modules or a mandate to rebuild the stack.

## Final goal

**Demo A:** A realistic synthetic retail database is accessed through the MySQL honeypot, sampled, apparently destroyed in the connection-local deceptive world, replaced with a queryable ransom note, and reconstructed into useful evidence.

**Demo B:** A PostgreSQL client attempts server-side command execution using an **inert encoded fixture**. The Deception Engine never executes even a harmless script; it returns coherent simulated `COPY` output and remembers a fictional process so later queries get state-dependent responses. An incident report explains the attempted cryptomining-style host takeover and the fact that **no real process ran**.

The main result is a convincing defender dashboard/case view and a report with **what was observed, what was simulated and what is inferred**, not just SQL text on a Grafana panel.

## Agent workflow (send one phase at a time)

| Order | Instruction document | Output needed before next phase |
|---|---|---|
| 0 | `00_START_HERE_ARCHITECTURE_AND_RULES.md` | Source check / short change map |
| 1 | `01_RETAIL_DATA_AND_SCHEMA.md` | Working retail tables, stable base rows, Phase 1 report |
| 2 | `02_MYSQL_RANSOMWARE_DEMO.md` | Actual MySQL drop/note/isolation path, Phase 2 report |
| 3 | `03_EVIDENCE_AND_OBSERVABILITY.md` | Navigable incident-oriented view, MySQL evidence report, Phase 3 report |
| 4 | `04_POSTGRES_SIMULATED_HOST_TAKEOVER.md` | PG virtual state + real `COPY n` fake wire behavior, safety checks, Phase 4 report |
| 5 | `05_INTEGRATION_DEMO_RUNBOOK.md` | Both stories and their reports, final demo handoff |

## First message to the working agent

> Read `00_START_HERE_ARCHITECTURE_AND_RULES.md`, `01_RETAIL_DATA_AND_SCHEMA.md`, and the existing `NEXORA_DEMO_AUDIT_REPORT.md` in my repository. Inspect the current implementation to confirm the audit remains accurate. **Implement Phase 1 only**: replace the active HR test-data view with the coherent synthetic Brightcart retail data using the existing Deception Engine and schema/response pipeline, with deterministic identical starter rows on new ordinary connections. Preserve existing `fake_` principal persistence and native backend security restrictions. Show the exact files changed, supported SQL outputs, source/runtime verification, and `PHASE_1_IMPLEMENTATION_REPORT.md`. Do not implement ransomware DDL, PostgreSQL host simulation, dashboard redesign or other phases yet. Do not deploy publicly, wipe volumes or push changes.

Once Phase 1's actual output is reviewed, provide the agent `02_MYSQL_RANSOMWARE_DEMO.md`, and so on. Do not give it freedom to redesign the complete system without evidence.

## Important distinction

The static audit reports that ordinary connections already have fresh row overlays but connection-specific generated values, while `fake_` accounts have **deliberate cross-session persistence**. The new demo should make the ordinary initial rows deterministic, not wipe the `fake_` feature. The existing Evidence Store and operator API are authoritative for detailed cases; Grafana currently lacks a direct incident datasource, so the plan uses linked views and Evidence-backed operator incident details.

The scripts used to drive controlled test traffic run on the **client side**, but **no attacker-submitted stage or decoded script ever executes on the PostgreSQL server or Deception Engine**.
