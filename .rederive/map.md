# Decision map
repo: PES-capstone | built from: e836525 | date: 2026-11-18
root problem: We had research on honeypots; noticed not too much research on database specific honeypots. We built this to have a proper analysis of attacks on database honeypots and eventually have a dynamic honeypot and want to analyze if it can be any better than static ones.

Teaching notes: Current source supersedes older component README claims of transparent unrestricted forwarding. This is a bounded deterministic PostgreSQL/MySQL honeypot, not a complete database emulator. No application code, repository scripts or tests were executed while preparing this map. The skill history helper was inspected and replaced with read-only Git/file inspection. No existing graphify-out/graph.json was present; no graph was generated. The user's no-Git-mutation instruction overrides the skill's exclude-file step; only .rederive/ is written.

## D1. Let someone interact with a convincing database
- Problem: A visitor should be able to explore a database-like environment while the operator controls what they see.
- Given: A visitor with an ordinary database client and an operator who can run software.
- Constraints, in order:
  1. Existing PostgreSQL and MySQL clients speak their database's binary conversation, not an arbitrary web API -> breaks: a web page or JSON endpoint as the visitor interface.
  2. Some answers must be controlled, while a native engine can still provide tightly bounded ordinary behavior -> breaks: forwarding every byte without understanding requests.
  3. A decision service does not know whether the proxy actually delivered a result -> breaks: treating planned output as a confirmed client outcome.
- Decision: Protocol-aware interposition: a proxy owns the wire conversation and chooses synthetic output, native rejection or narrowly permitted native execution; an internal engine supplies semantic decisions.
- Options: A standalone full emulator gives maximum control but requires enormous protocol/SQL coverage; a real exposed database gives native fidelity but weak deception control; a protocol-aware intermediary combines native framing with a bounded synthetic surface and explicit routing complexity.
- Evidence: code only: pgproxy/cmd/proxy/main.go -> internal/connection -> internal/protocol/handler.go; mysqlproxy/cmd/proxy/main.go and internal/protocol/handler.go; deception_engine/api.py imports models, generator, schema_loader and principal_runtime. BASELINE_CONTRACT.md defines authority boundaries but some historical native SQL allowances are superseded by current source.

## D2. Keep the imitation from granting real power
- Problem: A visitor may attempt destructive or administrative database operations, including through unusual protocol commands.
- Given: A protocol-aware entry point and a controlled native database behind it.
- Constraints, in order:
  1. The displayed identity may look privileged -> breaks: forwarding the visitor-selected identity and authentication proof to the native server.
  2. Unknown SQL, engine timeouts and decision errors can occur -> breaks: unrestricted native fallback or a dangerous-keyword blacklist.
  3. Prepared statements and protocol control commands can bypass text-query classification -> breaks: protecting only one text-query hook.
- Decision: Privilege separation with positive authorization: independently authenticate the displayed identity and a fixed least-privileged runtime backend identity; permit only a whole-statement safe native subset and reject unsupported protocol paths locally.
- Options: Native superuser plus SQL blacklist is easy but permits bypasses; a fixed low-privilege account alone narrows damage but still leaves unnecessary native surface; separate identities plus positive SQL/protocol authorization adds implementation work and reduces fidelity while bounding execution.
- Evidence: code only: pgproxy/internal/protocol/backend_auth.go, native_policy.go and handler.go; mysqlproxy/internal/protocol/backend_auth.go and handler.go; BACKEND_PRIVILEGE_CONTAINMENT.md. Current native PostgreSQL grammar permits constants and basic transaction commands, not historical arbitrary DDL/CRUD.

## D3. Make repeated exploration tell the same story
- Problem: The same visitor revisits rows, counts, related tables and dates, and expects the answers to agree.
- Given: Synthetic responses can be produced for a limited schema.
- Constraints, in order:
  1. Independent random generation changes a row between reads -> breaks: producing fresh unrelated random values on every request.
  2. Full data materialization for every session is expensive -> breaks: copying an entire physical database per connection.
  3. Foreign keys, counts, persona values and time must agree -> breaks: independent per-column random values and wall-clock date generation.
- Decision: Deterministic generation from stable identity and schema inputs: seeded local generation reproduces a bounded relational world, with fixed time/persona/count contracts and shared references.
- Options: Fresh randomness is cheap but inconsistent; full stored datasets simplify reads but cost space and isolation work; deterministic generation reduces storage but requires stable seeds, generator versions and relational rules.
- Evidence: code only: deception_engine/generator.py (session_seed, fixed time anchor, local seeded Faker), schema_loader.py, base_world.py, persona.py and schemas/hr.yaml; BASE_WORLD_HR_V1.md.

## D4. Let a returning account recover its own world
- Problem: A visitor creates an account and reconnects later; its login and previously committed changes must still work.
- Given: Deterministic session worlds, connection IDs and synthetic row mutation support.
- Constraints, in order:
  1. A new connection has a new session ID -> breaks: making all durable identity and row history depend on the socket session.
  2. Created accounts must never become real database users -> breaks: issuing physical CREATE USER as the persistence mechanism.
  3. Two connections may update the same identity and the account can be disabled -> breaks: independent process-local account dictionaries and overwriting whole stale records.
- Decision: Durable virtual principals: protocol-scoped authenticated identities own committed state in Redis; fresh session bindings restore that state, and serialized updates preserve revisions and disable tombstones.
- Options: Session-only identity is simple but loses reconnect continuity; physical accounts offer native authentication but grant an unwanted backend foothold; virtual accounts require proof handling and lifecycle code but keep authentication/state synthetic.
- Evidence: commit 2c95ba9 "feat: disconnect MITRE and add virtual auth with persistent deceptive principals", inspected principal_registry.py addition; current deception_engine/principal_registry.py and principal_runtime.py; both proxies' principal_auth.go and principal.go. Stable HMAC inputs and retained storage are continuity requirements; protocols remain separate identities.

## D5. A successful change must have a precise lifetime
- Problem: A visitor edits rows inside a transaction, then commits, rolls back, disconnects or encounters an error while another connection changes the same account.
- Given: A durable virtual account and per-session mutable row overlays.
- Constraints, in order:
  1. Uncommitted edits must not become durable on disconnect -> breaks: writing every edit directly into committed account state.
  2. Concurrent sessions can start from the same revision -> breaks: last-writer-wins commit of whole account snapshots.
  3. A PostgreSQL transaction can fail and COMMIT can result in ROLLBACK -> breaks: deciding commit success from the submitted SQL alone.
  4. A missing working key may mean expiry rather than an empty edit set -> breaks: promoting whatever partial working data remains.
- Decision: Transaction state machine with isolated working overlays and optimistic revision checks: commit promotes only a valid complete working state against the expected revision; rollback/disconnect discard it and restore committed state; protocol completion determines native finalization.
- Options: Immediate durable writes are simple but cannot roll back; one long global lock avoids conflicts but blocks other sessions; working copies plus revision validation permit concurrency but must reject stale commits and reconcile errors explicitly.
- Evidence: code only: deception_engine/principal_state.py, principal_runtime.py, mutation_store.py and principal_registry.py; pgproxy/internal/protocol/handler.go; PRINCIPAL_TRANSACTION_LIFECYCLE.md and POSTGRES_SYNTHETIC_ERROR_STATE.md. This is bounded synthetic SQL semantics, not full native transaction emulation.

## D6. Preserve facts the visitor has already learned
- Problem: Later responses must not contradict stable facts already revealed to a returning identity.
- Given: Durable account state, synthetic responses and metadata that may evolve.
- Constraints, in order:
  1. Preparing a response is not evidence that it was sent -> breaks: recording observations at selection time.
  2. Later updates must not erase an earlier exposed fact -> breaks: a last-writer-wins observed-fact map.
  3. Facts must remain bounded and concurrent updates must preserve each other -> breaks: an unlimited raw-response log or stale whole-record merges.
- Decision: Monotonic commitments: after a successful proxy response write, a trusted receipt appends canonical bounded facts with first provenance; repeated equal facts converge and conflicting values preserve the original.
- Options: Regenerating without observation tracking is cheap but cannot detect contradictions; logging every result is expensive and includes unnecessary sensitive data; a bounded canonical fact ledger supports precise limited checks but does not archive a complete row world.
- Evidence: code only: deception_engine/world_commitments.py; principal_runtime.py observe and observation_candidates; both proxies' protocol/world_commitment paths; WORLD_COMMITMENT_MODEL.md. Current integration covers selected managed relation-existence facts only, not automatic response repair or full observation coverage.

## D7. Separate the intended action from the observed result
- Problem: The operator needs an auditable account of what was selected, what was actually applied and what happened afterward, without slowing every visitor request on analytics.
- Given: A synchronous query path and several asynchronous services that can fail independently.
- Constraints, in order:
  1. A selected action may not produce a successful delivered result -> breaks: a single success record created when the decision is chosen.
  2. Evidence service downtime must not require re-executing visitor actions -> breaks: best-effort fire-and-forget delivery or retrying semantic work to reconstruct missing evidence.
  3. Duplicate delivery, bounded capacity and retention exist -> breaks: counting every event as unique or silently dropping old live evidence to admit new records.
  4. Local engineering traffic is not external research traffic -> breaks: pooling all observed requests into an effectiveness claim.
- Decision: Correlated event records with a durable outbox and append-only journal: proxy IDs link decision/application/outcome records, bounded Redis delivery retries preserve immutable trace pairs, and journal admission precedes projection updates and broker offset acknowledgement; listener-owned origins label engineering traffic.
- Options: Synchronous central logging simplifies immediate visibility but couples availability; best-effort async logging is fast but loses evidence silently; durable queued delivery and immutable ingestion tolerate repeats/outages within explicit bounds but require diagnostics and do not guarantee global completeness.
- Evidence: commit 3fdba02 "feat: add deterministic strategy tracing, outcomes, and evidence indexing", inspected file stats; current deception_engine/live_trace.py, trace_outbox.py; evidence_store/main.py (journal admission and manual commit ordering), research_journal.py and strategy_traces.py; both proxies' query_correlation.go and research_context.go; EVIDENCE_DURABILITY_AND_EXPORT.md. No atomic transaction spans query side effects and all evidence records.

## D8. Prevent a repeated request from applying the action twice
- Problem: The same accepted request can arrive twice, reach another process or be repeated after a worker restart.
- Given: Visitor actions have side effects, correlated request IDs and shared Redis, while delivery timeouts reveal little about completion.
- Constraints, in order:
  1. Two processes can receive the same request simultaneously -> breaks: a process-local response cache or GET-then-SET owner election.
  2. Reusing one ID with different contents must not replay unrelated work -> breaks: deduplication by ID alone without a request comparison.
  3. A worker may die after side effects but before recording completion -> breaks: automatically taking over and rerunning an expired lease.
  4. Retention ends -> breaks: admitting an old original request as new merely because its record disappeared.
- Decision: Shared idempotency state machine with atomic ownership and response replay: Redis atomically claims a fresh ID plus digest, completion uses an owner token, matching duplicates replay or wait boundedly, ambiguous executions refuse takeover, and original request time bounds admission.
- Options: Local caching cannot coordinate replicas/restarts; expiring leases with rerun improve availability but can repeat side effects; conservative shared claims/replay avoid intentional duplicate execution while ambiguous states sacrifice availability. A single transaction covering every side effect would offer stronger semantics but does not exist here.
- Evidence: code only for current authority: deception_engine/query_idempotency.py and query_replay.py; principal_runtime.py outer guard and wrapper; DISTRIBUTED_QUERY_IDEMPOTENCY.md. The earlier cache-shaped implementation in commit 3fdba02 is not current authority. No transactional exactly-once claim; 600-second horizon and bounded wait/capacity are part of the contract.
