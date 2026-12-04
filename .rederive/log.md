# Learning log

## D3. Make repeated exploration tell the same story
struggled with: Initially described suppressing a response after deletion; clarified that queries still return normal results with deleted rows absent.
found on their own: Generate a stable base from seed and schema; keep session-specific changes in Redis; apply changes before evaluating row queries and counts.
did well: Made COUNT operate on the same visible rows as retrieval, rather than special-casing individual SQL responses.
did ok: Stable identity across reconnects needed a further prompt; full query and relational semantics remain unexplored.

## D4. Let a returning account recover its own world
struggled with: Initially proposed behavior-vector similarity for reconnect continuity; credential-based continuity became clear after a created-account scenario.
found on their own: Track simulated created accounts separately in the deception engine and recover their prior world when they log in again.
did well: Kept created accounts synthetic and associated returning sessions with persistent changes.
did ok: Initially equated an account with one person and suggested replaying past actions; refined toward account continuity and restoring saved state.

## D5. A successful change must have a precise lifetime
struggled with: Concurrent saves and transaction visibility were unfamiliar. Comparing whole-account locks, version checks and merging helped; an idle-transaction constraint led to version checks. Initially proposed locking reads; a check-then-save race led to an atomic conditional save. Needed options to choose a private transaction workspace.
found on their own: Suggested transaction locks and commit/rollback as relevant database mechanisms; identified rollback on version conflict and on disconnect after guided scenarios.
did well: Connected stale-version rejection with preventing lost updates, and kept uncommitted changes separate from durable account state.
did ok: Selected optimistic concurrency, atomic compare-and-set and private working copies with scaffolding; still needs practice deriving these mechanisms without options. Failure inside a transaction, incomplete working-state expiry and protocol-specific error transitions remain unexplored.

## D6. Preserve facts the visitor has already learned
struggled with: Needed options to choose successful proxy write as the exposure boundary. Initially proposed branching a shared account on conflicting reports; guided toward preserving the original commitment and flagging contradiction. Needed scaffolding to distinguish pre-send prevention from post-send recording.
found on their own: Proposed freezing already-observed parts of the world while adapting unseen parts. Derived that an observed total of 847 constrains later visible row count, and that an observed Finance count of 20 constrains exactly that department subset.
did well: Extended consistency reasoning from individual values to aggregate constraints.
did ok: Chose pre-send validation with help; rollback cannot retract responses already sent, and a successful write is not proof of client reading. Practical bounded commitment coverage still needs distinguishing from the proposed full design.
Teaching scope: Aggregate commitments and universal pre-send enforcement discussed as proposed design requirements, not claims about implemented capabilities. Map evidence limits current integration to selected managed relation-existence facts and no automatic response repair.
