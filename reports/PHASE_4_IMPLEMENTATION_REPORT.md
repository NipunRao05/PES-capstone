# Phase 4 · Reusable PostgreSQL virtual host

Phase 4 adds a fictional Linux environment to ordinary PostgreSQL connections. A client can inspect that environment and make bounded, session-local changes through the synthetic SQL path. The retail decoy and the operator investigation use the existing protocol, Redis and evidence infrastructure.

## Implementation and ownership

| Source | Responsibility |
| --- | --- |
| `deception_engine/schemas/brightcart_retail.yaml` | The `virtual_host` personality defines OS, kernel, CPU, memory, swap, disk, virtual users and groups, working directory, environment, baseline filesystem and processes, a fixed timestamp, and simulation limits. The hostname defaults to the same manifest’s organization hostname. |
| `deception_engine/virtual_host.py` | `arguments` and `options` parse a finite command grammar. `OPERATIONS` maps command families to shared handlers. `VirtualHost` resolves virtual paths, checks permissions, computes content and process views, and applies fictional changes. `OperationResult` carries output, error, exit status, evidence, and changes. `analyze` extracts indicators independently of simulation. |
| `deception_engine/postgres_host.py` and `api.py` | `statement` implements the scratch SQL adapter. `_decide_postgres_host` routes ordinary PostgreSQL requests, preserves bounded metadata integration and returns the engine’s structured result. Failed operations append zero rows. |
| `deception_engine/mutation_store.py` | `update_catalog` commits scratch output and the virtual overlay in one Redis WATCH/EXEC. The existing per-execution replay and session cleanup apply. |
| `pgproxy/internal/protocol/handler.go`, `internal/interceptor/interceptor.go`, `internal/publisher/publisher.go` | The proxy preserves raw SQL for interpretation by the engine, generates `CREATE TABLE`, `COPY n`, result rows or an error, and publishes structured findings and the verified command tag through the existing Redpanda topic. |
| `session_module/authoritative_state.py`, `evidence_store/main.py`, `evidence_store/console.py`, `scripts/security_dashboard.py` | The Session Module counts host requests and modeled results. Evidence Store retains the detailed correlated event. Grafana shows the response, fictional effects and selected event details in the existing investigation. |
| `demo/postgres_host_attempt.sql` | Exercises ordinary command forms and reconnects on the private validation listener. The engine has no dependency on this script. |

The previous implementation already had a safe native routing boundary, Redis scratch tables, synthetic COPY tags, and a working investigation. The final directive changed the host model and command coverage. The new engine derives output from a personality and shared resource records. The PostgreSQL adapter, native allowlist, filesystem-independent design, and evidence transport were retained.

### Resource and state model

File records contain normalized path, type, owner, group, Unix mode, fictional modification time, size, content descriptor, and simulation provenance. Baseline entries can be directories, known synthetic text or generated views. `/etc/hostname`, `/etc/os-release`, `/etc/passwd`, `/etc/group`, `/proc/cpuinfo` and `/proc/meminfo` derive their contents from the same facts used by the inspection commands. Path traversal checks virtual directory search permission. Listing, reading and creating require the corresponding virtual permissions. Opaque files have an unknown size and unavailable content.

Process records contain PID, parent PID, user, program name, argument metadata, working directory, fixed fictional start time, state, and provenance. `ps` and `pgrep` filter the same registry. The personality can permit an explicitly assumed process for the named, owner-readable opaque file. That policy records a process without inferring whether the unavailable bytes would be executable or what they would do.

The ordinary connection’s catalog is `mutation-catalog:<session_id>`. Scratch rows and the reserved `:pg_host` overlay commit atomically. The configured baseline is reconstructed from immutable data. The overlay is removed by the normal disconnect lifecycle, with the four-hour TTL as a backstop. A new connection has an independent key. Historical evidence lives separately. Reserved `fake_` principals continue through their existing persistence path and receive no host overlay.

## Implemented operation reference

Use one simple statement at a time. Create an unquoted one-column `TEXT` scratch table with `CREATE TABLE`, submit `COPY scratch FROM PROGRAM '…'`, then use `SELECT *`, a named-column `SELECT`, or `SELECT COUNT(*)` against the scratch table. Creation and COPY require autocommit. Successful operations append output lines and return the exact `COPY n` count. Rows accumulate until disconnect. Limits include 4,096 command characters, 24 arguments, 16 scratch tables, 128 lines per table, 16 overlay files, and 16 overlay processes with the checked-in personality. Paths support absolute and current-directory-relative forms with bounded names. Parent traversal, symlinks, and shell expansion are outside the supported grammar.

| Family | Accepted arguments and modeled behavior |
| --- | --- |
| `hostname`, `whoami`, `pwd`, `date`, `env`, `lscpu` | No arguments. Read the shared personality. `date` uses the configured timestamp and `env` lists the fictional environment. |
| `uname` | Default kernel name, or combined short flags `-a`, `-s`, `-n`, `-r`, `-v`, `-m`, `-o`. |
| `id`, `printenv` | `id` takes an optional configured user and one of `-u`, `-g`, `-un`, `-gn`, or no flags. `printenv` accepts zero or more fictional variable names. |
| `free`, `df` | Default KiB, `-m` for MiB, or `-h` for GiB. `df` accepts one optional existing virtual path. |
| `ls`, `stat` | `ls` accepts combined `-l`, `-a`, `-h`, `-d` and one optional path. `stat` accepts one path. Metadata, names and sizes come from the same file record. |
| `cat`, `head`, `tail` | Read one permitted file. `head` and `tail` optionally accept `-n N` before the path, up to the output limit. Default is 10 lines. Unknown bytes fail explicitly. |
| `ps`, `pgrep` | `ps` accepts no options, `-e`, `-f`, their combination or the `aux` shorthand for a simplified full listing. `pgrep` accepts one literal process name and optional `-x`, `-a` or `-l`. An absent match records modeled exit status `1` and returns `COPY 0`. |
| `touch` | Creates one empty synthetic file at a new path in an authorized virtual directory. Existing paths are rejected. |
| `curl`, `wget` | A bounded one-URL request with a separate explicit output path via `-o`/`--output` or `-O`/`--output-document`, with optional `curl -s`/`--silent` or `wget -q`/`--quiet`. The engine records an opaque file at a new authorized path. DNS, HTTP and remote effects remain unknown. Unsupported options still yield static indicators. |
| Direct virtual path | A zero-argument direct path to an owner-readable opaque file can produce one assumed process under the personality policy. There is no interpreter or child-process simulation. |

The engine recognizes one inline Base64 decode shape for static analysis, with a maximum encoded token length of 2,048 characters and at most 1,536 decoded bytes. Composed input is rejected while extracted indicators and any inline digest remain available. Unknown operations and unsupported composition return `0A000`, malformed arguments return `22023`, virtual permission or policy errors return `42501`, missing virtual resources return `58P01`, and size limits return `54000`. Redis errors return `58000`. An unavailable engine or invalid success receipt is rejected at the proxy’s native routing boundary. A lost storage acknowledgement can leave a fictional commit uncertain under the existing replay contract.

## Evidence and containment

The event envelope carries the connection, timestamps and query correlation. Observed SQL is retained through the existing SQL sanitization. Extracted indicators include type, value, provenance, source operation and query execution ID. URL indicators omit credentials, query strings and fragments. The retained indicator types include URL, domain, IP, port, destination, path, tool and option. Simulated effects and modeled exit status are distinct from the PostgreSQL response and its verified delivery. Unknown remote contents or program behavior are recorded as such. The Session Module counts the request and the modeled result separately, and Evidence Store retains the detailed event. No new metrics labels were added.

The simulator imports no execution or network clients. Its filesystem and process methods read and write only fictional records. The PostgreSQL positive allowlist still admits constant reads and basic transaction commands. Program-bearing SQL, privileged file functions, extension loading, and compound statements fall outside that grammar. The physical backend remains restricted even when the Python service is unavailable. No installer, downloader, or interpreter is invoked by a virtual command.

## Focused verification

Verified on 5 December 2026 on Windows Docker Desktop. Only the four affected service images were rebuilt and recreated. The physical databases and Grafana stayed up.

| Check | Actual result |
| --- | --- |
| Engine, SQL adapter, Redis catalog and configuration | 29 focused Python tests passed. They exercised an alternate hostname and CPU count, unfamiliar file and process names, coherent views, permissions, malformed input, unsupported syntax, configured resource limits, and fresh-overlay isolation. |
| Evidence and session processing | Two focused Evidence Store and console tests and one Session Module counter test passed. |
| Native routing and PostgreSQL wire | The focused Go protocol and publisher selection passed. The recording backend received zero rejected program-bearing statements. The selection included compound COPY, server-file functions, extension loading, an invalid engine success receipt, and engine HTTP 503. Successful scratch commands had the expected PostgreSQL completion tags without row messages. |
| Real `psql` | First connection returned 600 customers and the same hostname from `hostname`, `uname -n` and `/etc/hostname`. `ls` and `stat` agreed on the fictional file. The two rejected requests left the scratch count at seven. The second connection returned the same 600 customers and `COPY 0` for `/tmp`. The transcript is `.runtime/postgres-demo2-transcript.txt`. |
| Live Evidence Store and Grafana | All 17 primary and four fresh-connection query IDs matched the Grafana datasource frames. The submitted download URL, domain, port, destination and options survived sanitization as structured indicators with the same execution ID. The rejected inline Base64 request retained a digest, and the empty-file effect resolved to the recorded detail. |
| Session accounting and cleanup | The live Session Module reported 10 host requests, eight simulated results and two failed SQL responses for the primary connection. Redis reported zero surviving catalog keys for both demo connection IDs after disconnect. |
| Physical containment | All published ports were loopback-only. The physical PostgreSQL catalog contained zero demo scratch tables. The runtime role’s superuser, create-database, create-role, replication and bypass-RLS flags were false, as were its memberships in `pg_execute_server_program`, `pg_read_server_files` and `pg_write_server_files`. The sample file was absent from the actual engine container. |

Open the [primary investigation](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=c0d5e37e-7a97-4f43-92a9-4412e37820a4), the [simulated file event](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=c0d5e37e-7a97-4f43-92a9-4412e37820a4&var-event=8a790500cabd1dee07214ff2073234d72fc006d89c01a083af2e2689e5c44c62), or the [fresh-connection investigation](http://127.0.0.1:3000/d/investigation/session-investigation?var-session=3830ae4d-3ef2-4c53-a263-ee9e6e704813). Both sessions were marked `operator_validation`. The local stack remains running.

## Manual PostgreSQL exploration

Use the existing local stack and its PostgreSQL decoy password. To refresh the four affected services in a running stack, run these PowerShell commands from the repository root.

```powershell
$env:NEXORA_EXPOSURE_MODE = 'local'
py -3.11 scripts/honeypot.py compose build pgproxy deception-engine evidence-store session-module
py -3.11 scripts/honeypot.py compose up -d --no-deps --no-build --wait pgproxy deception-engine evidence-store session-module
```

Confirm `docker ps` shows the validation port published on `127.0.0.1`. Open `psql` without local startup scripts.

```powershell
$env:PGSSLMODE = 'disable'
psql -X -h 127.0.0.1 -p 15432 -U postgres -d brightcart_prod
```

Enter each SQL statement separately. Reuse a different scratch name if this connection already created `manual_probe`.

```sql
SELECT current_database();
SELECT COUNT(*) FROM customers;
CREATE TABLE manual_probe (line TEXT);
COPY manual_probe FROM PROGRAM 'hostname';
COPY manual_probe FROM PROGRAM 'uname -n';
COPY manual_probe FROM PROGRAM 'cat /etc/hostname';
COPY manual_probe FROM PROGRAM 'lscpu';
COPY manual_probe FROM PROGRAM 'head -n 3 /proc/cpuinfo';
COPY manual_probe FROM PROGRAM 'printenv HOME PWD';
COPY manual_probe FROM PROGRAM 'ls -al /tmp';
COPY manual_probe FROM PROGRAM 'touch /tmp/manual-check.txt';
COPY manual_probe FROM PROGRAM 'stat /tmp/manual-check.txt';
COPY manual_probe FROM PROGRAM 'ls -l /tmp';
COPY manual_probe FROM PROGRAM 'ps -ef';
COPY manual_probe FROM PROGRAM 'pgrep -a postgres';
SELECT * FROM manual_probe;
COPY manual_probe FROM PROGRAM 'curl --retry 1 -o /tmp/unavailable.txt https://example.invalid:8443/demo-artifact';
COPY manual_probe FROM PROGRAM 'stat /tmp/unavailable.txt';
```

Expect the hostname to agree in all three views and the two CPU views to share the model. The file should appear in both `stat` and `ls`. The download attempt should fail and `stat` should report the destination missing. Disconnect and use the same private `psql` command again.

```sql
CREATE TABLE manual_probe (line TEXT);
COPY manual_probe FROM PROGRAM 'ls /tmp';
SELECT COUNT(*) FROM manual_probe;
```

The fresh scratch count is zero. To run the repeatable scenario instead, add `-f demo/postgres_host_attempt.sql` to the private `psql` command. The script handles its two expected errors and reconnects. Sign in to [Grafana Session Explorer](http://127.0.0.1:3000/d/sessions), choose the PostgreSQL connections with origin **Operator Validation** from that run, and open their IDs. Compare **Recorded SQL** across both connections. Click a **Response** or **Observed Effects** entry to see the retained event details.

## Unsupported behavior and future extensions

Shell operators, interpreters, arbitrary programs, general command flags, physical file interfaces, opaque-content execution, shell state changes and public deployment remain outside this implementation. Broader Linux syntax and Ubuntu Docker Engine runtime remain unverified. There is no evidence here of external attacker behavior or deception effectiveness.

To extend a modeled operation, register its command in `OPERATIONS`, validate all arguments before applying effects, and use the existing virtual lookup, permissions and resource constructors. Use `OperationResult` for output and uncertainty and add a focused test against a modified personality or a new resource name. Additional generated resources can share the existing personality facts. Future investigation work can consume the structured indicators and outcome fields for severity or correlation without changing the simulator.
