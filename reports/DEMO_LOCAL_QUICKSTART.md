# Nexora local MySQL quickstart

Use this read-only walkthrough from the repository root after the original stable principal key has been restored privately and `config-check` passes. The current local launcher stops at the missing key. [Phase status and verification](PHASE_2_IMPLEMENTATION_REPORT.md)

## Start locally

```powershell
$env:NEXORA_EXPOSURE_MODE = 'local'; py -3.11 -B scripts/honeypot.py compose up -d --build
```

## Connect through the private validation listener

With a MySQL client installed, open a separate PowerShell tab and use the existing local decoy password when prompted.

```powershell
mysql.exe --protocol=TCP --host=127.0.0.1 --port=13306 --user=proxyuser --database=brightcart_prod --password
```

Paste the statements in [DEMO_MYSQL_READ_ONLY.sql](DEMO_MYSQL_READ_ONLY.sql) into the same client session. They check the visible database, the seven-table catalog, column definitions, per-table counts and a sample of fictional customer records. The fixture target is 8,915 rows. Repeat the bounded select in a fresh session to check deterministic results.

## Review the results

- [Nexora MySQL Demo in Grafana](http://127.0.0.1:3000/d/nexora-demo). Check the three health indicators and the verified response-rate chart. That chart can include traffic from multiple sessions.
- [Retained session evidence](http://127.0.0.1:8011/operator/sessions). Select the MySQL `operator_validation` session that matches the test time. Use its event IDs, sanitized SQL, outcomes and response sources to explain what Nexora observed. Evidence is ingested asynchronously.

## Stop locally

```powershell
$env:NEXORA_EXPOSURE_MODE = 'local'; py -3.11 -B scripts/honeypot.py compose stop
```
