"""Bounded, read-only projections for the private Grafana console."""
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from hmac import compare_digest
from threading import Lock
from time import monotonic
from urllib.parse import urlencode

from fastapi import HTTPException, Query, Request

SCAN_LIMIT = 200
READ_BATCH = 8
CATEGORIES = ("Data Reads", "Metadata Discovery", "Data Modifications", "Schema Changes", "Other / Unknown")
ORIGINS = {"operator_validation": "Operator Validation", "research_external": "Ordinary Listener", "unknown": "Unknown"}
EFFECTS = {
    "relation_created": "Recorded simulated relation creation",
    "relation_dropped": "Recorded simulated relation deletion",
    "row_inserted": "Recorded synthetic row insertion",
}
HOST_EFFECTS = {"synthetic_file_created": "Simulated empty file created", "opaque_file_recorded": "Simulated opaque file record",
                "assumed_process_recorded": "Assumed fictional process record"}


def outcome(query):
    response = query.get("response") or {}
    if not response.get("outcome_verified"):
        return "Unavailable"
    if response.get("success"):
        return "Successful"
    return "Rejected" if response.get("authority") == "policy" else "Error"


def timestamp(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return int((parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp() * 1000)
    except (ValueError, OverflowError):
        return None


def operation(query):
    sql = (query.get("query_normalized") or query.get("query_raw") or "").strip()
    verb = re.match(r"[A-Za-z]+\b", sql)
    verb = verb[0].upper() if verb else "Unknown"
    if verb in {"SHOW", "DESC", "DESCRIBE"} or (verb == "SELECT" and re.search(
        r"\bfrom\s+(?:information_schema|pg_catalog)\s*\.", sql, re.I
    )):
        return verb, CATEGORIES[1]
    for i, verbs in ((0, {"SELECT"}), (2, {"INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE"}),
                     (3, {"CREATE", "DROP", "ALTER", "TRUNCATE", "RENAME"})):
        if verb in verbs:
            return verb, CATEGORIES[i]
    return verb, CATEGORIES[4]


def target(query):
    response = query.get("response") or {}
    return (response.get("touched_relation") or (response.get("host_operation") or {}).get("resource")
            or query.get("asset_id") or None)


def effect(query):
    response = query.get("response") or {}
    value = response.get("simulated_effect")
    if outcome(query) == "Successful" and response.get("authority") == "deception" and value:
        return EFFECTS.get(value, "Recorded simulated effect · " + value)
    host = response.get("host_operation") or {}
    return HOST_EFFECTS.get(host.get("effect")) if host.get("status") == "simulated" else None


def sql_row(query):
    response = query.get("response") or {}
    result = outcome(query)
    wire = response.get("client_visible_result")
    authority = (response.get("authority") or "").title()
    display = result
    if result == "Rejected":
        display = "Rejected · Policy"
    elif result == "Error":
        codes = list(dict.fromkeys(x.removeprefix("mysql_") for x in (
            response.get("error_code"), response.get("sqlstate")) if x))
        if codes:
            display += " · " + " / ".join(codes)
    elif result == "Successful":
        if response.get("command_tag"):
            display = response["command_tag"]
        elif wire in {"result_set", "ok"}:
            display = "Result set" if wire == "result_set" else "OK"
            value = response.get("result_rows_sent" if wire == "result_set" else "rows_affected")
            if type(value) is int:
                display += f" · {value} {'row' if value == 1 else 'rows'} " + ("sent" if wire == "result_set" else "affected")
        elif authority:
            display += " · " + authority
    verb, category = operation(query)
    host = response.get("host_operation") or {}
    if host:
        display += f" · {host['status'].capitalize()} {host.get('operation', 'COPY attempt').replace('_', ' ')}"
        if host.get("outcome") not in (None, "supported", "unsupported"):
            display += f" · {host['outcome'].replace('_', ' ')}"
    return dict(time=timestamp(query.get("timestamp")), operation=verb, category=category,
                target=target(query), sql=query.get("query_raw") or query.get("query_normalized"),
                outcome=result, response=display, event=query.get("event_id"))


def summarize(record):
    events = record["connection_events"]
    auth = [e["auth_success"] for e in events if e.get("event_type") == "auth"
            and type(e.get("auth_success")) is bool]
    starts = [e for e in events if e.get("event_type") == "session_start"]
    ends = [e for e in events if e.get("event_type") == "session_end"]
    queries = record["queries"]
    counts = Counter(outcome(q) for q in queries)
    categories = Counter(operation(q)[1] for q in queries)
    activity = " · ".join(f"{n} {label}" for key, label in zip(CATEGORIES, (
        "reads", "discovery", "writes", "schema", "other")) if (n := categories[key]))
    origin = record.get("traffic_origin") or "unknown"
    return dict(session=record["session_id"], start=timestamp(starts[0].get("timestamp")) if starts else None,
                first_seen=timestamp(record.get("first_seen")),
                end=timestamp(ends[-1].get("timestamp")) if ends else None,
                last_seen=timestamp(record.get("last_seen")),
                last_sql=max((t for q in queries if (t := timestamp(q.get("timestamp"))) is not None), default=None),
                close_reason=ends[-1].get("close_reason") or None if ends else None,
                protocol=record.get("protocol"), username=record.get("user_attempted"),
                database=record.get("database_attempted"), source=record.get("source_ip_hash") or None,
                origin=origin, origin_label=ORIGINS.get(origin, "Unknown"),
                principal=record.get("deceptive_principal_id"),
                authentication=("Authenticated" if auth[-1] else "Failed") if auth else "Unknown",
                logins_ok=auth.count(True), logins_failed=auth.count(False), queries=len(queries),
                successful=counts["Successful"], rejected=counts["Rejected"],
                errors=counts["Error"], unavailable=counts["Unavailable"],
                activity=activity or "No retained SQL",
                coverage="Projection may be capped" if len(queries) >= 500 or len(events) >= 100 else "Retained projection")


def activity_window(records, start, end, truncated):
    totals = dict(sessions=0, queries=0, logins_failed=0, successful=0, errors=0, rejected=0, unavailable=0)
    categories, reads, writes = Counter(), Counter(), Counter()
    observations = []
    unknown_targets = 0
    capped = False

    def in_window(event):
        time = timestamp(event.get("timestamp"))
        return time is not None and start <= time <= end

    for record in records:
        sid = record["session_id"]
        capped |= len(record["queries"]) >= 500 or len(record["connection_events"]) >= 100
        queries = [q for q in record["queries"] if in_window(q)]
        lifecycle = [e for e in record["connection_events"] if in_window(e)]
        totals["sessions"] += bool(queries or lifecycle)
        totals["queries"] += len(queries)
        for q in queries:
            result = outcome(q)
            totals[{"Successful": "successful", "Error": "errors", "Rejected": "rejected", "Unavailable": "unavailable"}[result]] += 1
            _, category = operation(q)
            categories[category] += 1
            resource = target(q)
            if category in {CATEGORIES[0], CATEGORIES[2]}:
                if not resource:
                    unknown_targets += 1
                else:
                    (reads if category == CATEGORIES[0] else writes)[resource] += 1
            label = effect(q) or ("Policy rejection" if result == "Rejected" else
                                  "Verified trap interaction" if result == "Successful" and q.get("is_trap") else None)
            if label:
                observations.append(dict(time=timestamp(q["timestamp"]), observation=label, target=resource,
                                         outcome=result, session=sid, event=q.get("event_id")))
        for event in lifecycle:
            if event.get("event_type") == "auth" and event.get("auth_success") is False:
                totals["logins_failed"] += 1
                observations.append(dict(time=timestamp(event["timestamp"]), observation="Authentication failure",
                                         target=event.get("user_attempted"), outcome="Failed", session=sid,
                                         event=event.get("event_id")))
    scope = ("Scan limit reached. Counts are a lower bound." if truncated else
             "Counts cover available retained projections in this event-time window.")
    if capped:
        scope += " One or more session projections reached their retention cap."
    scope += f" {unknown_targets} read or modification events lack a recorded object."
    ranking = sorted(reads.keys() | writes.keys(), key=lambda name: (-(reads[name] + writes[name]), name))
    return dict(totals=totals, scope=scope,
                composition=[dict(category=key, count=categories[key]) for key in CATEGORIES],
                objects=[dict(target=key, reads=reads[key], writes=writes[key]) for key in ranking[:10]],
                observations=sorted(observations, key=lambda row: (row["time"], row["event"] or ""), reverse=True)[:12])


def projections(repo, ids, *, include_queries=True):
    """Read just the summary and two event collections in bounded batches."""
    records = {}
    for offset in range(0, len(ids), READ_BATCH):
        batch = ids[offset:offset + READ_BATCH]
        with repo.client.pipeline(transaction=False) as pipe:
            for sid in batch:
                pipe.hgetall(repo._record_key(sid))
                if include_queries:
                    pipe.lrange(repo._child_key(sid, "queries"), 0, -1)
                pipe.lrange(repo._child_key(sid, "session_events"), 0, -1)
            results = pipe.execute()
        for i, sid in enumerate(batch):
            stride = 3 if include_queries else 2
            header, *query_values, events = results[i * stride:(i + 1) * stride]
            if not header:
                continue
            record = dict(header, session_id=sid)
            for key, values in (("queries", query_values[0] if query_values else []), ("connection_events", events)):
                rows = []
                for value in values:
                    try:
                        row = json.loads(value)
                    except (ValueError, TypeError):
                        continue
                    if isinstance(row, dict):
                        rows.append(row)
                record[key] = sorted(rows, key=lambda row: (timestamp(row.get("timestamp")) or 0, row.get("event_id") or ""))
            records[sid] = record
    return records


def related_rows(record, candidates):
    sid = record["session_id"]
    principal = record.get("deceptive_principal_id")
    links = {}
    for candidate in (record, *candidates):
        for event in candidate["connection_events"]:
            if event.get("event_type") != "session_link" or event.get("relationship") != "credential_persistence":
                continue
            parent, child = event.get("parent_session_id"), event.get("child_session_id")
            other = child if parent == sid else parent if child == sid else None
            if other and other != sid:
                links[other] = dict(session=other, relationship="Verified credential return" if parent == sid else "Verified credential creator",
                                    reference=event.get("event_id"), reason=event.get("reason"), time=timestamp(event.get("timestamp")))
    for candidate in candidates:
        other = candidate["session_id"]
        if other == sid or other in links:
            continue
        if principal and principal == candidate.get("deceptive_principal_id"):
            links[other] = dict(session=other, relationship="Same verified credential",
                                reference=principal, time=timestamp(candidate.get("first_seen")))
        elif record.get("source_ip_hash") and record["source_ip_hash"] == candidate.get("source_ip_hash"):
            links[other] = dict(session=other, relationship="Shared observed source",
                                reference=record["source_ip_hash"], time=timestamp(candidate.get("first_seen")))
    priority = {"Verified credential creator": 0, "Verified credential return": 0, "Same verified credential": 1}
    return sorted(links.values(), key=lambda row: (priority.get(row["relationship"], 2), -(row["time"] or 0), row["session"]))[:20]


def install(app, runtime):
    overview_cache = {}
    overview_lock = Lock()

    @app.get("/console/{view}")
    def read(view: str, request: Request, session: str = Query("", max_length=128),
             event: str = Query("", max_length=256), start: int = Query(0, ge=0),
             end: int = Query(4102444800000, ge=0), cursor: int = Query(0, ge=0, le=100000),
             protocol: str = Query("", max_length=20), origin: str = Query("", max_length=32),
             account: str = Query("", max_length=256), authentication: str = Query("", max_length=20),
             source: str = Query("", max_length=128), category: str = Query("", max_length=64),
             principal: str = Query("", max_length=128), page_size: int = Query(25, ge=1, le=25)):
        token = os.getenv("GRAFANA_EVIDENCE_READ_TOKEN", "")
        if not token or not compare_digest(request.headers.get("X-Evidence-Read", "").encode(), token.encode()):
            raise HTTPException(403, "Operator access required")
        if start > end:
            raise HTTPException(422, "Invalid time window")
        repo = runtime().repository
        from main import SESSION_INDEX

        if view in {"summary", "timeline", "sql", "linked", "lifecycle", "effects", "event", "session-composition"}:
            record = projections(repo, [session]).get(session) if session else None
            if not record:
                return []
            queries, events = record["queries"], record["connection_events"]
            if view == "summary":
                return [summarize(record)]
            if view == "linked":
                ids = repo.client.zrevrange(SESSION_INDEX, 0, SCAN_LIMIT - 1)
                return related_rows(record, list(projections(repo, ids, include_queries=False).values()))
            if view == "sql":
                return [sql_row(q) for q in queries]
            if view == "session-composition":
                counts = Counter(operation(q)[1] for q in queries)
                return [dict(category=name, count=counts[name]) for name in CATEGORIES] if queries else []
            if view == "lifecycle":
                labels = {"session_start": "Connection started", "session_end": "Connection ended"}
                rows = []
                for item in events:
                    kind = item.get("event_type")
                    label = labels.get(kind)
                    if kind == "auth":
                        label = {True: "Authentication succeeded", False: "Authentication failed"}.get(item.get("auth_success"), "Authentication result unavailable")
                    if label:
                        rows.append(dict(time=timestamp(item.get("timestamp")), stage=label,
                                         detail=item.get("close_reason") or item.get("user_attempted"), event=item.get("event_id")))
                if queries:
                    rows.append(dict(time=timestamp(queries[0].get("timestamp")), stage="First retained SQL",
                                     event=queries[0].get("event_id")))
                return sorted(rows, key=lambda row: (row["time"] or 0, row["event"] or ""))
            if view == "effects":
                return [dict(time=timestamp(q.get("timestamp")), target=target(q), action=operation(q)[0],
                             effect=label, event=q.get("event_id"),
                             pre_drop=q["response"].get("pre_drop_logical_row_count"),
                             affected=q["response"].get("rows_affected"))
                        for q in queries if (label := effect(q))]
            if view == "event":
                selected = next((item for item in (*queries, *events) if item.get("event_id") == event), None)
                if not selected:
                    return []
                return [dict(event=event, session=session, timestamp=selected.get("timestamp"),
                             details=json.dumps(selected, ensure_ascii=False, sort_keys=True))]
            return [dict(time=q.get("timestamp"), sql=q.get("query_raw") or q.get("query_normalized"),
                         result=outcome(q), event=q.get("event_id"), database=q.get("database"), asset=q.get("asset_id"),
                         details=json.dumps(q, ensure_ascii=False, sort_keys=True),
                         wire_result=q["response"].get("client_visible_result"), **{
                             field: q["response"].get(field) for field in ("authority", "simulated_effect",
                                 "rows_affected", "result_rows_sent", "pre_drop_logical_row_count",
                                 "fixture_contact", "command_tag", "host_operation")
                         }, relation=target(q), error=q["response"].get("error_code") or q["response"].get("sqlstate"))
                    for q in queries]

        if view in {"totals", "coverage", "composition", "objects", "observations", "significant"}:
            key = (start, end)
            with overview_lock:
                item = overview_cache.get(key)
                if item and monotonic() - item[0] < 15:
                    data = item[1]
                else:
                    # A session can have a qualifying event and continue after the selected end.
                    ids = repo.client.zrevrangebyscore(SESSION_INDEX, "+inf", start / 1000, start=0, num=SCAN_LIMIT + 1)
                    candidates = ids[:SCAN_LIMIT]
                    records = (record for offset in range(0, len(candidates), READ_BATCH)
                               for record in projections(repo, candidates[offset:offset + READ_BATCH]).values())
                    data = activity_window(records, start, end, len(ids) > SCAN_LIMIT)
                    if len(overview_cache) >= 16:
                        overview_cache.pop(next(iter(overview_cache)))
                    overview_cache[key] = (monotonic(), data)
            if view == "totals":
                return [data["totals"]]
            if view == "coverage":
                return [{"scope": data["scope"]}]
            return data["observations" if view == "significant" else view]

        if view not in {"sessions", "search", "search-page"}:
            raise HTTPException(404, "Unknown view")
        ids = ([session] if session else repo.client.zrevrangebyscore(
            SESSION_INDEX, end / 1000, start / 1000, start=cursor, num=SCAN_LIMIT + 1))
        rows = []
        examined = 0
        records = {}
        for sid in ids[:SCAN_LIMIT]:
            if examined % READ_BATCH == 0:
                records = projections(repo, ids[examined:min(examined + READ_BATCH, SCAN_LIMIT)])
            examined += 1
            if sid not in records:
                continue
            record = records[sid]
            row = summarize(record)
            filters = ((protocol, "protocol"), (origin, "origin"), (account, "username"),
                       (authentication, "authentication"), (source, "source"), (principal, "principal"))
            if not session and (any(value and (value != "*" or field not in {"protocol", "origin", "authentication"})
                                    and value != row[field] for value, field in filters)
                                or category not in ("", "*") and not any(operation(q)[1] == category for q in record["queries"])):
                continue
            rows.append(row)
            if len(rows) == page_size:
                break
        if view == "search-page":
            more = examined < len(ids)
            next_cursor = cursor + examined
            params = {f"var-{name}": value for name, value in (
                ("protocol", protocol), ("origin", origin), ("account", account), ("authentication", authentication),
                ("source", source), ("principal", principal), ("category", category)) if value}
            params.update({"from": start, "to": end})
            next_url = "/d/sessions?" + urlencode({**params, "var-cursor": next_cursor}) if more and next_cursor <= 100000 else None
            first_url = "/d/sessions?" + urlencode(params)
            return [dict(scope=("Exact session lookup ignores the search window and filters." if session else
                                f"{len(rows)} matching sessions on this page. Searched {examined} index entries."
                                + (" More index entries are available." if next_url else
                                   " Search cursor limit reached." if more else " End of this search.")),
                         next_page=next_url, first_page=first_url if cursor else None)]
        return rows
