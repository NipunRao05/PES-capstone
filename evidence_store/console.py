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
SQL_TOKEN = re.compile(
    r"""(?P<skip>\s+|--[^\n]*|/\*.*?\*/)|(?P<literal>'(?:''|\\.|[^'\\])*'|(?P<dollar>\$(?:[A-Za-z_]\w*)?\$).*?(?P=dollar))|"""
    r"""(?P<quoted>"(?:""|[^"])*"|`(?:``|[^`])*`)|(?P<word>[A-Za-z_][\w$]*)|(?P<other>.)""",
    re.S,
)
METADATA_FUNCTIONS = {"VERSION", "CURRENT_DATABASE", "CURRENT_SCHEMA", "DATABASE",
                      "CURRENT_USER", "USER", "SESSION_USER"}
GAPS = ("Unclassified SQL", "Unsupported virtual behavior", "SQL error", "Policy rejection", "Response unavailable")


def outcome(query):
    response = query.get("response") or {}
    if not response.get("outcome_verified"):
        return "Unavailable"
    if response.get("success"):
        return "Successful"
    return "Rejected" if response.get("authority") == "policy" else "Error"


def timestamp(value):
    parsed = event_datetime(value)
    return int(parsed.timestamp() * 1000) if parsed is not None else None


def event_datetime(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


def sql_structure(query):
    """Extract explicit relation references from retained SQL, without resolving aliases or executing SQL."""
    sql = query.get("query_raw") or query.get("query_normalized") or ""
    mysql = query.get("protocol") == "mysql"
    tokens = [(match.lastgroup, match[0]) for match in SQL_TOKEN.finditer(sql) if match.lastgroup != "skip"]
    while tokens and tokens[-1] == ("other", ";"):
        tokens.pop()
    if ("other", ";") in tokens:
        return "Unknown", CATEGORIES[4], "Unclassified SQL", ()
    words = [value.upper() if kind == "word" else value if kind == "other" else ""
             for kind, value in tokens]
    verb = words[0] if tokens and tokens[0][0] == "word" else "Unknown"
    relations = []

    def relation(i, *, select=False):
        if words[i:i + 1] == ["ONLY"]:
            i += 1
        names = []
        while i < len(tokens):
            kind, value = tokens[i]
            quote = value[0]
            if kind == "word":
                name = value if mysql else value.lower()
            elif kind == "quoted" and (quote == "`" if mysql else quote == '"'):
                name = value[1:-1].replace(quote * 2, quote)
            else:
                return i
            if not name or "[REDACTED" in name:
                return i
            names.append(name)
            i += 1
            if words[i:i + 1] != ["."]:
                break
            i += 1
        if names and len(names) <= 3 and (not select or words[i:i + 1] != ["("]):
            relations.append(tuple(names))
        return i

    behavior, category = "Unclassified SQL", CATEGORIES[4]
    if verb == "SELECT":
        depth = 0
        selects, from_lists = set(), set()
        for i, word in enumerate(words):
            if word == "(":
                depth += 1
            elif word == ")":
                selects.discard(depth)
                from_lists.discard(depth)
                depth -= 1
            elif word == "SELECT":
                selects.add(depth)
                from_lists.discard(depth)
            elif depth in selects and word in {"FROM", "JOIN"}:
                relation(i + 1, select=True)
                if word == "FROM":
                    from_lists.add(depth)
            elif word in {"WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "UNION", "ON", "USING"}:
                from_lists.discard(depth)
            elif word == "," and depth in from_lists:
                relation(i + 1, select=True)
        if relations and all(len(name) > 1 and name[-2] in {"information_schema", "pg_catalog"} for name in relations):
            behavior, category = "Catalog read", CATEGORIES[1]
        elif not relations and words[1:2] and words[1] in METADATA_FUNCTIONS:
            behavior, category = "Server metadata read", CATEGORIES[1]
        else:
            aggregate = any(word in {"COUNT", "SUM", "AVG", "MIN", "MAX"} and words[i + 1:i + 2] == ["("]
                            for i, word in enumerate(words))
            behavior, category = ("Aggregate read" if aggregate else "Data read"), CATEGORIES[0]
    elif verb in {"SHOW", "DESC", "DESCRIBE"}:
        behavior, category = "Metadata statement", CATEGORIES[1]
        if verb != "SHOW":
            relation(1)
        elif words[1:2] in (["COLUMNS"], ["FIELDS"], ["INDEX"], ["INDEXES"], ["KEYS"]) and words[2:3] in (["FROM"], ["IN"]):
            relation(3)
        elif words[1:3] == ["CREATE", "TABLE"]:
            relation(3)
    elif verb in {"INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "COPY"}:
        behavior, category = "Data modification", CATEGORIES[2]
        if verb == "COPY":
            behavior = "Copy data"
            end = relation(1)
            if words[end:end + 1] == ["("]:
                depth = 0
                for i in range(end, len(words)):
                    depth += (words[i] == "(") - (words[i] == ")")
                    if depth == 0:
                        end = i + 1
                        break
            if (not mysql and words[end:end + 2] in (["FROM", "PROGRAM"], ["TO", "PROGRAM"])
                    and end + 2 < len(tokens) and tokens[end + 2][0] == "literal"):
                behavior = "Host command requested"
        elif verb == "UPDATE":
            if words[1:2] not in (["LOW_PRIORITY"], ["IGNORE"]):
                relation(1)
        elif words[1:2] in (["FROM"], ["INTO"]):
            relation(2)
        elif mysql and verb in {"INSERT", "REPLACE"} and words[1:2] not in (["IGNORE"], ["LOW_PRIORITY"], ["DELAYED"], ["HIGH_PRIORITY"]):
            relation(1)
        if verb == "DELETE":
            behavior = "Destructive SQL observed"
    elif verb in {"CREATE", "DROP", "ALTER", "TRUNCATE", "RENAME"}:
        behavior = {"CREATE": "Create object", "ALTER": "Alter object", "RENAME": "Rename object"}.get(
            verb, "Destructive SQL observed")
        category = CATEGORIES[3]
        index = 2 if words[1:2] in (["TEMP"], ["TEMPORARY"], ["UNLOGGED"]) else 1
        if words[index:index + 1] in (["TABLE"], ["VIEW"]):
            index += 1
        elif verb != "TRUNCATE":
            index = len(tokens)
        if words[index:index + 3] == ["IF", "NOT", "EXISTS"]:
            index += 3
        elif words[index:index + 2] == ["IF", "EXISTS"]:
            index += 2
        end = relation(index)
        while verb in {"DROP", "TRUNCATE"} and words[end:end + 1] == [","]:
            end = relation(end + 1)
    elif verb in {"SET", "RESET", "USE", "BEGIN", "START", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE"}:
        behavior = "Session or transaction control"
    # A retained response can substantiate a relation when the SQL shape is incomplete.
    recorded = (query.get("response") or {}).get("touched_relation")
    if not relations and recorded:
        relations.append((recorded,))
    return verb, category, behavior, tuple(dict.fromkeys(relations))


def operation(query):
    return sql_structure(query)[:2]


def object_name(parts, protocol=None):
    quote = "`" if protocol == "mysql" else '"'
    return ".".join(part if re.fullmatch(r"[A-Za-z_][\w$]*", part) and (quote == "`" or part == part.lower())
                    else quote + part.replace(quote, quote * 2) + quote for part in parts)


def target(query):
    return ", ".join(object_name(name, query.get("protocol")) for name in sql_structure(query)[3]) or None


def effect(query):
    response = query.get("response") or {}
    value = response.get("simulated_effect")
    if outcome(query) == "Successful" and response.get("authority") == "deception" and value:
        return EFFECTS.get(value, "Recorded simulated effect · " + value)
    host = response.get("host_operation") or {}
    return HOST_EFFECTS.get(host.get("effect")) if host.get("status") == "simulated" else None


def sql_row(query, structure=None):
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
    verb, category, behavior, relations = structure or sql_structure(query)
    host = response.get("host_operation") or {}
    if host:
        display += f" · {host['status'].capitalize()} {host.get('operation', 'COPY attempt').replace('_', ' ')}"
        if host.get("outcome") not in (None, "supported", "unsupported"):
            display += f" · {host['outcome'].replace('_', ' ')}"
    return dict(time=timestamp(query.get("timestamp")), operation=verb, category=category, behavior=behavior,
                target=", ".join(object_name(name, query.get("protocol")) for name in relations) or None,
                resource=host.get("resource"), sql=query.get("query_raw") or query.get("query_normalized"),
                outcome=result, response=display, effect=effect(query), event=query.get("event_id"))


def gap_labels(row, host):
    if row["behavior"] == "Unclassified SQL":
        yield GAPS[0]
    if host.get("status") == "unsupported":
        yield GAPS[1]
    if row["outcome"] in {"Error", "Rejected", "Unavailable"}:
        yield {"Error": GAPS[2], "Rejected": GAPS[3], "Unavailable": GAPS[4]}[row["outcome"]]


def coverage_rows(examples):
    rows = []
    for label in GAPS:
        if label in examples:
            count, continued, sid, row, later = examples[label]
            rows.append(dict(gap=label, count=count, continued=continued, session=sid, event=row["event"],
                             example=row["sql"], later="Yes" if later else "No later SQL retained"))
        else:
            rows.append(dict(gap=label, count=0, continued=0))
    return rows


def count_gaps(examples, row, host, sid, later):
    for label in gap_labels(row, host):
        count, continued, *_ = examples.get(label, (0, 0))
        examples[label] = (count + 1, continued + int(later), sid, row, later)


def session_analysis(record):
    sid = record["session_id"]
    queries = record["queries"]
    observations, relationships, examples = [], [], {}
    last_read, file_effects = {}, {}
    last_metadata = None

    def relationship(kind, source, row, basis):
        if source["event"] and row["event"]:
            relationships.append(dict(relationship_type=kind, source_event=source["event"],
                                      target_event=row["event"], time=row["time"], basis=basis, session=sid))

    for index, query in enumerate(queries):
        structure = sql_structure(query)
        row = sql_row(query, structure)
        response = query.get("response") or {}
        host = response.get("host_operation") or {}
        resource = row["resource"]
        count_gaps(examples, row, host, sid, index + 1 < len(queries))
        for indicator in host.get("indicators", ()):
            if isinstance(indicator, dict) and indicator.get("value"):
                provenance = "Retained extraction" if indicator.get("provenance") == "extracted" else "Submitted"
                observations.append(dict(time=row["time"], kind=indicator.get("type"), value=indicator["value"],
                                         provenance=provenance, outcome=row["outcome"], event=row["event"]))
        if digest := host.get("decoded_sha256"):
            observations.append(dict(time=row["time"], kind="Decoded input SHA-256", value=digest,
                                     provenance="Retained extraction", outcome=row["outcome"], event=row["event"]))
        if contact := response.get("fixture_contact"):
            observations.append(dict(time=row["time"], kind="Fixture contact", value=contact,
                                     provenance="Simulated effect", outcome=row["outcome"], event=row["event"]))

        if row["time"] is None or not row["event"]:
            continue
        # Statement order comes from the retained timestamp and producer partition offset.
        if last_metadata and row["category"] in {CATEGORIES[0], CATEGORIES[2], CATEGORIES[3]} and structure[3]:
            relationship("Metadata before object operation", last_metadata, row,
                         "Earlier metadata statement in this session. Returned object names are unavailable.")
            last_metadata = None
        if row["category"] == CATEGORIES[1]:
            last_metadata = row
        if row["operation"] in {"SET", "RESET", "USE"}:
            last_read.clear()
        for parts in structure[3]:
            key = query.get("protocol"), query.get("database"), parts
            if row["operation"] in {"DROP", "DELETE", "TRUNCATE"} and key in last_read:
                relationship("Read before destructive SQL", last_read[key], row,
                             "Same explicit relation reference in this session: " + object_name(parts, query.get("protocol")))
            if row["category"] == CATEGORIES[0]:
                last_read[key] = row
        if (row["behavior"] == "Host command requested" and host.get("status") == "simulated"
                and row["effect"] and row["outcome"] == "Successful"):
            relationship("Request and simulated effect", row, row, "Same retained query event records " + row["effect"].lower())
            if (resource and resource.startswith("/") and "[REDACTED" not in resource
                    and host.get("effect") in {"synthetic_file_created", "opaque_file_recorded"}):
                file_effects[resource] = row
        if resource and host.get("operation") == "filesystem_inspection" and resource in file_effects:
            relationship("Simulated file followed by path inspection", file_effects[resource], row,
                         "Later inspection names the same retained virtual path: " + resource)
    return {"relationships": relationships, "coverage-gaps": coverage_rows(examples), "indicators": observations}


def summarize(record):
    events = record["connection_events"]
    auth = [e["auth_success"] for e in events if e.get("event_type") == "auth"
            and type(e.get("auth_success")) is bool]
    starts = [e for e in events if e.get("event_type") == "session_start"]
    ends = [e for e in events if e.get("event_type") == "session_end"]
    queries = record["queries"]
    counts = Counter(outcome(q) for q in queries)
    categories = Counter(operation(q)[1] for q in queries)
    activity = [f"{n} {label}" for key, label in zip(CATEGORIES, (
        "reads", "discovery", "writes", "schema", "other")) if (n := categories[key])]
    drops = sum(effect(q) == EFFECTS["relation_dropped"] for q in queries)
    if drops:
        activity.append(f"Simulated table drop ({drops})")
    notes = sum(bool((q.get("response") or {}).get("fixture_contact")) for q in queries)
    if notes:
        activity.append(f"Fixture note written ({notes})")
    origin = record.get("traffic_origin") or "unknown"
    start = timestamp(starts[0].get("timestamp")) if starts else None
    end = timestamp(ends[-1].get("timestamp")) if ends else None
    return dict(session=record["session_id"], start=start,
                first_seen=timestamp(record.get("first_seen")),
                end=end, duration=(end - start) / 1000 if start is not None and end is not None and end >= start else None,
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
                activity=" · ".join(activity) or "No retained SQL",
                coverage="Projection may be capped" if len(queries) >= 500 or len(events) >= 100 else "Retained projection")


def activity_window(records, start, end, truncated):
    totals = dict(sessions=0, queries=0, logins_failed=0, successful=0, errors=0, rejected=0, unavailable=0)
    operations, reads, changes = Counter(), Counter(), Counter()
    observations = []
    examples = {}
    unknown_targets = 0
    capped = False

    def in_window(event):
        time = timestamp(event.get("timestamp"))
        return time is not None and start <= time <= end

    for record in records:
        sid = record["session_id"]
        capped |= len(record["queries"]) >= 500 or len(record["connection_events"]) >= 100
        queries = [(index, q) for index, q in enumerate(record["queries"]) if in_window(q)]
        lifecycle = [e for e in record["connection_events"] if in_window(e)]
        totals["sessions"] += bool(queries or lifecycle)
        totals["queries"] += len(queries)
        for index, q in queries:
            structure = sql_structure(q)
            row = sql_row(q, structure)
            result = row["outcome"]
            totals[{"Successful": "successful", "Error": "errors", "Rejected": "rejected", "Unavailable": "unavailable"}[result]] += 1
            operations[row["operation"] if row["behavior"] != "Unclassified SQL" else "Unclassified"] += 1
            category = row["category"]
            if category in {CATEGORIES[0], CATEGORIES[2], CATEGORIES[3]}:
                for name in structure[3]:
                    protocol = q.get("protocol") or record.get("protocol") or "unknown"
                    database = q.get("database") or record.get("database_attempted") or ""
                    key = protocol, database, object_name(name, protocol)
                    (reads if category == CATEGORIES[0] else changes)[key] += 1
                unknown_targets += not structure[3]
            host = (q.get("response") or {}).get("host_operation") or {}
            count_gaps(examples, row, host, sid, index + 1 < len(record["queries"]))
            label = row["behavior"] if row["behavior"] in {"Host command requested", "Destructive SQL observed"} else None
            if host.get("operation") == "download_attempt" and any(
                    isinstance(indicator, dict) and indicator.get("type") == "url" for indicator in host.get("indicators", ())):
                label = "Payload retrieval requested"
            if label:
                observations.append(dict(time=row["time"], observation=label, target=row["target"], effect=row["effect"],
                                         outcome=row["response"], session=sid, event=row["event"],
                                         origin_label=ORIGINS.get(q.get("traffic_origin") or record.get("traffic_origin"), "Unknown")))
        for event in lifecycle:
            if event.get("event_type") == "auth" and event.get("auth_success") is False:
                totals["logins_failed"] += 1
    scope = ("Scan limit reached. Counts are a lower bound." if truncated else
             "Counts cover available retained projections in this event-time window.")
    if capped:
        scope += " One or more session projections reached their retention cap."
    scope += f" {unknown_targets} read or change statements have no extracted relation, including statements without objects."
    ranking = sorted(reads.keys() | changes.keys(), key=lambda name: (-(reads[name] + changes[name]), name))
    return dict(totals=totals, scope=scope,
                composition=[dict(category=key, count=count) for key, count in operations.most_common()],
                objects=[dict(protocol=key[0], database=key[1], target=key[2], reads=reads[key], writes=changes[key])
                         for key in ranking[:10]],
                gaps=coverage_rows(examples),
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
                record[key] = sorted(rows, key=lambda row: (
                    event_datetime(row.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc),
                    row.get("source_topic") or "", row.get("source_partition") or 0,
                    row.get("source_offset") or 0))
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

        analysis_views = {"relationships", "coverage-gaps", "indicators"}
        if view in {"summary", "timeline", "sql", "linked", "lifecycle", "effects", "event", "session-composition"} | analysis_views:
            record = projections(repo, [session]).get(session) if session else None
            if view == "event":
                if not session or not event:
                    return [{"selection": "Choose an Event ID from the timeline, effects or notable events."}]
                selected = next((item for item in (*record["queries"], *record["connection_events"])
                                 if item.get("event_id") == event), None) if record else None
                if selected is None:
                    return [dict(event=event, session=session, selection="Event unavailable in this retained session")]
                return [dict(event=event, session=session, time=timestamp(selected.get("timestamp")),
                             timestamp=selected.get("timestamp"),
                             selection="Retained evidence", details=json.dumps(selected, ensure_ascii=False, sort_keys=True))]
            if not record:
                return []
            queries, events = record["queries"], record["connection_events"]
            if view in analysis_views:
                return session_analysis(record)[view]
            if view == "summary":
                return [summarize(record)]
            if view == "linked":
                ids = repo.client.zrevrange(SESSION_INDEX, 0, SCAN_LIMIT - 1)
                return related_rows(record, list(projections(repo, ids, include_queries=False).values()))
            if view == "sql":
                return [sql_row(q) for q in queries]
            if view == "session-composition":
                counts = Counter(sql_structure(q)[2] for q in queries)
                return [dict(category=name, count=count) for name, count in counts.most_common()]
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
                             resource=((q.get("response") or {}).get("host_operation") or {}).get("resource"),
                             effect=label, event=q.get("event_id"),
                             pre_drop=q["response"].get("pre_drop_logical_row_count"),
                             affected=q["response"].get("rows_affected"))
                        for q in queries if (label := effect(q))]
            return [dict(time=q.get("timestamp"), sql=q.get("query_raw") or q.get("query_normalized"),
                         result=outcome(q), event=q.get("event_id"), database=q.get("database"), asset=q.get("asset_id"),
                         details=json.dumps(q, ensure_ascii=False, sort_keys=True),
                         wire_result=q["response"].get("client_visible_result"), **{
                             field: q["response"].get(field) for field in ("authority", "simulated_effect",
                                 "rows_affected", "result_rows_sent", "pre_drop_logical_row_count",
                                 "fixture_contact", "command_tag", "host_operation")
                         }, relation=target(q), error=q["response"].get("error_code") or q["response"].get("sqlstate"))
                    for q in queries]

        if view in {"totals", "coverage", "composition", "objects", "observations", "significant", "gaps"}:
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
