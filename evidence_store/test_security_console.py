from console import activity_window, outcome, related_rows, sql_row, summarize


def test_retained_sql_structure_keeps_objects_and_program_requests_distinct():
    statements = [
        ('SELECT COUNT(*) FROM (SELECT * FROM "Sales"."Customer List") AS c', 'SELECT', '"Sales"."Customer List"', 'Aggregate read'),
        ('SELECT version()', 'SELECT', None, 'Server metadata read'),
        ('SELECT EXTRACT(YEAR FROM created_at) FROM customers', 'SELECT', 'customers', 'Data read'),
        ('COPY items FROM PROGRAM \'hostname\'', 'COPY', 'items', 'Host command requested'),
        ('COPY items FROM \'from program\'', 'COPY', 'items', 'Copy data'),
        ('DROP TABLE `Retail`.`Customers`', 'DROP', 'Retail.Customers', 'Destructive SQL observed'),
        ('DELETE FROM customers', 'DELETE', 'customers', 'Destructive SQL observed'),
        ('SELECT * FROM accounts() AS a', 'SELECT', None, 'Data read'),
        ("SELECT * FROM '[REDACTED]'.customers", 'SELECT', None, 'Data read'),
        ("SELECT 1; DROP TABLE customers", 'Unknown', None, 'Unclassified SQL'),
    ]
    for statement, verb, relation, behavior in statements:
        row = sql_row({'query_raw': statement, 'protocol': 'mysql' if '`' in statement else 'postgres'})
        assert (row['operation'], row['target'], row['behavior']) == (verb, relation, behavior)


def test_relationships_and_coverage_use_retained_ids_and_explicit_same_resource():
    from console import session_analysis

    def query(i, sql, host=None, success=True):
        return dict(query_raw=sql, protocol='postgres', event_id=str(i), timestamp=f'2026-12-04T10:00:0{i}.000001Z',
                    response=dict(outcome_verified=True, success=success, authority='deception', host_operation=host))

    rows = [query(0, 'SELECT version()'), query(1, 'SELECT COUNT(*) FROM customers'),
            query(2, 'DROP TABLE customers', success=False),
            query(3, "COPY scratch FROM PROGRAM 'touch /tmp/example'", dict(status='simulated', operation='filesystem_change',
                  effect='synthetic_file_created', resource='/tmp/example')),
            query(4, "COPY scratch FROM PROGRAM 'stat /tmp/other'", dict(status='unsupported', operation='filesystem_inspection',
                  resource='/tmp/other'), success=False),
            query(5, "COPY scratch FROM PROGRAM 'stat /tmp/example'", dict(status='simulated', operation='filesystem_inspection',
                  resource='/tmp/example')), query(6, 'UNRECOGNIZED')]
    analysis = session_analysis(dict(session_id='s', queries=rows))
    assert [(r['source_event'], r['target_event']) for r in analysis['relationships']] == [('0', '1'), ('1', '2'), ('3', '3'), ('3', '5')]
    gaps = {row['gap']: row for row in analysis['coverage-gaps']}
    assert gaps['SQL error']['continued'] == 2
    assert gaps['Unsupported virtual behavior']['event'] == '4'
    assert gaps['Unclassified SQL']['continued'] == 0


def test_authentication_requires_an_explicit_auth_outcome():
    record = {"session_id": "fixture", "connection_events": [], "queries": []}
    assert summarize(record)["authentication"] == "Unknown"
    for value, expected in [(False, "Failed"), (True, "Authenticated")]:
        record["connection_events"] = [{"event_type": "auth", "auth_success": value}]
        result = summarize(record)
        assert result["authentication"] == expected
        assert result["logins_failed"] == int(not value)
        assert result["queries"] == 0


def test_unverified_outcome_and_backend_error_are_distinct_from_policy_rejection():
    assert outcome({"response": {"success": False}}) == "Unavailable"
    for success, authority, expected in [(True, "deception", "Successful"), (False, "policy", "Rejected"),
                                         (False, "backend", "Error")]:
        assert outcome({"response": dict(outcome_verified=True, success=success, authority=authority)}) == expected


def test_overview_uses_event_time_even_when_session_continues_after_window():
    record = {"session_id": "session", "queries": [
        {"event_id": "a", "timestamp": "2026-12-04T10:00:00Z", "query_raw": "SELECT 1"},
        {"event_id": "b", "timestamp": "2026-12-04T10:02:00Z", "query_raw": "SELECT 2"},
    ], "connection_events": [
        {"event_id": "c", "timestamp": "2026-12-04T10:00:01Z", "event_type": "auth", "auth_success": False},
    ]}
    result = activity_window([record], 1796378400000, 1796378460000, False)
    assert (result["totals"]["sessions"], result["totals"]["queries"], result["totals"]["logins_failed"]) == (1, 1, 1)


def test_universal_sql_row_does_not_invent_postgres_row_counts():
    assert sql_row({"response": {"outcome_verified": True, "success": True, "authority": "backend"}})["response"] == "Successful · Backend"
    assert sql_row({"response": {"outcome_verified": True, "success": True,
                                "client_visible_result": "result_set", "result_rows_sent": 1}})["response"] == "Result set · 1 row sent"


def test_explicit_credential_links_take_priority_over_shared_source():
    creator = {"session_id": "older-creator", "source_ip_hash": "shared", "connection_events": []}
    returned = {"session_id": "return", "source_ip_hash": "shared", "connection_events": [
        {"event_type": "session_link", "relationship": "credential_persistence", "event_id": "link",
         "parent_session_id": "older-creator", "child_session_id": "return", "reason": "Credential verified"},
    ]}
    shared = {"session_id": "other", "source_ip_hash": "shared", "connection_events": []}
    assert [(item["session"], item["relationship"]) for item in related_rows(returned, [shared])] == [
        ("older-creator", "Verified credential creator"), ("other", "Shared observed source"),
    ]
    assert related_rows(creator, [returned])[0]["relationship"] == "Verified credential return"
