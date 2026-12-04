from console import activity_window, outcome, related_rows, sql_row, summarize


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
