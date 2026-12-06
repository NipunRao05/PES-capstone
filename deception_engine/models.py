"""
models.py — Request/response dataclasses for the deception engine API.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class DecisionRequest:
    """Sent by the proxy shaper to /decide for every intercepted query."""
    session_id:       str
    query_normalized: str
    fingerprint:      str
    event_type:       str        # "query" | "recon_probe" | "auth_fail"
    phase:            str        # from phase_classifier
    username:         str
    database:         str
    protocol:         str = "mysql"  # "mysql" | "postgres"
    table:            str = ""       # extracted table name if available
    deception_level:  int = 1    # from mitre-events (1–4)
    risk_score:       float = 0.0
    transaction_state: str = "idle"  # idle | in_transaction | failed_transaction
    query_execution_id: Optional[str] = None
    request_started_at: Optional[str] = None
    traffic_origin: str = "unknown"
    deployment_manifest_id: Optional[str] = None
    query_raw: Optional[str] = None


@dataclass
class DecisionResponse:
    """Returned by /decide — tells the proxy what to do."""
    mode:        str             # "passthrough" | "fake" | "block" | "delay"
    rows:        list[dict] = field(default_factory=list)
    count:       Optional[int] = None
    affected_rows: Optional[int] = None
    simulated_effect: Optional[str] = None
    pre_drop_logical_row_count: Optional[int] = None
    fixture_contact: Optional[str] = None
    command: Optional[str] = None  # Bounded PostgreSQL command-only response.
    host_operation: Optional[dict] = None
    columns:     list[str] = field(default_factory=list)
    column_types: list[str] = field(default_factory=list)
    source_table: str = ""  # Validated relation for base-column wire metadata.
    tables:      list[str] = field(default_factory=list)   # for SHOW TABLES
    databases:   list[str] = field(default_factory=list)   # for SHOW DATABASES
    latency_ms:  int = 0
    error_msg:   str = ""
    error_code:  int = 0
    sqlstate:    str = ""
    profile:     str = ""        # which deception profile was applied
    explanation: str = ""
    is_trap:     bool = False
    strategy_id: str = "D0"
    strategy_registry_version: str = ""


@dataclass
class BannerResponse:
    """Returned for system variable queries (@@hostname etc.)."""
    value: str
