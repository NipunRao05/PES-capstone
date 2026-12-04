
"""Build the primary dashboard from enabled features and authoritative producers."""


def make_demo_dashboard(flags):
    panels = []
    targets = [
        ('MySQL proxy scrape', 'capstone_bridge_scrape_success{service="mysqlproxy"}'),
        ('MySQL backend reachable', 'capstone_mysqlproxy_backend_healthy'),
    ]
    if flags['analysis.evidence_store']:
        targets.append(('Evidence Store scrape', 'up{job="evidence-store"}'))
    for i, (title, expr) in enumerate(targets):
        panels.append({
            'id': i + 1, 'title': title, 'type': 'stat',
            'datasource': {'type': 'prometheus', 'uid': 'prometheus'},
            'gridPos': {'x': i * 8, 'y': 0, 'w': 8, 'h': 4},
            'targets': [{'refId': 'A', 'expr': expr, 'instant': True}],
            'fieldConfig': {'defaults': {'noValue': 'Unavailable', 'mappings': [
                {'type': 'value', 'options': {'0': {'text': 'Down', 'color': 'red'},
                                             '1': {'text': 'Up', 'color': 'green'}}},
            ]}},
        })
    if flags['analysis.evidence_store']:
        panels.append({
            'id': 4, 'title': 'Verified MySQL outcomes by response source', 'type': 'timeseries',
            'description': 'Rates of accepted evidence by response source and success. A missing series means no sample is available for this window.',
            'datasource': {'type': 'prometheus', 'uid': 'prometheus'},
            'gridPos': {'x': 0, 'y': 4, 'w': 24, 'h': 8},
            'targets': [{'refId': 'A', 'legendFormat': '{{authority}} · success={{success}}',
                         'expr': 'sum by (authority, success) (rate(honeypot_query_outcomes_total{protocol="mysql",verified="true"}[$__rate_interval]))'}],
        })
    panels.append({
        'id': 5, 'title': 'Feature availability', 'type': 'text',
        'gridPos': {'x': 0, 'y': 12 if flags['analysis.evidence_store'] else 4, 'w': 24, 'h': 5},
        'options': {'mode': 'markdown', 'content': '\n'.join([
            ('[Open retained session evidence](http://127.0.0.1:8011/operator/sessions)'
             if flags['analysis.evidence_store'] else '**Evidence Store is disabled.**'),
            '', 'Disabled future features: MITRE mapping, live learning, dynamic steering, intervention, generative AI, local LLM.',
            '', 'A verified outcome describes the response the proxy observed. Use the session timeline to determine the source of that response.',
        ])},
    })
    return {'uid': 'nexora-demo', 'title': 'Nexora MySQL Demo', 'schemaVersion': 39,
            'version': 1, 'editable': False, 'refresh': '15s', 'panels': panels,
            'time': {'from': 'now-15m', 'to': 'now'},
            'links': [{'type': 'link', 'title': 'Detailed operations', 'url': '/d/honeypot-operations'}]}


def make_dashboard(flags, obs):
    from urllib.parse import quote
    from security_dashboard import grid, links, section, trend

    panels = []

    def group(title, category, charts):
        if not obs["categories"].get(category, True):
            return
        y = max((p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels), default=0)
        panels.append(section(title, y))
        for i, panel in enumerate(charts):
            panel["gridPos"] = grid((i % 2) * 12, y + 1 + (i // 2) * 6, 12, 6)
            panels.append(panel)

    def chart(title, targets, unit="short", description=""):
        panel = trend(title, targets, {}, description)
        panel["fieldConfig"]["defaults"]["unit"] = unit
        return panel

    def status(title, targets, description):
        panel = chart(title, [(f'{expr} and (time() - timestamp({expr}) < 45)', label)
                              for expr, label in targets], description=description)
        panel.update(type="stat", options={"colorMode": "value", "graphMode": "none",
                                           "reduceOptions": {"calcs": ["last"], "values": False}})
        panel["fieldConfig"]["defaults"].update(noValue="Unavailable", mappings=[
            {"type": "value", "options": {"0": {"text": "Failed", "color": "red"},
                                          "1": {"text": "OK", "color": "green"}}}])
        for target in panel["targets"]:
            target["instant"] = True
            target["range"] = False
        return panel

    group("Service and Dependency Status", "platform", [
        status("Core Service Metrics Reachability", [
            ('capstone_bridge_scrape_success{service=~"mysqlproxy|pgproxy"}', "{{service}}"),
            ('up{job=~"deception-engine|session-module|evidence-store"}', "{{job}}"),
        ], "Instant check at range end. A metrics response confirms reachability. Values older than 45 seconds are unavailable."),
        status("Backend, Redis and Event Transport Checks", [
            ("capstone_pgproxy_backend_healthy", "PostgreSQL backend"),
            ("capstone_mysqlproxy_backend_healthy", "MySQL backend"),
            ("honeypot_dependency_up", "{{service}} / {{dependency}}"),
            ('up{job=~"redpanda|metrics-bridge"}', "{{job}} metrics"),
        ], "Instant dependency probes and scrape reachability at range end. Older measurements are unavailable."),
    ])
    traffic = [
        chart("Active Database Connections", [("capstone_pgproxy_active_connections", "PostgreSQL"),
                                               ("capstone_mysqlproxy_active_connections", "MySQL")]),
        chart("New Connections per Second", [("rate(capstone_pgproxy_total_connections[$__rate_interval])", "PostgreSQL"),
                                             ("rate(capstone_mysqlproxy_total_connections[$__rate_interval])", "MySQL")], "cps"),
        chart("Proxy Failures per Minute", [
            (f"60 * rate(capstone_{prefix}proxy_{metric}[$__rate_interval])", f"{label} · {kind}")
            for prefix, label in (("pg", "PostgreSQL"), ("mysql", "MySQL"))
            for metric, kind in (("backend_dial_errors", "backend dial"), ("deception_fallbacks_total", "decision fallback"))
        ]),
        chart("Decision Processing p95", [
            ("histogram_quantile(0.95, sum by (le) (rate(honeypot_decision_seconds_bucket[$__rate_interval])))", "Decision service"),
        ], "s", "Server-side decision processing."),
        chart("Decision HTTP Failures per Minute", [
            ('60 * sum by (result) (rate(honeypot_decision_requests_total{result=~"rejected|failed"}[$__rate_interval]))', "{{result}}"),
        ]),
    ]
    if flags["analysis.evidence_store"]:
        traffic.extend([
            chart("Verified Query Evidence per Second", [
                ('sum by (protocol) (rate(honeypot_query_outcomes_total{verified="true"}[$__rate_interval]))', "{{protocol}}"),
            ], "ops", "Accepted query evidence by ingestion time."),
            chart("Verified SQL Failures per Minute", [
                ('60 * sum by (protocol, authority) (rate(honeypot_query_outcomes_total{verified="true",success="false"}[$__rate_interval]))',
                 "{{protocol}} · {{authority}}"),
            ], description="Policy failures have policy authority."),
        ])
    group("Traffic and Request Performance", "traffic", traffic)
    if flags["analysis.evidence_store"]:
        group("Evidence Pipeline Reliability", "evidence", [
            chart("Evidence Processing per Second", [
                ("sum by (result) (rate(honeypot_evidence_ingest_total[$__rate_interval]))", "{{result}}"),
            ], "ops", "Processing attempts, including accepted retries and separately labeled failures."),
            chart("Publish Failures and Dead Letters per Minute", [
                ('60 * rate(honeypot_session_publish_total{result="failed"}[$__rate_interval])', "Session publisher failures"),
                ("60 * rate(capstone_dlq_records_total[$__rate_interval])", "Broker dead letters"),
            ]),
            chart("In-process Queue and Durable Outbox", [
                ("honeypot_session_queue_depth", "Session queue"), ("honeypot_trace_outbox_pending", "Pending delivery"),
                ("honeypot_trace_outbox_terminal", "Terminal failure"),
            ], description="The queue measures the Session Module process. No Kafka consumer lag is inferred."),
            chart("Oldest Pending Evidence", [
                ("honeypot_trace_outbox_oldest_pending_age_seconds >= 0", "Oldest pending"),
            ], "s", "Missing when the age index cannot establish the oldest pending record."),
            chart("Evidence Storage Utilization", [
                ("honeypot_research_journal_entries / honeypot_research_journal_capacity", "Event journal"),
                ("honeypot_trace_index_utilization", "Trace index · {{kind}}"),
                ("honeypot_trace_outbox_pending / honeypot_trace_outbox_capacity", "Pending outbox / capacity"),
            ], "percentunit"),
            chart("Coverage and Delivery Diagnostics", [
                ("honeypot_research_journal_integrity_events", "Journal · {{reason}}"),
                ("honeypot_trace_delivery_integrity_events", "Delivery · {{reason}}"),
            ], description="Persisted diagnostic totals. A rise indicates newly counted events."),
        ])
    diagnostics = [
        chart("Python Service Resident Memory", [('process_resident_memory_bytes{job=~"session-module|deception-engine|evidence-store"}', "{{job}}")], "bytes"),
        chart("Python Service CPU", [('rate(process_cpu_seconds_total{job=~"session-module|deception-engine|evidence-store"}[$__rate_interval])', "{{job}}")],
              description="Process CPU seconds per wall-clock second."),
        chart("Runtime Filesystem Available Space", [("honeypot_runtime_filesystem_available_bytes", "Available")], "bytes"),
        chart("Runtime Filesystem Available Inodes", [("honeypot_runtime_filesystem_inodes_available", "Available")]),
    ]
    group("Resources and Diagnostics", "platform", diagnostics)
    if flags["observability.loki"] and obs["categories"].get("platform", True):
        y = max((p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels), default=0)
        expr = '{compose_project="capstone-main", level=~"warning|warn|error|critical"}'
        import json
        explore = quote(json.dumps({"datasource": "loki", "queries": [{"refId": "A", "expr": expr}],
                                    "range": {"from": "FROM_PLACEHOLDER", "to": "TO_PLACEHOLDER"}}), safe="")
        explore = explore.replace("FROM_PLACEHOLDER", "${__from}").replace("TO_PLACEHOLDER", "${__to}")
        panels.append({"type": "logs", "title": "Operational Warnings and Errors",
                       "gridPos": grid(0, y, 24, 9), "datasource": {"type": "loki", "uid": "loki"},
                       "targets": [{"refId": "A", "expr": expr}],
                       "links": [{"title": "Open Loki in Explore", "url": "/explore?left=" + explore}],
                       "options": {"showTime": True, "showLabels": True, "wrapLogMessage": True, "sortOrder": "Descending"}})
    for i, panel in enumerate(panels, 1):
        panel["id"] = i
    return {"uid": "honeypot-operations", "title": "Platform Health",
            "description": "NEXORA | Security Observability. Current status panels use fresh samples at the selected range end.",
            "schemaVersion": 39, "version": 2, "editable": False, "timezone": "browser",
            "refresh": "30s", "time": {"from": "now-1h", "to": "now"}, "panels": panels,
            "links": links(flags["infrastructure.scaling"] and obs["categories"].get("scaling", True))}
