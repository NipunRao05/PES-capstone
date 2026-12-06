"""NEXORA security dashboards using the pinned Grafana and Infinity stack."""
SOURCE = {"type": "yesoreyeram-infinity-datasource", "uid": "retained-evidence"}
PROM = {"type": "prometheus", "uid": "prometheus"}
PAGES = (("Security Overview", "security"), ("Session Explorer", "sessions"),
         ("Session Investigation", "investigation"), ("Platform Health", "honeypot-operations"),
         ("Scaling Analytics", "capstone-scaling"))
FILTERS = ("protocol", "origin", "account", "authentication", "source", "category", "principal")
NUMBERS = set("sessions queries logins_failed successful errors rejected unavailable count reads writes affected pre_drop".split())
TIMES = {"time", "first_seen", "last_seen", "last_sql", "start", "end"}
LABELS = dict(sql="SQL Statement", username="Account", event="Event ID", origin_label="Traffic Origin",
              last_seen="Last Activity", last_sql="Last SQL Activity", queries="SQL Events", pre_drop="Pre-drop Logical Rows")
WINDOW = "start=$__from&end=$__to"
SEARCH = WINDOW + "&cursor=${cursor:percentencode}&session=${lookup:percentencode}" + "".join(
    "&" + name + "=$" + "{" + name + ":percentencode}" for name in FILTERS)
CONTEXT = "".join("&$" + "{" + name + ":queryparam}" for name in (*FILTERS, "cursor", "lookup"))
RANGE = "&from=${__from}&to=${__to}"
SESSION = "/d/investigation?var-session=${__value.raw}" + RANGE
EVENT = '&var-event=${__data.fields["Event ID"]}'
EVENT_PANEL = 90
FOCUS_EVENT = EVENT + f"&viewPanel={EVENT_PANEL}"
SELECTED = "session=${session:percentencode}"
EVENT_LINK = "/d/investigation?var-session=${session:percentencode}" + FOCUS_EVENT + RANGE + CONTEXT


def links(include_scaling=True):
    return [dict(type="link", title=title, url="/d/" + uid, keepTime=True)
            for title, uid in PAGES if include_scaling or uid != "capstone-scaling"]


def grid(x, y, w, h):
    return dict(x=x, y=y, w=w, h=h)


def section(title, y):
    return dict(type="row", title=title, collapsed=False, gridPos=grid(0, y, 24, 1), panels=[])


def field(name):
    return LABELS.get(name, name.replace("_", " ").title())


def override(name, **properties):
    return {"matcher": {"id": "byName", "options": field(name)}, "properties": [
        {"id": key.replace("__", "."), "value": value} for key, value in properties.items()]}


def link(title, url):
    return [dict(title=title, url=url)]


def evidence(title, view, fields, pos, description="", *, kind="table", params=WINDOW,
             styles=(), empty="—"):
    names = fields.split()
    columns = [dict(selector=n, text=field(n), type="number" if n in NUMBERS
                    else "timestamp_epoch" if n in TIMES else "string") for n in names]
    options = {
        "table": {"cellHeight": "sm", "showHeader": True,
                  "footer": {"enablePagination": view in {"sql", "search"}}},
        "stat": {"colorMode": "none", "graphMode": "none", "textMode": "value",
                 "reduceOptions": {"calcs": ["lastNotNull"], "values": False}},
        "barchart": {"orientation": "horizontal", "xField": field("category"), "showValue": "always",
                     "legend": {"showLegend": False}},
    }
    if kind == "stat" and names == ["scope"]:
        options["stat"]["reduceOptions"]["fields"] = "/^Scope$/"
    styles = [*styles, *(override(n, unit="dateTimeAsLocal", custom__width=170) for n in names if n in TIMES)]
    defaults = {"noValue": empty}
    if kind == "table":
        defaults["custom"] = {"filterable": True}
    return dict(type=kind, title=title, description=description, gridPos=pos, datasource=SOURCE,
                transformations=[{"id": "organize", "options": {
                    "indexByName": {c["text"]: i for i, c in enumerate(columns)}}}],
                fieldConfig=dict(defaults=defaults, overrides=styles), options=options[kind],
                targets=[dict(refId="A", type="json", source="url", parser="backend", format="table",
                              url="http://operator-gateway:8013/console/" + view + "?" + params,
                              url_options={"method": "GET"}, columns=columns)])


def trend(title, targets, pos, description=""):
    return dict(type="timeseries", title=title, description=description, gridPos=pos, datasource=PROM,
                fieldConfig={"defaults": {"min": 0, "unit": "short", "custom": {"fillOpacity": 8}}, "overrides": []},
                options={"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
                targets=[dict(refId=chr(65 + i), expr=expr, legendFormat=legend)
                         for i, (expr, legend) in enumerate(targets)])


def variable(name, label, default="", hidden=False, choices=()):
    if choices:
        options = [dict(text=text, value=value, selected=value == default) for text, value in choices]
        return dict(type="custom", name=name, label=label, hide=2 if hidden else 0,
                    query=", ".join(f"{text} : {value}" for text, value in choices), options=options,
                    current=next(option for option in options if option["selected"]))
    return dict(type="textbox", name=name, label=label, query=default, hide=2 if hidden else 0,
                current={"text": default, "value": default}, options=[])


def filters(hidden=False):
    labels = {"lookup": "Exact session ID", "category": "Operation category", "principal": "Verified principal"}
    choices = {
        "protocol": (("All", "*"), ("MySQL", "mysql"), ("PostgreSQL", "postgres")),
        "origin": (("All", "*"), ("Operator Validation", "operator_validation"),
                   ("Ordinary Listener", "research_external"), ("Unknown", "unknown")),
        "authentication": tuple((x, x) for x in ("Authenticated", "Failed", "Unknown")) + (("All", "*"),),
        "category": tuple((x, x) for x in ("Data Reads", "Metadata Discovery", "Data Modifications",
                                            "Schema Changes", "Other / Unknown")) + (("All", "*"),),
    }
    return [variable(n, labels.get(n, n.title()), "*" if n in choices else "",
                     hidden, choices.get(n, ())) for n in (*FILTERS, "lookup")] + [variable("cursor", "Cursor", "0", True)]


def page(uid, panels, variables, include_scaling):
    for i, panel in enumerate(panels, 1):
        panel.setdefault("id", i)
    return dict(uid=uid, title=next(title for title, key in PAGES if key == uid),
                description="NEXORA | Security Observability", schemaVersion=39, version=2, editable=False,
                timezone="browser", time={"from": "now-24h", "to": "now"}, refresh=False,
                links=links(include_scaling), templating={"list": variables}, panels=panels)


def overview():
    scope = "Retained query and lifecycle events by occurrence time. See Coverage for scan and retention limits."
    core = (("Observed Sessions", "sessions", "Connections with a retained query or lifecycle event in the window."),
            ("SQL Events", "queries", "Retained query records including repeated SQL."),
            ("Authentication Failures", "logins_failed", "Explicit failed authentication events."),
            ("Successful SQL", "successful", "Verified successful SQL outcomes."),
            ("SQL Errors", "errors", "Verified failed SQL outcomes with authority other than policy."),
            ("Policy Rejections", "rejected", "Verified failed SQL outcomes with policy authority."))
    panels = [section("Activity Summary", 0)] + [
        evidence(title, "totals", key, grid(i * 4, 1, 4, 3), description + " " + scope, kind="stat", empty="Unavailable")
        for i, (title, key, description) in enumerate(core)]
    panels.extend([
        evidence("Coverage", "coverage", "scope", grid(0, 4, 24, 2), kind="stat", empty="Unavailable"),
        section("Activity Trends", 6),
        trend("Connection & Authentication Activity", [
            ('60 * rate(capstone_pgproxy_total_connections[$__rate_interval])', "PostgreSQL connections / min"),
            ('60 * rate(capstone_mysqlproxy_total_connections[$__rate_interval])', "MySQL connections / min"),
            ('60 * sum(rate(honeypot_authentication_total{success="false"}[$__rate_interval]))', "Authentication failures / min"),
        ], grid(0, 7, 12, 7), "Proxy connection counters and Evidence Store ingestion rates."),
        trend("SQL Response Outcomes", [
            (f"60 * sum(rate(honeypot_query_outcomes_total{{{selector}}}[$__rate_interval]))", label)
            for selector, label in (('verified="true",success="true"', "Successful / min"),
                ('verified="true",success="false",authority!="policy"', "Errors / min"),
                ('verified="true",success="false",authority="policy"', "Policy rejections / min"),
                ('verified="false"', "Unavailable / min"))
        ], grid(12, 7, 12, 7), "Mutually exclusive outcomes by Evidence Store ingestion time."),
        section("Activity Composition", 14),
        evidence("SQL Activity by Operation", "composition", "category count", grid(0, 15, 12, 6),
                 scope + " Categories use conservative SQL shapes.", kind="barchart"),
        evidence("Most Accessed Database Objects", "objects", "target reads writes", grid(12, 15, 12, 6),
                 "Ranks recorded relations and assets. See Coverage for events without a recorded target."),
        section("Notable Observations", 21),
        evidence("Recent Observations", "observations", "time observation target outcome session event", grid(0, 22, 24, 7),
                 "Up to twelve qualifying events in the selected window.", styles=(
                     override("event", custom__hidden=True), override("session", custom__width=148, custom__inspect=True,
                     links=link("Inspect session and event", "/d/investigation?var-session=${__value.raw}" + FOCUS_EVENT + RANGE)))),
        section("Recent Sessions", 29),
        evidence("Recently Active Connections", "sessions", "last_seen protocol username authentication queries activity session",
                 grid(0, 30, 24, 7), "Twelve connections ordered by latest retained observation.",
                 params=WINDOW + "&page_size=12", styles=(override("session", custom__width=148, custom__inspect=True,
                 links=link("Investigate session", SESSION)),)),
    ])
    panels[-1]["links"] = link("View All Sessions", "/d/sessions?" + RANGE[1:])
    return panels


def explorer():
    return [
        evidence("Search Coverage and Pagination", "search-page", "scope first_page next_page", grid(0, 0, 24, 3),
                 "Filters apply before the result limit within each candidate page. Continue with Next Page, including pages with no matches.",
                 params=SEARCH, styles=(override("first_page", links=link("First page", "${__value.raw}")),
                                       override("next_page", links=link("Next page", "${__value.raw}")))),
        evidence("Recorded Connections", "search", "last_seen protocol username source authentication queries activity session first_seen origin_label principal",
                 grid(0, 3, 24, 16), "Search time is latest retained observation. Select First Page after changing filters on a later page.",
                 params=SEARCH, styles=(override("session", custom__width=165, custom__inspect=True,
                 links=link("Investigate session", SESSION + CONTEXT)), override("source", custom__width=180, custom__inspect=True),
                 *(override(n, custom__hidden=True) for n in ("first_seen", "origin_label", "principal")))),
    ]


def investigation():
    def panel(title, view, fields, pos, description="", **kwargs):
        return evidence(title, view, fields, pos, description, params=SELECTED, **kwargs)

    event_link = link("Open event evidence", EVENT_LINK)
    hide_event = override("event", custom__hidden=True)
    panels = [section("Connection Context and Lifecycle", 0),
        panel("Selected Connection", "summary", "session protocol username database authentication origin_label source principal",
              grid(0, 1, 24, 3), "Inspect or copy full identifiers.", styles=(
                  override("session", custom__inspect=True, custom__width=180),
                  *(override(n, custom__inspect=True, links=link("Search recorded matches",
                    "/d/sessions?var-" + key + "=${__value.raw}" + RANGE))
                    for n, key in (("username", "account"), ("source", "source"), ("principal", "principal"))))),
        panel("Recorded Times and Coverage", "summary", "start last_sql last_seen end close_reason coverage",
              grid(0, 4, 24, 3), "Missing lifecycle values are shown as unavailable."),
        panel("Connection and Authentication Events", "lifecycle", "time stage detail event", grid(0, 7, 24, 6),
              "Includes retained authentication attempts with zero SQL.", styles=(override("stage", links=event_link), hide_event)),
        section("Activity Snapshot", 13)]
    panels.extend(panel(title, "summary", key, grid(i * 3, 14, 3, 4), "Retained query outcomes.", kind="stat", empty="Unavailable")
                  for i, (title, key) in enumerate((("Queries", "queries"), ("Successful", "successful"),
                       ("Errors", "errors"), ("Rejected", "rejected"), ("Unavailable", "unavailable"))))
    colors = {value: {"text": value, "color": color, "index": i}
              for i, (value, color) in enumerate((("Successful", "green"), ("Error", "red"),
                                                 ("Rejected", "orange"), ("Unavailable", "gray")))}
    panels.extend([
        panel("Operation Composition", "session-composition", "category count", grid(15, 14, 9, 4), kind="barchart"),
        section("SQL Activity", 18),
        panel("Recorded SQL", "sql", "time operation target sql outcome response event", grid(0, 19, 24, 10),
              "Select Response for retained evidence. PostgreSQL host operations model fictional state. No host programs ran and no external content was fetched.",
              styles=(override("sql", custom__width=445, custom__inspect=True), override("operation", custom__width=92),
                      override("outcome", custom__width=110, mappings=[{"type": "value", "options": colors}],
                               custom__cellOptions={"type": "color-text"}),
                      override("response", links=event_link), hide_event)),
        section("Effects and Relationships", 29),
        panel("Observed Effects", "effects", "time target action effect pre_drop affected event", grid(0, 30, 12, 8),
              "An empty table means no recorded state effects in the retained evidence.",
              styles=(override("effect", links=event_link), hide_event)),
        panel("Related Sessions", "linked", "time session relationship reference reason", grid(12, 30, 12, 8),
              "Explicit links in this session and matches among the newest 200 index entries. Source matches are shared attributes.",
              styles=(override("session", custom__width=145, custom__inspect=True, links=link("Open related session", SESSION + CONTEXT)),)),
        section("Event Evidence", 38),
        evidence("Selected Retained Event", "event", "event session timestamp details", grid(0, 39, 24, 6),
                 "Choose a query response, lifecycle event, observation or effect. Inspect Details for the retained payload.",
                 params=SELECTED + "&event=${event:percentencode}", styles=(
                     override("details", custom__inspect=True, custom__width=420), override("event", custom__inspect=True))),
    ])
    panels[-1]["id"] = EVENT_PANEL
    return panels


def dashboards(include_scaling=True):
    selected = page("investigation", investigation(), filters(True) + [
        variable("session", "Session ID"), variable("event", "Event ID", hidden=True)], include_scaling)
    selected["links"].insert(0, dict(type="link", title="Return to Session Explorer",
                                    url="/d/sessions?" + RANGE[1:] + CONTEXT))
    return {"security": page("security", overview(), [], include_scaling),
            "sessions": page("sessions", explorer(), filters(), include_scaling),
            "investigation": selected}
