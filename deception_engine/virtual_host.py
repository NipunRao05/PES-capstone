"""Bounded operations over fictional resources. No host I/O in any handler."""

import base64
import hashlib
import ipaddress
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from base_world import ACTIVE_WORLD


PERSONALITY = ACTIVE_WORLD["virtual_host"]
MAX_COMMAND = 4096
MAX_ENCODED = 2048
MAX_ARGS = 24
PATH_TOKEN = re.compile(r"[A-Za-z0-9_./-]{1,256}")
URL_TOKEN = re.compile(r"https?://[^\s'\"<>|;]+", re.I)
DECODE_TOKEN = re.compile(r"(?:^|[\s'\"])([A-Za-z0-9+/=]{8,})['\"]?\s*\|\s*base64\s+(?:-d|--decode)\b")


class OperationError(ValueError):
    def __init__(self, outcome, message):
        super().__init__(message)
        self.outcome = outcome


@dataclass
class OperationResult:
    operation: str = "unmodeled_program"
    outcome: str = "supported"
    stdout: list[str] = field(default_factory=list)
    stderr: str = ""
    exit_status: int = 0
    indicators: list[dict] = field(default_factory=list)
    changes: dict = field(default_factory=dict)
    resource: str = ""
    unknown: str = ""
    intent: str = ""
    encoding: str = ""
    decoded_sha256: str = ""

    def evidence(self):
        status = {"supported": "simulated", "storage_unavailable": "unavailable"}.get(self.outcome, "unsupported")
        return {"operation": self.operation, "outcome": self.outcome,
                "status": status, "exit_status": self.exit_status if status != "unavailable" else None,
                "provenance": "simulated" if status == "simulated" else "extracted",
                "resource": self.resource, "unknown": self.unknown, "intent": self.intent,
                "encoding": self.encoding, "decoded_sha256": self.decoded_sha256,
                "effect": self.changes.get("effect", ""), "indicators": self.indicators}

    def indicator(self, kind, value, provenance="extracted"):
        item = {"type": kind, "value": str(value)[:256], "provenance": provenance}
        if item not in self.indicators and len(self.indicators) < 16:
            self.indicators.append(item)


def _url_facts(value):
    try:
        parsed = urlsplit(value)
        hostname, port = parsed.hostname, parsed.port
        if parsed.scheme not in {"http", "https"} or not hostname:
            return None
        # Retain a credential-free URL indicator. The observed SQL is sanitized separately.
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", "")), hostname, port
    except ValueError:
        return None


def analyze(command):
    """Inspect a bounded prefix and at most one inline Base64 layer as data."""
    result = OperationResult()
    command = command[:MAX_COMMAND]
    sources = [(command, "observed")]
    if (encoded := DECODE_TOKEN.search(command)):
        result.encoding = "base64"
        result.unknown = "encoded_content_or_effects"
        if len(encoded[1]) <= MAX_ENCODED:
            try:
                decoded = base64.b64decode(encoded[1], validate=True)
                result.decoded_sha256 = hashlib.sha256(decoded).hexdigest()
                sources.append((decoded.decode("utf-8", errors="replace"), "extracted"))
            except ValueError:
                pass
    for source, provenance in sources:
        for value in URL_TOKEN.findall(source):
            facts = _url_facts(value)
            if facts:
                url, hostname, port = facts
                result.indicator("url", url, provenance if url == value else "extracted")
                try:
                    ipaddress.ip_address(hostname)
                    kind = "ip"
                except ValueError:
                    kind = "domain"
                result.indicator(kind, hostname)
                if port is not None:
                    result.indicator("port", port)
        for path in re.findall(r"(?<![\w:/])/[A-Za-z0-9_./-]{1,160}(?=[\s'\";|]|$)", source):
            result.indicator("path", path)
        for tool in re.findall(r"(?:^|[\s;|])(?:\./)?(curl|wget|xmrig)(?=[\s;|]|$)", source, re.I):
            result.indicator("program", tool)
            if tool.lower() in {"curl", "wget"}:
                result.operation = "download_attempt"
                result.unknown = "external_content_and_effects"
                arguments = re.search(rf"\b{tool}\s+([^;|]{{1,512}})", source, re.I)
                if arguments:
                    for option in re.findall(r"(?:^|\s)(--?[A-Za-z][A-Za-z-]{0,31})(?=\s|=|$)", arguments[1]):
                        result.indicator("option", option)
                    dest_flag = r"(?:-o|--output)" if tool.lower() == "curl" else r"(?:-O|--output-document)"
                    if (dest := re.search(rf"(?:^|\s){dest_flag}(?:\s+|=)['\"]?([A-Za-z0-9_./-]{{1,256}})", arguments[1])):
                        result.indicator("destination", dest[1])
            elif tool.lower() == "xmrig":
                result.intent = "suspected_cryptomining"
    return result


def arguments(command):
    if len(command) > MAX_COMMAND:
        raise OperationError("limit_exceeded", "Program text exceeds the supported size")
    if not re.fullmatch(r"[\x20-\x7e\t]+", command):
        raise OperationError("malformed", "Expected printable command text")
    if re.search(r"[;&|<>()`$\\*]", command):
        raise OperationError("ambiguous", "Shell composition and expansion are unsupported")
    try:
        parts = shlex.split(command)
    except ValueError:
        raise OperationError("malformed", "Unterminated or invalid argument quoting") from None
    if not parts:
        raise OperationError("malformed", "Expected one operation")
    if len(parts) > MAX_ARGS:
        raise OperationError("limit_exceeded", "Too many program arguments")
    return parts


def options(args, allowed):
    """Split short flags, operands and an optional end-of-options marker."""
    flags, operands = set(), []
    parsing = True
    for token in args:
        if parsing and token == "--":
            parsing = False
        elif parsing and token.startswith("-"):
            if len(token) < 2 or not set(token[1:]) <= set(allowed):
                raise OperationError("unsupported", "Unsupported program option")
            flags.update(token[1:])
        else:
            operands.append(token)
    return flags, operands


def arity(args, minimum=0, maximum=None):
    if not minimum <= len(args) <= (minimum if maximum is None else maximum):
        raise OperationError("malformed", "Unexpected number of operands")


class VirtualHost:
    def __init__(self, personality, overlay=None, *, hostname=None):
        self.config = personality
        self.hostname = hostname or personality.get("hostname") or ACTIVE_WORLD["organization"]["hostname"]
        self.user = personality["user"]
        self.cwd = personality["cwd"]
        self.policy = personality["policy"]
        self.overlay = overlay if overlay is not None else {}

    @property
    def environment(self):
        return {**self.config["environment"], "USER": self.user, "LOGNAME": self.user,
                "HOME": self.config["users"][self.user]["home"], "PWD": self.cwd, "HOSTNAME": self.hostname}

    def run(self, command, result=None):
        result = result if result is not None else analyze(command)
        try:
            tool, *args = arguments(command)
            if tool in OPERATIONS:
                result.operation, handler = OPERATIONS[tool]
                lines = handler(self, tool, args, result)
            elif tool.startswith(("/", "./", "../")):
                result.operation = "launch_attempt"
                lines = self.launch(tool, args, result)
            else:
                raise OperationError("unsupported", "Unsupported program operation")
            if len(lines) > self.policy["max_output_lines"] or any(len(line) > 512 for line in lines):
                raise OperationError("limit_exceeded", "Virtual output exceeds the supported size")
            result.stdout = lines
        except OperationError as error:
            result.outcome = error.outcome
            result.stderr = str(error)
            result.exit_status = 126 if error.outcome == "denied" else 1
            result.changes.clear()
        return result

    def path(self, value):
        if not PATH_TOKEN.fullmatch(value) or ".." in value.split("/"):
            raise OperationError("malformed", "Unsupported virtual path")
        return posixpath.normpath("/" + posixpath.join(self.cwd, value).lstrip("/"))

    def file(self, path):
        record = self.overlay.get("files", {}).get(path)
        if record is not None:
            return record
        source = self.config["filesystem"].get(path)
        if source is None:
            raise OperationError("missing_resource", "Virtual path does not exist")
        content = {"kind": "directory"}
        if "generated" in source:
            content = {"kind": "generated", "value": source["generated"]}
        elif "text" in source:
            content = {"kind": "synthetic", "value": source["text"]}
        return self.file_record(path, source.get("owner", "root"), source.get("group", "root"),
                                source["mode"], content, "personality")

    def file_record(self, path, owner, group, mode, content, source):
        record = {"path": path, "type": "directory" if content["kind"] == "directory" else "file",
                  "owner": owner, "group": group, "mode": mode, "mtime": self.config["timestamp"],
                  "content": content, "provenance": "simulated", "source": source}
        record["size"] = (None if content["kind"] == "opaque" else
                          sum(len(line.encode()) + 1 for line in self.content(record)))
        return record

    def content(self, record):
        item = record["content"]
        if item["kind"] == "generated":
            return self.generated(item["value"])
        return item["value"] if item["kind"] == "synthetic" else []

    def generated(self, key):
        cfg = self.config
        if key == "hostname":
            return [self.hostname]
        if key == "os_release":
            os = cfg["os"]
            return [f'NAME="{os["name"]}"', f'VERSION="{os["release"]}"', f'ID={os["id"]}']
        if key == "cpuinfo":
            return [line for core in range(cfg["cpu"]["cores"]) for line in
                    (f"processor : {core}", "model name : " + cfg["cpu"]["model"], "")]
        if key == "meminfo":
            memory = cfg["memory"]
            return [f"{label}: {memory[field] * 1024} kB" for label, field in
                    (("MemTotal", "total_mib"), ("MemAvailable", "available_mib"), ("SwapTotal", "swap_mib"))]
        if key == "passwd":
            return [f'{name}:x:{spec["uid"]}:{cfg["groups"][spec["group"]]}::{spec["home"]}:{cfg["environment"]["SHELL"]}'
                    for name, spec in cfg["users"].items()]
        if key == "group":
            return [f"{name}:x:{gid}:" for name, gid in cfg["groups"].items()]
        raise OperationError("unsupported", "Unknown generated file")

    def permit(self, record, bits):
        group = self.config["users"][self.user]["group"]
        shift = 6 if record["owner"] == self.user else 3 if record["group"] == group else 0
        if (int(record["mode"], 8) >> shift) & bits != bits:
            raise OperationError("denied", "Virtual permission denied")

    def lookup(self, path):
        parent = posixpath.dirname(path)
        while parent:
            directory = self.file(parent)
            if directory["type"] != "directory":
                raise OperationError("missing_resource", "Virtual ancestor is not a directory")
            self.permit(directory, 1)
            if parent == "/":
                break
            parent = posixpath.dirname(parent)
        return self.file(path)

    def create_file(self, path, content, result, effect):
        parent = posixpath.dirname(path)
        if parent not in self.policy["writable_dirs"]:
            raise OperationError("denied", "Virtual destination is outside writable directories")
        self.permit(self.lookup(parent), 3)
        files = self.overlay.get("files", {})
        if path in files or path in self.config["filesystem"]:
            raise OperationError("denied", "Virtual destination already exists")
        if len(files) >= self.policy["max_resources"]:
            raise OperationError("limit_exceeded", "Virtual file limit reached")
        group = self.config["users"][self.user]["group"]
        record = self.file_record(path, self.user, group, "0644", content, result.operation)
        self.overlay.setdefault("files", {})[path] = record
        result.changes = {"effect": effect}
        return []

    def filesystem(self, tool, args, result):
        count = 10
        if tool in {"head", "tail"} and args[:1] == ["-n"]:
            if len(args) < 2 or not re.fullmatch(r"[0-9]{1,6}", args[1]):
                raise OperationError("malformed", "Expected a positive line count or zero")
            count, args = int(args[1]), args[2:]
            if count > self.policy["max_output_lines"]:
                raise OperationError("limit_exceeded", "Too many requested lines")
        flags, operands = options(args, "lahd" if tool == "ls" else "")
        arity(operands, 0 if tool == "ls" else 1, 1)
        path = self.path(operands[0] if operands else ".")
        result.resource = path
        if tool == "touch":
            if operands[0].endswith("/"):
                raise OperationError("malformed", "Expected a file destination")
            return self.create_file(path, {"kind": "synthetic", "value": []}, result, "synthetic_file_created")
        record = self.lookup(path)
        if tool == "stat":
            size = record["size"] if record["size"] is not None else "unknown"
            return [f"File: {path}", f'Type: {record["type"]}', f"Size: {size}",
                    f'Access: {record["mode"]} {record["owner"]}:{record["group"]}', f'Modify: {record["mtime"]}']
        if tool == "ls":
            entries = [(path, record)]
            if record["type"] == "directory" and "d" not in flags:
                self.permit(record, 5)
                paths = set(self.config["filesystem"]) | self.overlay.get("files", {}).keys()
                entries = [(posixpath.basename(child), self.file(child)) for child in sorted(paths)
                           if child != path and posixpath.dirname(child) == path
                           and ("a" in flags or not posixpath.basename(child).startswith("."))]
                if "a" in flags:
                    entries = [(".", record), ("..", self.file(posixpath.dirname(path))), *entries]
            if "l" not in flags:
                return [name for name, _ in entries]
            return [f'{item["mode"]} {item["owner"]} {item["group"]} '
                    f'{self.size(item["size"], "h" in flags)} {item["mtime"]} {name}' for name, item in entries]
        self.permit(record, 4)
        if record["content"]["kind"] == "opaque":
            result.unknown = "external_content_and_effects"
            raise OperationError("unknown_content", "Virtual file bytes are unavailable")
        if record["type"] != "file":
            raise OperationError("malformed", "Expected a virtual regular file")
        lines = self.content(record)
        if tool == "head":
            return lines[:count]
        if tool == "tail":
            return lines[-count:] if count else []
        return lines

    @staticmethod
    def size(value, human):
        if value is None:
            return "unknown"
        return f"{value / 1024:.1f}K" if human and value >= 1024 else str(value)

    def download(self, tool, args, result):
        result.unknown = "external_content_and_effects"
        destination, url = None, None
        flag = "-o" if tool == "curl" else "-O"
        long_flag = "--output" if tool == "curl" else "--output-document"
        quiet = {"-s", "--silent"} if tool == "curl" else {"-q", "--quiet"}
        for index, arg in enumerate(args):
            if arg in {flag, long_flag} and index + 1 < len(args):
                result.indicator("destination", args[index + 1])
        index = 0
        while index < len(args):
            token = args[index]
            if token in {flag, long_flag} and destination is None and index + 1 < len(args):
                if args[index + 1].endswith("/"):
                    raise OperationError("malformed", "Expected a file destination")
                destination = self.path(args[index + 1])
                index += 1
            elif token not in quiet:
                if url is not None or not URL_TOKEN.fullmatch(token) or not _url_facts(token):
                    raise OperationError("unsupported", "Unsupported download arguments")
                url = token
            index += 1
        if destination is None or url is None:
            raise OperationError("unsupported", "Expected one URL and explicit output path")
        result.resource = destination
        return self.create_file(destination, {"kind": "opaque"}, result, "opaque_file_recorded")

    def processes(self):
        base = [{**item, "started": self.config["timestamp"], "provenance": "simulated", "source": "personality"}
                for item in self.config["processes"]]
        return sorted([*base, *self.overlay.get("processes", {}).values()], key=lambda item: item["pid"])

    def launch(self, tool, args, result):
        path = self.path(tool)
        result.resource = path
        result.indicator("program_path", path)
        result.unknown = "program_behaviour"
        arity(args)
        record = self.lookup(path)
        if (not self.policy["assume_opaque_launch"] or record["content"]["kind"] != "opaque"
                or record["owner"] != self.user):
            raise OperationError("denied", "Virtual launch policy denied this resource")
        self.permit(record, 4)
        # The personality explicitly permits one assumed process for owner-controlled opaque files.
        processes = self.overlay.get("processes", {})
        if len(processes) >= self.policy["max_resources"]:
            raise OperationError("limit_exceeded", "Virtual process limit reached")
        if any(proc["argv"] == [path] for proc in processes.values()):
            raise OperationError("denied", "Virtual process already exists")
        pid = max([self.policy["first_pid"] - 1, *(proc["pid"] for proc in self.processes())]) + 1
        self.overlay.setdefault("processes", {})[str(pid)] = {
            "pid": pid, "ppid": self.policy["launcher_pid"], "user": self.user,
            "program": posixpath.basename(path), "argv": [path], "cwd": self.cwd,
            "started": self.config["timestamp"], "state": "S", "provenance": "simulated", "source": "assumed_launch"}
        result.changes = {"effect": "assumed_process_recorded"}
        return []

    def process(self, tool, args, result):
        processes = self.processes()
        if tool == "pgrep":
            flags, operands = options(args, "alx")
            arity(operands, 1)
            name = operands[0]
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) or {"a", "l"} <= flags:
                raise OperationError("unsupported", "Expected one literal program name and one output format")
            result.resource = name
            rows = [str(proc["pid"]) + (" " + " ".join(proc["argv"]) if "a" in flags else
                    " " + proc["program"] if "l" in flags else "") for proc in processes if proc["program"] == name]
            result.exit_status = 0 if rows else 1
            return rows
        flags, operands = ({"e", "f"}, []) if args == ["aux"] else options(args, "ef")
        arity(operands)
        if "e" not in flags:
            processes = [item for item in processes if item["user"] == self.user]
        if "f" in flags:
            return ["USER PID PPID STAT COMMAND", *(f'{item["user"]} {item["pid"]} {item["ppid"]} '
                    f'{item["state"]} {" ".join(item["argv"])}' for item in processes)]
        return ["PID STAT COMMAND", *(f'{item["pid"]} {item["state"]} {item["program"]}' for item in processes)]

    def identity(self, tool, args, result):
        kernel = self.config["kernel"]
        if tool == "uname":
            flags, operands = options(args, "asnrvmo")
            arity(operands)
            fields = {"s": kernel["name"], "n": self.hostname, "r": kernel["release"], "v": kernel["build"],
                      "m": kernel["machine"], "o": "GNU/Linux"}
            return [" ".join(value for flag, value in fields.items() if flag in (set(fields) if "a" in flags else flags or {"s"}))]
        if tool == "id":
            flags, operands = options(args, "ugn")
            arity(operands, 0, 1)
            user = operands[0] if operands else self.user
            entry = self.config["users"].get(user)
            if entry is None:
                raise OperationError("missing_resource", "Virtual user does not exist")
            group, uid = entry["group"], entry["uid"]
            gid = self.config["groups"][group]
            output = {frozenset(): f"uid={uid}({user}) gid={gid}({group}) groups={gid}({group})",
                      frozenset("u"): str(uid), frozenset("g"): str(gid),
                      frozenset("un"): user, frozenset("gn"): group}.get(frozenset(flags))
            if output is None:
                raise OperationError("unsupported", "Unsupported identity options")
            return [output]
        if tool == "printenv":
            if args:
                for key in args:
                    if key not in self.environment:
                        raise OperationError("missing_resource", "Virtual environment key does not exist")
                return [self.environment[key] for key in args]
        elif tool in {"free", "df"}:
            flags, operands = options(args, "mh")
            arity(operands, 0, 1 if tool == "df" else 0)
            if len(flags) > 1:
                raise OperationError("ambiguous", "Choose one resource unit")
            if operands:
                self.lookup(self.path(operands[0]))
            unit = lambda value: f"{value / 1024:.1f}G" if "h" in flags else str(value if "m" in flags else value * 1024)
            if tool == "free":
                mem = self.config["memory"]
                total, available = mem["total_mib"], mem["available_mib"]
                return ["             total used available", f"Mem: {unit(total)} {unit(total-available)} {unit(available)}",
                        f'Swap: {unit(mem["swap_mib"])} 0 {unit(mem["swap_mib"])}']
            disk = self.config["disk"]
            total, used = disk["total_mib"], disk["used_mib"]
            return ["Filesystem Size Used Avail Mounted on", f'{disk["device"]} {unit(total)} {unit(used)} {unit(total-used)} /']
        arity(args)
        if tool in {"env", "printenv"}:
            return [f"{key}={value}" for key, value in sorted(self.environment.items())]
        if tool == "lscpu":
            cpu = self.config["cpu"]
            return [f'Architecture: {kernel["machine"]}', f'CPU(s): {cpu["cores"]}', f'Model name: {cpu["model"]}']
        return [{"hostname": self.hostname, "whoami": self.user, "pwd": self.cwd, "date": self.config["timestamp"]}[tool]]


# Registry entries bind a command family to its evidence class and shared handler.
OPERATIONS = {
    **dict.fromkeys(("hostname", "uname", "id", "whoami", "pwd", "env", "printenv", "date", "lscpu", "free", "df"),
                    ("host_inspection", VirtualHost.identity)),
    **dict.fromkeys(("ls", "stat", "cat", "head", "tail"), ("filesystem_inspection", VirtualHost.filesystem)),
    "touch": ("filesystem_change", VirtualHost.filesystem),
    **dict.fromkeys(("ps", "pgrep"), ("process_inspection", VirtualHost.process)),
    **dict.fromkeys(("curl", "wget"), ("download_attempt", VirtualHost.download)),
}
