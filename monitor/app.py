"""ThreatFlow monitor: read-only operations board.

Serves one page plus /api/state, a JSON snapshot read live from the running
system. Every figure on the board comes from one of these calls; when a call
fails the section reports the error and the page shows it as unavailable
rather than as a zero.

Sources, all local to this host:
  docker ps                         container health
  docker exec <manager> cat ...     CDB list sizes actually distributed
  Wazuh API :55000                  agent inventory and connection summary
  alerts.json inside the manager    ThreatFlow alerts and enforcement results
  OpenCTI GraphQL :8080             indicator count held in the knowledge base

The Wazuh and OpenCTI helpers are the same three calls server/tf.py makes.
They are copied rather than imported because tf.py dispatches a CLI at import
time; if that ever changes, import them instead.

Run:  nohup python3 monitor/app.py >> monitor/monitor.log 2>&1 &
Stop: pkill -f monitor/app.py
"""
import base64
import concurrent.futures
import datetime
import functools
import http.server
import json
import pathlib
import re
import secrets
import socketserver
import subprocess
import threading
import time

import requests
import urllib3

urllib3.disable_warnings()

HERE = pathlib.Path(__file__).resolve().parent
SERVER_DIR = HERE.parent / "server"
CRED_FILE = SERVER_DIR / "CREDENTIALS.txt"
AUTH_FILE = HERE / "monitor-credentials.txt"
WAZUH = "https://localhost:55000"
OPENCTI = "http://localhost:8080/graphql"
MANAGER = "wazuh-wazuh.manager-1"
PORT = 8085
BLOCK_TTL = 900          # seconds; matches the active-response timeout
CACHE_SECONDS = 8        # a browser polling faster than this is served the cache
ALERT_TAIL = 400         # alert lines scanned per refresh


def cred(pattern):
    return re.search(pattern, CRED_FILE.read_text(), re.M).group(1)


def sh(*cmd, timeout=25):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


_token = {"value": None, "at": 0.0}


def wazuh_token():
    """Wazuh tokens last 15 minutes; re-authenticating per call cost ~2 s a refresh."""
    if _token["value"] and time.time() - _token["at"] < 600:
        return _token["value"]
    _token["value"] = requests.post(
        WAZUH + "/security/user/authenticate?raw=true", verify=False, timeout=20,
        auth=(cred(r"^WAZUH API.*user:\s*(\S+)"), cred(r"^WAZUH API.*pass:\s*(\S+)"))).text
    _token["at"] = time.time()
    return _token["value"]


def wazuh(method, path, **kw):
    token = wazuh_token()
    r = requests.request(method, WAZUH + path, headers={"Authorization": "Bearer " + token},
                         verify=False, timeout=20, **kw)
    r.raise_for_status()
    return r.json()


def section(fn):
    """Each block reports its own failure; one dead service must not blank the board."""
    @functools.wraps(fn)
    def wrapped(*a, **kw):
        try:
            return fn(*a, **kw)
        except Exception as exc:                                  # noqa: BLE001
            return {"error": "%s: %s" % (type(exc).__name__, str(exc)[:200])}
    return wrapped


@section
def containers():
    rows = []
    for line in sh("docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}").splitlines():
        name, _, status = line.partition("\t")
        if not name:
            continue
        if name.startswith(("wazuh-", "opencti-", "shuffle-")):
            state = "up" if status.startswith("Up") else "down"
            if "unhealthy" in status:
                state = "unhealthy"
            rows.append({"name": name, "status": status, "state": state})
    rows.sort(key=lambda r: r["name"])
    return {"items": rows}


@section
def cdb_lists():
    # one exec for both lists: each docker exec into the manager costs about a second
    raw = sh("docker", "exec", MANAGER, "sh", "-c",
             "for f in threatflow-ip threatflow-domain; do "
             "grep -vc placeholder /var/ossec/etc/lists/$f || echo x; done").split()
    out = {}
    for name, value in zip(("threatflow-ip", "threatflow-domain"), raw + ["x", "x"]):
        out[name] = int(value) if value.isdigit() else None
    return {"counts": out}


@section
def agents():
    items = wazuh("GET", "/agents?select=id,name,ip,status,version,os.name,group,"
                         "group_config_status,lastKeepAlive&q=id!=000")["data"]["affected_items"]
    summary = wazuh("GET", "/agents/summary/status")["data"]["connection"]
    return {"items": items, "summary": summary}


def _parse_ts(value):
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        return None


@section
def alerts():
    lines = sh("docker", "exec", MANAGER, "sh", "-c",
               "grep -a '\"threatflow' /var/ossec/logs/alerts/alerts.json | tail -%d" % ALERT_TAIL).splitlines()
    parsed = []
    for line in lines:
        try:
            a = json.loads(line)
        except ValueError:
            continue
        if a.get("agent", {}).get("id") == "000":   # synthetic events from build time
            continue
        rule = a.get("rule", {})
        tf = a.get("data", {}).get("threatflow", {})
        eventdata = a.get("data", {}).get("win", {}).get("eventdata", {})
        at = _parse_ts(a.get("timestamp", ""))
        detect = None
        if eventdata.get("utcTime") and at:
            try:
                ev = datetime.datetime.strptime(eventdata["utcTime"], "%Y-%m-%d %H:%M:%S.%f") \
                    .replace(tzinfo=datetime.timezone.utc)
                detect = round((at - ev).total_seconds(), 1)
            except ValueError:
                detect = None
        parsed.append({
            "ts": a.get("timestamp", "")[:19].replace("T", " "),
            "epoch": at.timestamp() if at else None,
            "agent": a.get("agent", {}).get("name", ""),
            "agent_id": a.get("agent", {}).get("id", ""),
            "rule": str(rule.get("id", "")),
            "level": rule.get("level"),
            "description": rule.get("description", ""),
            "image": eventdata.get("image") or tf.get("image") or "",
            "action": tf.get("action", ""),
            "type": tf.get("type", ""),
            "value": tf.get("value", ""),
            "status": tf.get("status", ""),
            "reason": tf.get("reason", ""),
            "detect_seconds": detect,
        })
    parsed.reverse()                                   # newest first

    detects = [a["detect_seconds"] for a in parsed if a["rule"] in ("100200", "100201")
               and a["detect_seconds"] is not None]
    detects.sort()
    median = detects[len(detects) // 2] if detects else None

    now = time.time()
    held = {}
    for a in sorted([x for x in parsed if x["epoch"]], key=lambda x: x["epoch"]):
        if a["rule"] != "100210" or not a["value"]:
            continue
        if a["action"] == "block":
            held[a["value"]] = a
        elif a["action"] in ("unblock", "kill+quarantine"):
            held.pop(a["value"], None)
    active = [{"value": v, "type": a["type"], "agent": a["agent"],
               "expires_in": int(BLOCK_TTL - (now - a["epoch"]))}
              for v, a in held.items() if now - a["epoch"] < BLOCK_TTL]
    active.sort(key=lambda b: b["expires_in"])

    by_rule = {}
    for a in parsed:
        if a["rule"]:
            by_rule[a["rule"]] = by_rule.get(a["rule"], 0) + 1

    by_agent = {}
    for a in parsed:
        if a["rule"] in ("100200", "100201") and a["agent"]:
            by_agent[a["agent"]] = by_agent.get(a["agent"], 0) + 1
    top_agents = sorted(({"agent": k, "matches": v} for k, v in by_agent.items()),
                        key=lambda r: -r["matches"])[:6]

    # twelve one-hour buckets, oldest first, labelled with the hour they cover
    buckets = []
    hour_now = int(now // 3600)
    for i in range(11, -1, -1):
        start = (hour_now - i) * 3600
        label = datetime.datetime.fromtimestamp(start, datetime.timezone.utc).strftime("%H:00")
        buckets.append({"hour": label, "start": start, "matches": 0, "enforced": 0})
    for a in parsed:
        if not a["epoch"]:
            continue
        idx = 11 - (hour_now - int(a["epoch"] // 3600))
        if 0 <= idx < 12:
            if a["rule"] in ("100200", "100201"):
                buckets[idx]["matches"] += 1
            elif a["rule"] == "100210":
                buckets[idx]["enforced"] += 1

    return {
        "items": parsed[:40],
        "by_rule": by_rule,
        "by_hour": buckets,
        "top_agents": top_agents,
        "counts": {
            "matches": sum(1 for a in parsed if a["rule"] in ("100200", "100201")),
            "enforced": sum(1 for a in parsed if a["rule"] == "100210"),
            "refused": sum(1 for a in parsed if a["rule"] == "100211"),
            "scanned": len(parsed),
        },
        "detect_median_seconds": median,
        "detect_samples": len(detects),
        "active_blocks": active,
    }


@section
def opencti():
    token = cred(r"^OPENCTI API token:\s*(\S+)")
    q = "{ indicators { pageInfo { globalCount } } }"
    r = requests.post(OPENCTI, json={"query": q}, headers={"Authorization": "Bearer " + token},
                      timeout=20)
    r.raise_for_status()
    body = r.json()
    if "errors" in body:
        raise RuntimeError(body["errors"][0].get("message", "graphql error"))
    return {"indicators": body["data"]["indicators"]["pageInfo"]["globalCount"]}


def snapshot():
    started = time.time()
    # the five reads are independent and each is dominated by waiting, so they run
    # together: in series the board took about six seconds to collect.
    jobs = {"containers": containers, "lists": cdb_lists, "agents": agents,
            "alerts": alerts, "opencti": opencti}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {key: pool.submit(fn) for key, fn in jobs.items()}
        state = {key: f.result() for key, f in futures.items()}
    state["generated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    state["block_ttl_seconds"] = BLOCK_TTL
    state["collected_in_ms"] = int((time.time() - started) * 1000)
    return state


_cache = {"at": 0.0, "data": None}
_lock = threading.Lock()


def cached_snapshot():
    with _lock:
        if _cache["data"] is None or time.time() - _cache["at"] > CACHE_SECONDS:
            _cache["data"] = snapshot()
            _cache["at"] = time.time()
        return _cache["data"]


def auth_header():
    """One account, generated once and written next to this file."""
    if AUTH_FILE.exists():
        user, _, password = AUTH_FILE.read_text().strip().partition(":")
    else:
        user, password = "threatflow", secrets.token_urlsafe(9)
        AUTH_FILE.write_text("%s:%s\n" % (user, password))
        AUTH_FILE.chmod(0o600)
    return "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()


EXPECTED_AUTH = auth_header()


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "threatflow-monitor"

    def _send(self, code, body, ctype, extra=None):
        payload = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):                                   # noqa: N802
        if not secrets.compare_digest(self.headers.get("Authorization", ""), EXPECTED_AUTH):
            self._send(401, "authentication required\n", "text/plain; charset=utf-8",
                       {"WWW-Authenticate": 'Basic realm="ThreatFlow monitor"'})
            return
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/state":
            self._send(200, json.dumps(cached_snapshot()), "application/json; charset=utf-8")
        else:
            self._send(404, "not found\n", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    print("monitor on :%d, credentials in %s" % (PORT, AUTH_FILE), flush=True)
    Server(("0.0.0.0", PORT), Handler).serve_forever()
