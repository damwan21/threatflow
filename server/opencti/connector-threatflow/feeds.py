"""ThreatFlow CTI Aggregator: pull public IOC feeds, normalize, dedupe, score, store as OpenCTI Indicators.

Score = độ tin cậy nguồn (cao nhất trong các nguồn) + 5 điểm cho mỗi nguồn độc lập xác nhận thêm (tối đa 100).
"""
import ipaddress
import json
import os
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from pycti import OpenCTIApiClient

OPENCTI_URL = os.environ["OPENCTI_URL"]
OPENCTI_TOKEN = os.environ["OPENCTI_TOKEN"]
INTERVAL = int(os.environ.get("INTERVAL_SECONDS", "3600"))
TTL_DAYS = int(os.environ.get("IOC_TTL_DAYS", "7"))
DEMO_FILE = os.environ.get("DEMO_FILE", "/opt/threatflow/demo-iocs.json")

# (tên nguồn, độ tin cậy 0-100)
FEODO = ("abuse.ch Feodo Tracker", 90)
ET = ("Emerging Threats Compromised IPs", 75)
IPSUM = ("IPsum level 7", 75)
OPENPHISH = ("OpenPhish", 80)


def fetch(url):
    r = requests.get(url, timeout=30)
    r.raise_for_status()
    return r.text


def text_lines(body):
    return [l.strip() for l in body.splitlines() if l.strip() and not l.startswith("#")]


def normalize(kind, value):
    """Return canonical value or None if invalid/not public."""
    value = value.strip()
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        return str(ip) if ip.is_global else None
    host = value.lower().rstrip(".")
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        return None
    return host if "." in host else None


def collect():
    iocs = {}  # (kind, value) -> {"sources": {name: reliability}, "desc": [...]}

    def add(kind, raw, source, desc=""):
        value = normalize(kind, raw)
        if not value:
            return
        e = iocs.setdefault((kind, value), {"sources": {}, "desc": []})
        e["sources"][source[0]] = source[1]
        if desc:
            e["desc"].append(desc)

    feeds = [
        (FEODO, lambda: [
            ("ip", x["ip_address"], f"{x['malware']} C2, last online {x.get('last_online')}")
            for x in json.loads(fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))]),
        (ET, lambda: [("ip", l, "") for l in text_lines(
            fetch("https://rules.emergingthreats.net/blockrules/compromised-ips.txt"))]),
        (IPSUM, lambda: [("ip", l.split()[0], "listed on >=7 blacklists") for l in text_lines(
            fetch("https://raw.githubusercontent.com/stamparm/ipsum/master/levels/7.txt"))]),
        (OPENPHISH, lambda: [("domain", urlparse(l).hostname or "", f"phishing URL {l}")
                             for l in text_lines(fetch("https://openphish.com/feed.txt"))]),
    ]
    for source, load in feeds:
        try:
            items = load()
        except Exception as e:  # một feed lỗi không được làm hỏng cả lần chạy
            print(f"[WARN] feed {source[0]} failed: {e}", flush=True)
            continue
        for kind, raw, desc in items:
            add(kind, raw, source, desc)
        print(f"[INFO] {source[0]}: {len(items)} records", flush=True)

    if os.path.exists(DEMO_FILE):
        for x in json.load(open(DEMO_FILE)):
            add(x["type"], x["value"], ("ThreatFlow Lab (test fixture)", x.get("reliability", 95)), x.get("description", ""))
    return iocs


def score(sources):
    return min(100, max(sources.values()) + 5 * (len(sources) - 1))


def main():
    api = OpenCTIApiClient(OPENCTI_URL, OPENCTI_TOKEN, log_level="warning")
    author = api.identity.create(type="Organization", name="ThreatFlow CTI Aggregator")
    labels = {k: api.label.create(value=v, color=c)["id"] for k, v, c in
              [("ip", "threatflow-ip", "#d32f2f"), ("domain", "threatflow-domain", "#f57c00")]}
    while True:
        start = time.time()
        iocs = collect()
        now = datetime.now(timezone.utc)
        until = (now + timedelta(days=TTL_DAYS)).isoformat()
        for (kind, value), e in iocs.items():
            if kind == "ip":
                obs = "IPv6-Addr" if ":" in value else "IPv4-Addr"
                pattern = f"[{obs.lower()}:value = '{value}']"
            else:
                obs, pattern = "Domain-Name", f"[domain-name:value = '{value}']"
            s = score(e["sources"])
            api.indicator.create(
                name=value,
                description=f"Sources: {', '.join(e['sources'])}. Score {s} = max reliability "
                            f"{max(e['sources'].values())} + 5 x {len(e['sources']) - 1} corroborating source(s). "
                            + "; ".join(e["desc"][:3]),
                pattern_type="stix",
                pattern=pattern,
                x_opencti_main_observable_type=obs,
                x_opencti_score=s,
                valid_from=now.isoformat(),
                valid_until=until,
                createdBy=author["id"],
                objectLabel=[labels[kind]],
                update=True,
            )
        print(f"[INFO] upserted {len(iocs)} indicators in {time.time() - start:.0f}s", flush=True)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
