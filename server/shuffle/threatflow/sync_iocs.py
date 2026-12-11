# ThreatFlow SOAR step: OpenCTI -> CDB list -> Wazuh (chạy trong Shuffle Tools / execute_python).
# Không dùng ký tự đô-la hay ngoặc nhọn đôi: Shuffle coi đó là biến/template.
# Các giá trị __X__ được setup-shuffle.sh thay bằng thông tin trong CREDENTIALS.txt.
import datetime
import ipaddress
import json

import requests
import urllib3

urllib3.disable_warnings()

OPENCTI = "http://__HOST__:8080/graphql"
OPENCTI_TOKEN = "__OCTI_TOKEN__"
WAZUH = "https://__HOST__:55000"
WAZUH_USER = "__WAPI_USER__"
WAZUH_PASS = "__WAPI_PASS__"
MIN_SCORE = 70
# Tài sản cần bảo vệ: không bao giờ phân phối xuống máy trạm để chặn
ALLOW_IPS = {"__HOST__", "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"}
ALLOW_DOMAINS = {"google.com", "microsoft.com", "windowsupdate.com", "wazuh.com", "github.com"}


def fetch_indicators():
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    filters = ('{mode: and, filterGroups: [], filters: ['
               '{key: ["x_opencti_score"], values: ["' + str(MIN_SCORE) + '"], operator: gte},'
               '{key: ["revoked"], values: ["false"]},'
               '{key: ["valid_until"], values: ["' + now + '"], operator: gt}]}')
    after, out = None, []
    while True:
        cursor = ', after: ' + json.dumps(after) if after else ''
        q = ('query { indicators(first: 500' + cursor + ', filters: ' + filters + ') {'
             ' edges { node { name x_opencti_score x_opencti_main_observable_type } }'
             ' pageInfo { hasNextPage endCursor } } }')
        r = requests.post(OPENCTI, json={"query": q}, headers={"Authorization": "Bearer " + OPENCTI_TOKEN}, timeout=60)
        r.raise_for_status()
        body = r.json()
        if "errors" in body:
            raise RuntimeError(body["errors"])
        page = body["data"]["indicators"]
        out += [e["node"] for e in page["edges"]]
        if not page["pageInfo"]["hasNextPage"]:
            return out
        after = page["pageInfo"]["endCursor"]


def build_lists(indicators):
    ips, domains = {}, {}
    for i in indicators:
        kind, value, score = i["x_opencti_main_observable_type"], i["name"].strip().lower(), i["x_opencti_score"]
        if kind in ("IPv4-Addr", "IPv6-Addr"):
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                continue
            if ip.is_global and str(ip) not in ALLOW_IPS:
                ips[str(ip)] = max(score, ips.get(str(ip), 0))
        elif kind == "Domain-Name":
            if not any(value == d or value.endswith("." + d) for d in ALLOW_DOMAINS):
                domains[value] = max(score, domains.get(value, 0))

    def cdb(d):
        # Khoá có dấu ":" (IPv6) phải đặt trong ngoặc kép
        return "".join(('"' + k + '"' if ":" in k else k) + ":" + str(v) + "\n" for k, v in sorted(d.items()))

    return cdb(ips) or "threatflow-placeholder:0\n", cdb(domains) or "threatflow-placeholder:0\n"


def push_to_wazuh(lists):
    token = requests.post(WAZUH + "/security/user/authenticate?raw=true", auth=(WAZUH_USER, WAZUH_PASS),
                          verify=False, timeout=30).text
    h = {"Authorization": "Bearer " + token}
    changed = []
    for name, content in lists.items():
        cur = requests.get(WAZUH + "/lists/files/" + name + "?raw=true", headers=h, verify=False, timeout=30)
        if cur.ok and cur.text == content:
            continue
        r = requests.put(WAZUH + "/lists/files/" + name + "?overwrite=true", data=content.encode(),
                         headers=dict(h, **{"Content-Type": "application/octet-stream"}), verify=False, timeout=30)
        r.raise_for_status()
        changed.append(name)
    if changed:
        # Nạp lại ruleset + CDB list mà không cần restart manager
        requests.put(WAZUH + "/manager/analysisd/reload", headers=h, verify=False, timeout=30).raise_for_status()
    return changed


indicators = fetch_indicators()
ip_list, domain_list = build_lists(indicators)
changed = push_to_wazuh({"threatflow-ip": ip_list, "threatflow-domain": domain_list})
print(json.dumps({
    "indicators_from_opencti": len(indicators),
    "ip_iocs": ip_list.count("\n"),
    "domain_iocs": domain_list.count("\n"),
    "lists_updated": changed,
    "synced_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}))
