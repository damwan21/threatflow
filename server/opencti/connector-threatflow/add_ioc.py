"""Thêm (hoặc xoá với --delete) 1 IOC vào OpenCTI như analyst làm trên UI. Dùng khi demo / kiểm thử.

python3 add_ioc.py 188.184.67.127 [score]      python3 add_ioc.py --delete 188.184.67.127
"""
import ipaddress
import pathlib
import re
import sys

import requests

CRED = (pathlib.Path(__file__).resolve().parent / "../../CREDENTIALS.txt").read_text()
TOKEN = re.search(r"^OPENCTI API token:\s*(\S+)", CRED, re.M).group(1)
H = {"Authorization": "Bearer " + TOKEN}
GQL = "http://localhost:8080/graphql"


def gql(query, variables):
    r = requests.post(GQL, json={"query": query, "variables": variables}, headers=H, timeout=30).json()
    if "errors" in r:
        raise SystemExit(r["errors"])
    return r["data"]


args = sys.argv[1:]
if args[0] == "--delete":
    found = gql("query($s: String) { indicators(search: $s, first: 10) { edges { node { id name } } } }", {"s": args[1]})
    for e in found["indicators"]["edges"]:
        if e["node"]["name"] == args[1]:
            gql("mutation($id: ID!) { indicatorDelete(id: $id) }", {"id": e["node"]["id"]})
            print("deleted", e["node"]["name"])
    sys.exit()

value, score = args[0], int(args[1]) if len(args) > 1 else 95
try:
    obs = "IPv6-Addr" if ipaddress.ip_address(value).version == 6 else "IPv4-Addr"
except ValueError:
    obs = "Domain-Name"
pattern = "[%s:value = '%s']" % (obs.lower(), value)
res = gql("mutation($i: IndicatorAddInput!) { indicatorAdd(input: $i) { id name x_opencti_score } }", {"i": {
    "name": value, "pattern": pattern, "pattern_type": "stix", "x_opencti_main_observable_type": obs,
    "x_opencti_score": score, "description": "Lab IOC thêm bởi analyst ThreatFlow (C2 quan sát được khi chạy mẫu trong lab)"}})
print(res["indicatorAdd"])
