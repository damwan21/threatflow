"""OpenCTI: notifier "Generic webhook" -> Shuffle + live trigger khi có Indicator mới score >= 70 (ThreatFlow bước 2).

Chạy: python3 setup_trigger.py <shuffle_webhook_url>
"""
import json
import pathlib
import re
import sys

import requests

CRED = (pathlib.Path(__file__).resolve().parent / "../../CREDENTIALS.txt").read_text()
TOKEN = re.search(r"^OPENCTI API token:\s*(\S+)", CRED, re.M).group(1)
# OpenCTI không báo cho user về hành động của chính user đó; admin (UI + connector) tạo IOC,
# nên trigger phải thuộc 1 tài khoản khác: shuffle-soar (nhóm Connectors).
SOAR_TOKEN = re.search(r"^OPENCTI shuffle-soar token:\s*(\S+)", CRED, re.M).group(1)
GQL = "http://localhost:8080/graphql"
WEBHOOK_CONNECTOR = "08f9f00f-4e52-4466-ae27-be9fa9813a88"  # "Generic webhook" có sẵn trong OpenCTI
NAME = "ThreatFlow -> Shuffle SOAR"


def gql(query, variables=None, token=TOKEN):
    r = requests.post(GQL, json={"query": query, "variables": variables or {}},
                      headers={"Authorization": "Bearer " + token}, timeout=30).json()
    if "errors" in r:
        raise SystemExit(r["errors"])
    return r["data"]


url = sys.argv[1]
template = '{"source": "opencti", "event": "indicator-created", "content": <%- JSON.stringify(content) %>}'
config = json.dumps({"verb": "POST", "url": url, "template": template,
                     "headers": [{"attribute": "Content-Type", "value": "application/json"}]})

# Chạy lại = xoá trigger + notifier cũ rồi tạo mới (patch cấu hình notifier không được OpenCTI hỗ trợ)
for token in (TOKEN, SOAR_TOKEN):
    for t in gql('{ triggersKnowledge(first: 100) { edges { node { id name } } } }', token=token)["triggersKnowledge"]["edges"]:
        if t["node"]["name"] == NAME:
            gql("mutation($id: ID!) { triggerKnowledgeDelete(id: $id) }", {"id": t["node"]["id"]}, token=token)
for n in gql("{ notifiers { edges { node { id name } } } }")["notifiers"]["edges"]:
    if n["node"]["name"] == NAME:
        gql("mutation($id: ID!) { notifierDelete(id: $id) }", {"id": n["node"]["id"]})

soar_id = gql("{ me { id } }", token=SOAR_TOKEN)["me"]["id"]
notifier_id = gql("mutation($i: NotifierAddInput!) { notifierAdd(input: $i) { id } }", {"i": {
    "name": NAME, "description": "Gửi webhook sang Shuffle khi có IOC mới",
    "notifier_connector_id": WEBHOOK_CONNECTOR, "notifier_configuration": config,
    "authorized_members": [{"id": soar_id, "access_right": "view"}]}})["notifierAdd"]["id"]

filters = json.dumps({"mode": "and", "filterGroups": [], "filters": [
    {"key": ["entity_type"], "values": ["Indicator"], "operator": "eq", "mode": "or"},
    {"key": ["x_opencti_score"], "values": ["70"], "operator": "gte", "mode": "or"}]})
gql("mutation($i: TriggerLiveAddInput!) { triggerKnowledgeLiveAdd(input: $i) { id } }", {"i": {
    "name": NAME, "description": "Indicator mới có Threat Score >= 70 -> Shuffle đồng bộ xuống Wazuh",
    "event_types": ["create"], "notifiers": [notifier_id], "instance_trigger": False, "filters": filters}},
    token=SOAR_TOKEN)
print("notifier", notifier_id, "-> trigger ready")
