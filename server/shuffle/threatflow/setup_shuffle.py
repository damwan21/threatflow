"""Tạo/cập nhật workflow Shuffle "ThreatFlow IOC Sync" (Webhook từ OpenCTI + lịch 5 phút -> sync_iocs.py).

Chạy: python3 setup_shuffle.py   (in ra webhook URL để cấu hình notifier trong OpenCTI)
"""
import json
import pathlib
import re
import uuid

import requests

HERE = pathlib.Path(__file__).resolve().parent
CRED = (HERE / "../../CREDENTIALS.txt").read_text()
HOST = "<SERVER_IP>"
SHUFFLE = "http://localhost:3001/api/v1"
NAME = "ThreatFlow IOC Sync"


def cred(pattern):
    return re.search(pattern, CRED, re.M).group(1)


KEY = cred(r"^SHUFFLE API key:\s*(\S+)")
H = {"Authorization": "Bearer " + KEY}

code = (HERE / "sync_iocs.py").read_text()
for k, v in {"__HOST__": HOST,
             "__OCTI_TOKEN__": cred(r"^OPENCTI API token:\s*(\S+)"),
             "__WAPI_USER__": cred(r"^WAZUH API.*user:\s*(\S+)"),
             "__WAPI_PASS__": cred(r"^WAZUH API.*pass:\s*(\S+)")}.items():
    code = code.replace(k, v)

apps = requests.get(SHUFFLE + "/apps", headers=H, timeout=30).json()
tools = next(a for a in apps if a["name"] == "Shuffle Tools")

wf = next((w for w in requests.get(SHUFFLE + "/workflows", headers=H, timeout=30).json() if w["name"] == NAME), None)
if not wf:
    wf = requests.post(SHUFFLE + "/workflows", headers=H, timeout=30, json={
        "name": NAME, "description": "OpenCTI -> chuẩn hoá thành CDB list -> Wazuh API (ThreatFlow bước 2-3)"}).json()
wf_id = wf["id"]

# Giữ nguyên id cũ khi chạy lại để webhook URL không đổi
old = {a.get("label"): a["id"] for a in wf.get("actions") or []}
old.update({t.get("label"): t["id"] for t in wf.get("triggers") or []})
action_id = old.get("sync_iocs_to_wazuh", str(uuid.uuid4()))
hook_id = old.get("opencti_webhook", str(uuid.uuid4()))
sched_id = old.get("reconcile_5min", str(uuid.uuid4()))
hook_url = "http://%s:3001/api/v1/hooks/webhook_%s" % (HOST, hook_id)

action = {
    "app_name": tools["name"], "app_version": tools["app_version"], "app_id": tools["id"],
    "name": "execute_python", "label": "sync_iocs_to_wazuh", "id": action_id,
    "environment": "Shuffle", "is_valid": True, "isStartNode": True,
    "parameters": [{"name": "code", "value": code, "multiline": True, "required": True}],
    "position": {"x": 400, "y": 200},
}
webhook = {
    "app_name": "Webhook", "app_version": "1.0.0", "trigger_type": "WEBHOOK", "name": "Webhook",
    "label": "opencti_webhook", "id": hook_id, "status": "running", "environment": "Shuffle",
    "is_valid": True, "description": "OpenCTI notifier gọi khi có Indicator mới (score >= 70)",
    "parameters": [{"name": "url", "value": hook_url}, {"name": "tmp", "value": ""},
                   {"name": "auth_headers", "value": ""}, {"name": "custom_response_body", "value": ""},
                   {"name": "await_response", "value": "v1"}],
    "position": {"x": 100, "y": 100},
}
schedule = {
    "app_name": "Schedule", "app_version": "1.0.0", "trigger_type": "SCHEDULE", "name": "Schedule",
    "label": "reconcile_5min", "id": sched_id, "status": "running", "environment": "Shuffle",
    "is_valid": True, "description": "Đối soát định kỳ: gỡ IOC hết hạn/thu hồi, bù webhook bị lỡ",
    "parameters": [{"name": "cron", "value": "300"}, {"name": "execution_argument", "value": ""}],
    "position": {"x": 100, "y": 300},
}
wf.update({
    "actions": [action], "triggers": [webhook, schedule], "start": action_id, "is_valid": True,
    "branches": [{"id": str(uuid.uuid4()), "source_id": hook_id, "destination_id": action_id},
                 {"id": str(uuid.uuid4()), "source_id": sched_id, "destination_id": action_id}],
})
r = requests.put(SHUFFLE + "/workflows/" + wf_id, headers=H, json=wf, timeout=30)
print("save workflow:", r.status_code, r.text[:200])

r = requests.post(SHUFFLE + "/hooks/new", headers=H, timeout=30, json={
    "name": "opencti_webhook", "type": "webhook", "id": hook_id, "workflow": wf_id, "start": action_id,
    "environment": "Shuffle", "auth": "", "custom_response": "", "version": "v1", "version_timeout": 15})
print("start webhook:", r.status_code, r.text[:200])

r = requests.post(SHUFFLE + "/workflows/%s/schedule" % wf_id, headers=H, timeout=30, json={
    "name": "reconcile_5min", "frequency": "300", "execution_argument": "", "environment": "Shuffle",
    "id": sched_id, "start": action_id})
print("start schedule:", r.status_code, r.text[:200])

print(json.dumps({"workflow_id": wf_id, "webhook_url": hook_url}))
