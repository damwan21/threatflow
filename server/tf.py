"""ThreatFlow - công cụ vận hành & kiểm thử phía server.

python3 tf.py status                     sức khoẻ hệ thống + số IOC đang phân phối
python3 tf.py agents                     máy trạm: trạng thái, heartbeat, nhóm, cấu hình đã đồng bộ chưa
python3 tf.py has <ip|domain>            IOC có trong danh sách phân phối (CDB list) không
python3 tf.py add-ioc <ip|domain> [score] / del-ioc <ip|domain>   như analyst thao tác trên OpenCTI
python3 tf.py sync                       ép Shuffle đồng bộ OpenCTI -> Wazuh ngay
python3 tf.py alerts [n]                 n alert ThreatFlow gần nhất (kèm độ trễ phát hiện)
python3 tf.py block <agent_id> <ip|domain>     lệnh khẩn cấp SOC -> máy trạm (chặn ngay)
python3 tf.py unblock <agent_id> <ip|domain>   lệnh khẩn cấp SOC -> máy trạm (gỡ chặn ngay)
python3 tf.py reset-lab                  xoá IOC thử của lab (thêm bằng add-ioc) khỏi OpenCTI và đồng bộ lại Wazuh
"""
import datetime
import ipaddress
import json
import pathlib
import re
import subprocess
import sys

import requests
import urllib3

urllib3.disable_warnings()
HERE = pathlib.Path(__file__).resolve().parent
CRED = (HERE / "CREDENTIALS.txt").read_text()
WAZUH = "https://localhost:55000"
HOOK = None  # Shuffle webhook URL, read from CREDENTIALS.txt ("SHUFFLE webhook: <url>", printed by setup_shuffle.py)
MANAGER = "wazuh-wazuh.manager-1"


def cred(p):
    return re.search(p, CRED, re.M).group(1)


HOOK = cred(r"^SHUFFLE webhook:\s*(\S+)")


def wazuh(method, path, **kw):
    token = requests.post(WAZUH + "/security/user/authenticate?raw=true", verify=False, timeout=30,
                          auth=(cred(r"^WAZUH API.*user:\s*(\S+)"), cred(r"^WAZUH API.*pass:\s*(\S+)"))).text
    r = requests.request(method, WAZUH + path, headers={"Authorization": "Bearer " + token}, verify=False, timeout=30, **kw)
    r.raise_for_status()
    return r.json()


def sh(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def list_has(value):
    name = "threatflow-ip" if is_ip(value) else "threatflow-domain"
    key = '"%s"' % value if ":" in value else value
    return any(l.split(":")[0] == key or l.startswith(key + ":")
               for l in sh("docker", "exec", MANAGER, "cat", "/var/ossec/etc/lists/" + name).splitlines())


def status():
    print(sh("docker", "ps", "--format", "{{.Names}}\t{{.Status}}"))
    for name in ("threatflow-ip", "threatflow-domain"):
        n = sh("docker", "exec", MANAGER, "grep", "-vc", "placeholder", "/var/ossec/etc/lists/" + name).strip()
        print("%-18s %s IOC đang phân phối" % (name, n))
    print("agents:", json.dumps(wazuh("GET", "/agents/summary/status")["data"]["connection"]))


def agents():
    items = wazuh("GET", "/agents?select=id,name,ip,status,version,os.name,group,group_config_status,lastKeepAlive"
                         "&q=id!=000")["data"]["affected_items"]
    for a in items:
        print("%(id)s  %(name)-20s %(ip)-15s %(status)-14s" % a,
              a.get("version"), a.get("os", {}).get("name"), "group=%s" % a.get("group"),
              "config=%s" % a.get("group_config_status"), "lastKeepAlive=%s" % a.get("lastKeepAlive"))
    if not items:
        print("Chưa có máy trạm nào đăng ký.")


def alerts(n=10):
    lines = sh("docker", "exec", MANAGER, "grep", "-a", '"threatflow', "/var/ossec/logs/alerts/alerts.json").splitlines()
    real = [a for a in map(json.loads, lines) if a.get("agent", {}).get("id") != "000"]  # bỏ event giả lập lúc dựng hệ thống
    for a in real[-n:]:
        r, ed = a["rule"], a.get("data", {}).get("win", {}).get("eventdata", {})
        extra = ""
        if ed.get("utcTime"):  # thời điểm Sysmon ghi nhận trên máy trạm -> thời điểm server sinh alert
            ev = datetime.datetime.strptime(ed["utcTime"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc)
            al = datetime.datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
            extra = "  [detect %.1fs]" % (al - ev).total_seconds()
        print(a["timestamp"][:19], a.get("agent", {}).get("name", ""), r["id"], "L%s" % r["level"], r["description"] + extra)


def directive(agent_id, value, unblock=False):
    data = {"destinationIp": value} if is_ip(value) else {"queryName": value}
    body = {"command": "threatflow-block", "arguments": ["unblock"] if unblock else [],
            "alert": {"data": {"win": {"eventdata": dict(data, image="SOC emergency directive")}}}}
    print(json.dumps(wazuh("PUT", "/active-response?agents_list=" + agent_id, json=body)["message"]))


def reset_lab():
    """Xoá các IOC thử do analyst thêm bằng add-ioc (mô tả bắt đầu bằng "Lab IOC"), rồi đồng bộ lại CDB list.
    Máy lab tự đưa về snapshot sạch trong VMware sau mỗi lần chạy mẫu."""
    gql_url, h = "http://localhost:8080/graphql", {"Authorization": "Bearer " + cred(r"^OPENCTI API token:\s*(\S+)")}

    def gql(q, v=None):
        return requests.post(gql_url, json={"query": q, "variables": v or {}}, headers=h, timeout=30).json()

    found = gql("""{ indicators(first: 200, search: "Lab IOC") {
                     edges { node { id name description } } } }""")["data"]["indicators"]["edges"]
    for e in found:
        n = e["node"]
        if (n.get("description") or "").startswith("Lab IOC"):
            gql("mutation($id: ID!) { stixCoreObjectEdit(id: $id) { delete } }", {"id": n["id"]})
            print("deleted", n["name"])
    print("sync:", requests.post(HOOK, json={"source": "reset-lab"}, timeout=30).text)


cmd, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("help", [])
if cmd == "status":
    status()
elif cmd == "agents":
    agents()
elif cmd == "has":
    print(args[0], "CÓ" if list_has(args[0]) else "KHÔNG có", "trong danh sách phân phối")
elif cmd in ("add-ioc", "del-ioc"):
    ioc = HERE / "opencti/connector-threatflow/add_ioc.py"
    subprocess.run([sys.executable, str(ioc)] + (["--delete"] if cmd == "del-ioc" else []) + args)
elif cmd == "sync":
    print(requests.post(HOOK, json={"source": "manual"}, timeout=30).text)
elif cmd == "alerts":
    alerts(int(args[0]) if args else 10)
elif cmd == "reset-lab":
    reset_lab()
elif cmd in ("block", "unblock"):
    directive(args[0], args[1], unblock=cmd == "unblock")
else:
    print(__doc__)
