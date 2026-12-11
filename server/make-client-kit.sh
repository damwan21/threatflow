#!/bin/bash
# Đóng gói ../client thành ../threatflow-client.zip (điền IP server + mật khẩu đăng ký agent) để chép sang laptop.
set -euo pipefail
cd "$(dirname "$0")"
MANAGER=<SERVER_IP>
ENROLL=$(awk '/^WAZUH agent enrollment/{print $5}' CREDENTIALS.txt)
[ -n "$ENROLL" ] || { echo "Chưa có mật khẩu đăng ký: chạy wazuh/threatflow/setup-wazuh.sh trước"; exit 1; }
python3 - "$MANAGER" "$ENROLL" <<'EOF'
import pathlib, sys, zipfile
manager, enroll = sys.argv[1:]
src, out = pathlib.Path("../client"), pathlib.Path("../threatflow-client.zip")
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(src.iterdir()):
        data = f.read_bytes().decode("utf-8").replace("__MANAGER__", manager).replace("__ENROLL__", enroll)
        # PowerShell 5.1 đọc .ps1 không BOM theo ANSI -> hỏng tiếng Việt
        z.writestr("threatflow-client/" + f.name, ("﻿" if f.suffix == ".ps1" else "") + data)
print(out.resolve())
EOF
