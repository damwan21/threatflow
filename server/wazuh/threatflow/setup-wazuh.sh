#!/bin/bash
# Nạp cấu hình ThreatFlow vào Wazuh manager (chạy lại nhiều lần không sao).
# Cần: stack wazuh đang chạy, CREDENTIALS.txt ở ../../
set -euo pipefail
cd "$(dirname "$0")"
CRED=../../CREDENTIALS.txt
API=https://localhost:55000
WUSER=$(awk '/^WAZUH API/{print $5}' $CRED)
WPASS=$(awk '/^WAZUH API/{print $7}' $CRED)
T=$(curl -sfk -u "$WUSER:$WPASS" -X POST "$API/security/user/authenticate?raw=true")
api() { curl -sfk -H "Authorization: Bearer $T" "$@"; echo; }

# CDB list khởi tạo (Shuffle sẽ ghi đè bằng IOC thật)
for l in threatflow-ip threatflow-domain; do
  if ! docker exec wazuh-wazuh.manager-1 test -f "/var/ossec/etc/lists/$l"; then
    printf 'threatflow-placeholder:0\n' | api -X PUT -H 'Content-Type: application/octet-stream' --data-binary @- "$API/lists/files/$l"
  fi
done

api -X PUT -H 'Content-Type: application/octet-stream' --data-binary @threatflow_rules.xml "$API/rules/files/threatflow_rules.xml?overwrite=true"

api -X POST -H 'Content-Type: application/json' -d '{"group_id":"threatflow"}' "$API/groups" || true
api -X PUT -H 'Content-Type: application/xml' --data-binary @agent.conf "$API/groups/threatflow/configuration"

# Mật khẩu đăng ký agent (port 1515 public)
if ! grep -q '^WAZUH agent enrollment' $CRED; then
  P=$(openssl rand -hex 12)
  echo "WAZUH agent enrollment password: $P" >> $CRED
fi
P=$(awk '/^WAZUH agent enrollment/{print $5}' $CRED)
docker exec wazuh-wazuh.manager-1 sh -c "printf '%s\n' '$P' > /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass"

# ossec.conf (lists, active-response, auth) là file bind-mount: phải recreate container mới thấy bản mới
(cd .. && docker compose -p wazuh up -d --force-recreate wazuh.manager)
echo "Wazuh ThreatFlow config applied."
