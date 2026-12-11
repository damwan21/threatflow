#!/bin/bash
# Chạy docker compose cho cả 3 stack. Ví dụ: ./threatflow.sh up -d | down | ps | logs -f
cd "$(dirname "$0")" || exit 1
for d in wazuh opencti shuffle; do (cd "$d" && sudo docker compose "$@"); done
