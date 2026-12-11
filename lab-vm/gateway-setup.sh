#!/bin/bash
# ThreatFlow malware lab - VM GATEWAY (Ubuntu Server 22.04, 2 card mạng VirtualBox).
#   NIC1 = NAT                       -> WAN (mặc định enp0s3)
#   NIC2 = Internal Network "malnet" -> LAN (mặc định enp0s8), gateway 10.66.0.1/24
# VM nạn nhân chỉ được ra Internet tới ThreatFlow Server TCP 1514/1515; mọi traffic khác bị đưa vào INetSim (Internet giả).
# Chạy: sudo bash gateway-setup.sh [WAN_IF] [LAN_IF]
set -euo pipefail
WAN=${1:-enp0s3}
LAN=${2:-enp0s8}
GW=10.66.0.1
NET=10.66.0.0/24
SERVER=<SERVER_IP>

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y inetsim iptables-persistent

# IP tĩnh cho card LAN (mạng malnet)
cat > /etc/netplan/60-malnet.yaml <<EOF
network:
  version: 2
  ethernets:
    $LAN:
      addresses: [$GW/24]
EOF
chmod 600 /etc/netplan/60-malnet.yaml
netplan apply

# INetSim: trả lời mọi DNS bằng IP gateway, giả HTTP/HTTPS/SMTP/FTP...
sed -i -E "s/^#?\s*service_bind_address.*/service_bind_address $GW/; s/^#?\s*dns_default_ip.*/dns_default_ip $GW/" /etc/inetsim/inetsim.conf
systemctl enable --now inetsim
systemctl restart inetsim

echo 1 > /proc/sys/net/ipv4/ip_forward
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/60-malnet.conf
# Không định tuyến IPv6 cho VM nạn nhân
echo 'net.ipv6.conf.all.forwarding=0' >> /etc/sysctl.d/60-malnet.conf

iptables-restore <<EOF
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
# Wazuh agent -> ThreatFlow Server: đi thẳng ra Internet
-A PREROUTING -i $LAN -s $NET -d $SERVER -p tcp -m multiport --dports 1514,1515 -j RETURN
# Mọi DNS và TCP khác của VM nạn nhân -> INetSim trên gateway (VM vẫn thấy IP đích thật trong Sysmon)
-A PREROUTING -i $LAN -s $NET -p udp --dport 53 -j REDIRECT --to-ports 53
-A PREROUTING -i $LAN -s $NET -p tcp -m multiport --dports 21,25,80,110,443,465,990,995,6667 -j REDIRECT
# C2 dùng port lạ (4444, 8808...) -> dummy_tcp của INetSim nhận mọi kết nối, để kết nối thành lập và Sysmon Event 3 ghi được IP C2
-A PREROUTING -i $LAN -s $NET -p tcp -j REDIRECT --to-ports 1
-A POSTROUTING -o $WAN -s $NET -d $SERVER -p tcp -m multiport --dports 1514,1515 -j MASQUERADE
COMMIT
*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -i $LAN -o $WAN -s $NET -d $SERVER -p tcp -m multiport --dports 1514,1515 -j ACCEPT
-A FORWARD -i $WAN -o $LAN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -j LOG --log-prefix "MALNET-DROP " --log-level 4
COMMIT
EOF
netfilter-persistent save

mkdir -p /srv/samples
echo "Gateway sẵn sàng. VM nạn nhân: IP 10.66.0.10/24, gateway + DNS $GW."
echo "Đưa mẫu vào VM: đặt file zip vào /srv/samples rồi chạy: cd /srv/samples && python3 -m http.server 8000 --bind $GW"
