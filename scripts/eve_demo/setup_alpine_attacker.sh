#!/bin/sh
# Setup script for EVE-NG `Linux` node (linux-alpine-web) in Attacker Net (203.0.113.0/24)
set -e

echo "=== [1/3] Configuring eth0 on 203.0.113.10/24 (gw 203.0.113.1) ==="
ip link set eth0 up
ip addr flush dev eth0 || true
ip addr add 203.0.113.10/24 dev eth0
ip route replace default via 203.0.113.1
printf "nameserver 8.8.8.8\n" > /etc/resolv.conf

echo "=== [2/3] Installing attacker demo tools (samba-client, python3, curl, nmap) ==="
apk update
apk add --no-cache samba-client python3 curl nmap

echo "=== [3/3] Checking reachability to Win1 (192.168.10.10) & Win2 (192.168.10.20) ==="
ping -c 2 -W 2 192.168.10.10 || true
ping -c 2 -W 2 192.168.10.20 || true

echo ""
echo "Ready! Demo command 1 (SMB Brute-force vs Win1):"
echo "  for i in 1 2 3 4 5 6 7 8; do smbclient -L //192.168.10.10 -U Administrator%WrongPass\$i >/dev/null 2>&1 || true; done"
echo "Demo command 2 (HTTP C2 payload server on :8080):"
echo "  echo 'Write-Output \"SOC Demo Beacon OK\"' > stage.ps1 && python3 -m http.server 8080"
