#!/usr/bin/env bash
# One-line install, run as root on the Proxmox host:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/nh-rhu/nova-panel/main/install.sh)"
# Update: add  _ update <CTID>  at the end of that line.
set -euo pipefail
command -v pct >/dev/null || { echo "Run this on the Proxmox host."; exit 1; }
[ "$(id -u)" = 0 ] || { echo "Run as root."; exit 1; }

MODE=${1:-install}
REPO=${REPO:-nh-rhu/nova-panel}
ask() { local v; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
run() { pct exec "$CTID" -- bash -c "$1"; }

if [ "$MODE" = update ]; then
  CTID=${2:?Give the container ID, e.g. update 105}
else
  CTID=$(ask "Container ID" "$(pvesh get /cluster/nextid)")
  NAME=$(ask "Container name" nova-panel)
  pvesm status --content rootdir
  STORAGE=$(ask "Storage for the disk" local-lvm)
  pvesm status --content vztmpl
  TEMPLATE_STORAGE=$(ask "Storage for the template" local)
  CORES=$(ask "CPU cores" 2)
  MEMORY=$(ask "Memory in MB" 2048)
  DISK=$(ask "Disk size in GB" 12)
  BRIDGE=$(ask "Network bridge" vmbr0)
  IPADDR=$(ask "IP address (dhcp, or like 192.168.1.50/24)" dhcp)
  NET="name=eth0,bridge=$BRIDGE,ip=$IPADDR"
  if [ "$IPADDR" != dhcp ]; then
    read -rp "Gateway (your router's IP): " GW
    NET="$NET,gw=$GW"
  fi
  read -rp "Admin email: " EMAIL
  read -rsp "Admin password (12+ characters): " PASS; echo
  [[ $EMAIL == *@* ]] || { echo "Invalid email."; exit 1; }
  [ ${#PASS} -ge 12 ] || { echo "Password too short."; exit 1; }
  read -rsp "Repeat password: " PASS2; echo
  [ "$PASS" = "$PASS2" ] || { echo "Passwords do not match."; exit 1; }
  [[ "$EMAIL$PASS" != *[\"\\]* ]] || { echo "Do not use \" or \\ here."; exit 1; }

  pveam update
  TEMPLATE=$(pveam available --section system | awk '/debian-12-standard/{print $2}' | sort -V | tail -n1)
  [ -n "$TEMPLATE" ] || { echo "No Debian 12 template found."; exit 1; }
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
  pct create "$CTID" "$TEMPLATE_STORAGE:vztmpl/$TEMPLATE" \
    --hostname "$NAME" --cores "$CORES" --memory "$MEMORY" --swap 1024 \
    --rootfs "$STORAGE:$DISK" --net0 "$NET" \
    --unprivileged 1 --features nesting=1 --onboot 1
  pct start "$CTID"
fi

echo "Waiting for the network..."
for i in $(seq 30); do run "getent hosts deb.debian.org >/dev/null" && break; sleep 2; done

run "apt-get update && apt-get install -y build-essential curl ca-certificates tar"
run "[ -x /root/.cargo/bin/cargo ] || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal"

curl -fsSL "https://github.com/$REPO/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP" --strip-components=1
tar -czf "$TMP/src.tar.gz" -C "$TMP" Cargo.toml Cargo.lock src migrations
pct push "$CTID" "$TMP/src.tar.gz" /root/src.tar.gz
run "rm -rf /root/nova/src /root/nova/migrations && mkdir -p /root/nova && tar -xzf /root/src.tar.gz -C /root/nova"
run "cd /root/nova && /root/.cargo/bin/cargo build --release"

if [ "$MODE" = update ]; then
  run "systemctl stop nova-panel && install -m 755 /root/nova/target/release/nova-panel /usr/local/bin/ && systemctl start nova-panel"
  echo "Updated."; exit 0
fi

cat > "$TMP/unit" <<'UNIT'
[Unit]
Description=Nova Host Panel
After=network-online.target
Wants=network-online.target

[Service]
User=nova
WorkingDirectory=/opt/nova-panel
Environment=BIND=0.0.0.0:8080
Environment=SITES_BIND=0.0.0.0:8081
Environment=COOKIE_SECURE=false
EnvironmentFile=-/etc/nova-panel.env
ExecStart=/usr/local/bin/nova-panel
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
printf 'ADMIN_EMAIL="%s"\nADMIN_PASSWORD="%s"\n' "$EMAIL" "$PASS" > "$TMP/env"

run "useradd -r -m -d /opt/nova-panel nova && install -m 755 /root/nova/target/release/nova-panel /usr/local/bin/"
pct push "$CTID" "$TMP/unit" /etc/systemd/system/nova-panel.service
pct push "$CTID" "$TMP/env" /etc/nova-panel.env --perms 600
run "systemctl daemon-reload && systemctl enable --now nova-panel"

if run "curl -sf --retry 15 --retry-delay 2 --retry-connrefused -o /dev/null http://127.0.0.1:8080"; then
  run "rm /etc/nova-panel.env"   # password is now stored hashed in the database
  IP=$(run "hostname -I" | awk '{print $1}')
  echo "Done. Container $CTID. Open http://$IP:8080"
else
  echo "Panel did not start. Check: pct exec $CTID -- journalctl -u nova-panel -n 50"
  exit 1
fi
