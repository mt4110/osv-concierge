#!/usr/bin/env bash
# Explicit opt-in. No modification to the shell profile, hooks or existing installation.
set -euo pipefail
umask 077
case ${1:-} in
  --enable) home=$HOME; system=$(uname -s) ;;
  --preview) home=${2:?empty test home}; system=${3:?Darwin or Linux} ;;
  *) echo "usage: bash tools/dist/install-lts.sh --enable" >&2; exit 2 ;;
esac
[[ $home =~ ^/[a-zA-Z0-9_./-]+$ ]] || exit 1
root="$home/.local/share/osv-concierge-lts"
case $system in
  Darwin) service="$home/Library/LaunchAgents/jp.mt4110.osv-concierge-lts.plist" ;;
  Linux) service="$home/.config/systemd/user/osv-concierge-lts.service" ;;
  *) exit 1 ;;
esac
[[ ! -e $service && ! -L $service && ! -e $root && ! -L $root ]] || exit 1
if [[ $system == Linux ]]; then
  [[ ! -e ${service%.service}.timer && ! -L ${service%.service}.timer ]] || exit 1
fi
cargo build --locked --offline -p concierge-dist --example lts_update --release --target-dir target/lts
mkdir -p "$(dirname "$root")" "$(dirname "$service")"
mkdir -m 700 "$root"
install -m 700 target/lts/release/examples/lts_update "$root/update-lts"
set -C
if [[ $system == Darwin ]]; then
  cat > "$service" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>jp.mt4110.osv-concierge-lts</string>
<key>ProgramArguments</key><array><string>$root/update-lts</string></array>
<key>StartInterval</key><integer>86400</integer>
<key>RunAtLoad</key><true/>
<key>StandardErrorPath</key><string>$root/update.log</string>
</dict></plist>
PLIST
  if [[ $1 == --enable ]]; then
    plutil -lint "$service"
    launchctl bootstrap "gui/$(id -u)" "$service"
  fi
else
  cat > "$service" <<UNIT
[Unit]
Description=Check signed osv-concierge LTS
[Service]
Type=oneshot
ExecStart=$root/update-lts
NoNewPrivileges=yes
UMask=0077
TimeoutStartSec=8min
UNIT
  cat > "${service%.service}.timer" <<'TIMER'
[Unit]
Description=Daily osv-concierge LTS check
[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=15min
[Install]
WantedBy=timers.target
TIMER
  if [[ $1 == --enable ]]; then
    systemctl --user daemon-reload
    systemctl --user enable --now osv-concierge-lts.timer
    systemctl --user start osv-concierge-lts.service
  fi
fi
echo "$root/bin/osv-concierge"
