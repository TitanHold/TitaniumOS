#!/bin/bash
# Copyright (c) 2026 Andrew D. Paolucci
# Configures shill MAC randomization policies and ensures randomized locally-administered
# MAC addresses on unassociated wireless interfaces.

set -euo pipefail

# Configure shill global Wi-Fi MAC randomization via D-Bus when available
if command -v dbus-send >/dev/null 2>&1; then
  dbus-send --system --type=method_call \
    --dest=org.chromium.flimflam / \
    org.chromium.flimflam.Manager.SetProperty \
    string:"WiFi.ScanMACPolicy" variant:string:"Random" >/dev/null 2>&1 || true
fi

shopt -s nullglob
for iface_path in /sys/class/net/*; do
  iface="$(basename "${iface_path}")"
  if [ -d "${iface_path}/wireless" ] || [ -d "${iface_path}/phy80211" ]; then
    operstate="$(cat "${iface_path}/operstate" 2>/dev/null || echo "unknown")"
    if [ "${operstate}" != "up" ]; then
      # Generate random locally-administered unicast MAC: x2:xx:xx:xx:xx:xx
      b0="$(printf '%02x' $(( (0x$(od -An -N1 -tx1 /dev/urandom | tr -d ' ') & 0xFC) | 0x02 )) )"
      rest="$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n' | sed 's/../:&/g')"
      rand_mac="${b0}${rest}"
      ip link set dev "${iface}" down >/dev/null 2>&1 || true
      ip link set dev "${iface}" address "${rand_mac}" >/dev/null 2>&1 || true
      ip link set dev "${iface}" up >/dev/null 2>&1 || true
    fi
  fi
done
