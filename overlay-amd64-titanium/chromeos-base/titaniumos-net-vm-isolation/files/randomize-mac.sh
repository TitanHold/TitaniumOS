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

SYS_CLASS_NET="${SYS_CLASS_NET:-/sys/class/net}"

shopt -s nullglob
for iface_path in "${SYS_CLASS_NET}"/*; do
  iface="$(basename "${iface_path}")"
  if [ -d "${iface_path}/wireless" ] || [ -d "${iface_path}/phy80211" ]; then
    operstate="$(cat "${iface_path}/operstate" 2>/dev/null || echo "unknown")"
    if [ "${operstate}" != "up" ]; then
      flags_raw="$(cat "${iface_path}/flags" 2>/dev/null || echo "0x0")"
      flags_hex="${flags_raw//[[:space:]]/}"
      was_up=0
      if [[ "${flags_hex}" =~ ^0[xX]([0-9a-fA-F]+)$ ]]; then
        if (( (16#${BASH_REMATCH[1]} & 0x1) != 0 )); then
          was_up=1
        fi
      elif [[ "${flags_hex}" =~ ^[0-9]+$ ]]; then
        if (( (10#${flags_hex} & 0x1) != 0 )); then
          was_up=1
        fi
      fi
      # Generate random locally-administered unicast MAC: x2:xx:xx:xx:xx:xx
      b0="$(printf '%02x' $(( (0x$(od -An -N1 -tx1 /dev/urandom | tr -d '[:space:]') & 0xFC) | 0x02 )) )"
      rest="$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n' | sed 's/../:&/g')"
      rand_mac="${b0}${rest}"
      log_err() {
        local msg="$1"
        if command -v logger >/dev/null 2>&1; then
          logger -t randomize-mac "${msg}" 2>/dev/null || true
        else
          echo "randomize-mac: ${msg}" >&2
        fi
      }
      if [ "${was_up}" -eq 1 ]; then
        if ! ip link set dev "${iface}" down >/dev/null 2>&1; then
          log_err "failed to bring ${iface} down before MAC randomization"
        fi
      fi
      if ! ip link set dev "${iface}" address "${rand_mac}" >/dev/null 2>&1; then
        log_err "failed to set randomized MAC on ${iface}"
      fi
      if [ "${was_up}" -eq 1 ]; then
        if ! ip link set dev "${iface}" up >/dev/null 2>&1; then
          log_err "failed to restore ${iface} up after MAC randomization"
        fi
      fi
    fi
  fi
done
