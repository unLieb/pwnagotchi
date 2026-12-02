#!/bin/bash
# wlan0-watchdog.sh - erkennt, wenn das eingebaute WLAN-Interface (wlan0,
# brcmfmac-Treiber) fuer NetworkManager verschwindet oder "unavailable" wird
# (vermuteter Firmware-Absturz des Broadcom-Chips) und laedt den Treiber
# dann selbst neu, statt einen physischen Neustart zu erfordern.
# Siehe chat 2026-12-01.
LOG=/var/log/wlan0-watchdog.log
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; }

reload_driver() {
    log "lade brcmfmac neu..."
    modprobe -r brcmfmac 2>>"$LOG"
    sleep 2
    modprobe brcmfmac 2>>"$LOG"
    sleep 6
    if ip link show wlan0 >/dev/null 2>&1; then
        log "wlan0 ist nach Treiber-Reload wieder da."
    else
        log "wlan0 ist nach Treiber-Reload WEITERHIN nicht da."
    fi
}

if ! ip link show wlan0 >/dev/null 2>&1; then
    log "wlan0 nicht im System vorhanden."
    reload_driver
    exit 0
fi

state=$(nmcli -t -f DEVICE,STATE device status 2>/dev/null | awk -F: '$1=="wlan0"{print $2}')
if [ "$state" = "unavailable" ]; then
    log "wlan0 Status ist 'unavailable'."
    reload_driver
fi
