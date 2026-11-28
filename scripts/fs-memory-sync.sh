#!/usr/bin/env bash
# Workaround fuer Bugs in pwnagotchi/fs/__init__.py:
# 1) Der eingebaute Hintergrund-Thread, der RAM-gehaltene fs.memory-Mounts
#    periodisch auf die SD-Karte zurueckschreibt, startet bei uns nie.
# 2) Pwnagotchis eigenes Backing-Verzeichnis fuer handshakes
#    (/run/pwnagotchi/disk/handshakes) wird bei JEDEM Boot auf den
#    Image-Urzustand zurueckgesetzt (vermutlich ein interner rsync
#    --delete-after in der falschen Richtung waehrend setup_mounts(), noch
#    bevor dieser Timer ueberhaupt zum ersten Mal laeuft). Deshalb ist dieses
#    Verzeichnis NICHT vertrauenswuerdig als Backup-Ziel fuer handshakes.
#    Siehe Chat vom 2026-11-28 und github.com/jayofelony/pwnagotchi#653.
#
# Fuer log/ und pwnagotchi/ nutzen wir weiter Pwnagotchis eigenes
# Backing-Verzeichnis (unkritisch, kein Datenverlust-Problem dort bekannt).
# Fuer handshakes sichern wir stattdessen in ein komplett unabhaengiges
# Verzeichnis, das Pwnagotchis fs.memory-Code nie anfasst.
set -u

sync_mount() {
  local mountpoint="$1"
  local disk="$2"
  if mountpoint -q "$mountpoint" && mountpoint -q "$disk"; then
    # Bewusst OHNE --delete-after: Das ist eine Sicherung, kein Spiegel.
    rsync -aX --inplace --no-whole-file "${mountpoint}/" "${disk}/" \
      > /dev/null 2>&1
  fi
}

sync_handshakes_backup() {
  # /etc/pwnagotchi/handshakes ist seit dem fs.memory-Ausbau (2026-11-28,
  # github.com/jayofelony/pwnagotchi#653) ein gewoehnliches SD-Karten-
  # Verzeichnis, kein zram-Mount mehr - der fruehere "mountpoint -q"-Check
  # hier war daher ein dauerhaftes No-op.
  #
  # Zusaetzliches, unabhaengig davon beobachtetes Problem: bettercap leert
  # dieses Verzeichnis gelegentlich komplett (inkl. cache/-Unterordner),
  # auch OHNE dass bettercap.service oder pwnagotchi.service neu starten
  # (live per inotifywait beobachtet, 2026-11-28, 09:10:59 und erneut
  # 09:14:00 fuer eine einzelne frisch erfasste Datei). Vermutlich haengt
  # das mit demselben Go-Runtime-Bug zusammen wie die "concurrent map
  # iteration and map write"-Abstuerze (siehe Kommentar auf Issue #653).
  # Das hier lauffende, auf einen externen Pwnagotchi-Neustart angewiesene
  # handshake_backup_restore-Plugin deckt diesen Fall NICHT ab, da kein
  # Neustart stattfindet. Deshalb stellen wir fehlende Dateien hier,
  # alle 2 Minuten, zusaetzlich direkt wieder her - unabhaengig davon,
  # ob/warum pwnagotchi neu gestartet wurde.
  local live="/etc/pwnagotchi/handshakes"
  local backup="/etc/pwnagotchi/handshakes-backup"
  mkdir -p "$live" "$live/cache" "$backup"

  # 1) Luecken im Live-Verzeichnis aus dem Backup auffuellen (nur neue
  #    Dateien, nichts im Live-Verzeichnis wird angefasst/ueberschrieben).
  rsync -aX --inplace --no-whole-file --ignore-existing "${backup}/" "${live}/" \
    > /dev/null 2>&1

  # 2) Live-Stand (inkl. frisch erfasster Handshakes) ins Backup sichern.
  #    Bewusst OHNE --delete-after: Das ist eine Sicherung, kein Spiegel.
  rsync -aX --inplace --no-whole-file "${live}/" "${backup}/" \
    > /dev/null 2>&1
}

sync_mount "/etc/pwnagotchi/log" "/run/pwnagotchi/disk/log"
sync_mount "/var/tmp/pwnagotchi" "/run/pwnagotchi/disk/pwnagotchi"
sync_handshakes_backup

sync
