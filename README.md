# pwnagotchi customizations (jayofelony/pwnagotchi fork, Pi Zero 2 W)

Local changes layered on top of the stock jayofelony/pwnagotchi image to fix
recurring data-loss, stability and connectivity bugs. Kept here instead of
only living untracked on the live SD card.

See also: the companion fixes to bettercap itself -
[jayofelony/bettercap#1](https://github.com/jayofelony/bettercap/pull/1),
source at [unLieb/bettercap, branch `fix/wifi-station-wps-race`](https://github.com/unLieb/bettercap/tree/fix/wifi-station-wps-race).

## Background

### Handshake data loss

Two independent problems caused captured handshakes to disappear, sometimes
losing most of a day's captures:

1. **`fs.memory` (RAM-backed mounts) bug** - the built-in background sync
   thread that writes RAM-held mounts back to the SD card never actually
   starts, and the write-back `rsync` always uses `--delete-after` even for
   the RAM-to-disk direction. If the RAM side is ever observed empty (e.g.
   during boot, or because of problem 2 below), the next write-back silently
   deletes the persisted SD-card copy to match. Filed upstream as
   [jayofelony/pwnagotchi#653](https://github.com/jayofelony/pwnagotchi/issues/653).

   Fix here: stop treating `handshakes` as an `fs.memory` mount at all (see
   `config-toml.patch`); it's small/infrequent enough that plain SD-card
   writes are fine. `log`/`pwnagotchi` stay on the stock mechanism.

2. **bettercap crash** (`fatal error: concurrent map iteration and map
   write`) - a real data race in bettercap's own WiFi module, independent of
   problem 1: an AP's `WPS` map was written with no locking while the REST
   API's websocket event stream concurrently serialized it. This crashed
   `bettercap.service` every few minutes in RF-dense environments, and each
   crash/restart cycle was repeatedly observed to leave the live handshakes
   directory empty - worse, in a way not fully explained by problem 1 alone.
   Root-caused and fixed upstream: see the PR linked above.

Even with both fixed, captured handshakes only exist in one place
(`/etc/pwnagotchi/handshakes`) until the next SD-card write, so a backup
layer (below) stays in place as defense in depth.

### bettercap startup crash-loop (second, unrelated bug)

A Realtek 8812au/8821au USB adapter (used for `wlan1mon`) has unreliable
monitor-mode support for 5GHz/DFS channels, causing bettercap's channel-hop
to fail with `command failed: Operation not supported (-95)` and restart
every ~5 minutes in a RF-dense office with many 5GHz APs in range -
basically no recon time between restarts. Fixed with `restrict_channels`
(2.4GHz only, see `config-toml.patch`) - `pwnagotchi`'s own
`strategy/channels.py` repopulates the *live* `personality.channels` list
from this setting on the next recon cycle, overriding whatever was left
over in `config.toml`'s `[personality] channels` from a previous session.

Separately, the *very first* channel-set call bettercap's wifi module makes
on startup (right after opening the monitor-mode pcap handle, before any
channel restriction is even consulted) was also found to intermittently
fail with the same `Operation not supported` error on this adapter - this
one aborted wifi module startup entirely, regardless of which channels were
allowed, and needed a bettercap restart to recover. Also fixed upstream
(second commit on the same PR): retry that one call a few times before
giving up.

### WiFi doesn't follow location without a reboot

NetworkManager only re-evaluates which configured connection (by
autoconnect-priority) to use at boot time / on (re)association - it doesn't
proactively switch to a higher-priority network that comes into range later
while already connected to a lower-priority one (or stuck on a fallback
hotspot AP). Previously this meant a reboot was needed every time the
device moved to a different known location. Fixed with
`scripts/wifi-by-location.py` (below), which polls the current GPS fix and
forces `nmcli connection up <profile>` when the detected location doesn't
match the active connection.

A second, separate issue surfaced after that fix: the onboard Broadcom
WiFi chip (`wlan0`, `brcmfmac` driver) occasionally disappears from
NetworkManager's device list entirely (not just disconnects - the device
itself becomes briefly unavailable, likely a firmware hiccup), which no
amount of `nmcli connection up` can fix since there's no device to act on.
Mitigated with `scripts/wlan0-watchdog.sh` (below), which detects this and
reloads the `brcmfmac` kernel module. (One real-world outage during
development turned out to be a simply flat battery causing a fast
reboot-loop, not this bug - see `systemd/kernel-dmesg-logger.service`
below, added specifically so a *persistent* kernel log survives whatever
caused an outage, instead of losing the evidence to the next reboot.)

### No captures during a fast commute

Default recon timing (`recon_time=30s`, `hop_recon_time=10s`,
`min_recon_time=5s`) assumes staying near an AP for a while - too slow to
ever get a handshake attempt in during a brief, fast-moving encounter (on
a commute, especially by vehicle/transit). Fixed with
`custom-plugins/speed_personality.py` (below): computes speed from
consecutive GPS fixes and temporarily swaps in much faster recon-timing
values while moving above a threshold, restoring the original (from
`config.toml`) values once stopped again.

## What's in this repo

### Handshake integrity

- `custom-plugins/handshake_backup_restore.py` - on every pwnagotchi start
  (`on_ready`), restores into the live handshakes directory any file present
  in an independent backup directory (`/etc/pwnagotchi/handshakes-backup`)
  but missing from the live one. Never overwrites existing live files.
- `custom-plugins/handshake_memory_restore.py` - pwnagotchi only remembers
  "already got a handshake for this AP" in a RAM variable, rebuilt from a
  recovery file only on the agent's *own* restarts, not on an external
  `systemctl restart`. This plugin rebuilds that in-memory state from the
  `.pcapng` filenames already on disk at startup, so an external restart
  doesn't cause already-cracked APs to be attacked again.
- `custom-plugins/incomplete_handshake_cleanup.py` - web UI
  (Plugins → incomplete_handshake_cleanup) to find and delete `.pcapng`
  files that never got a usable handshake/PMKID (dead weight that also
  makes `handshake_memory_restore` block future attempts against that AP).
  Deletes from both the live directory and the backup directory (see
  `fs-memory-sync.sh` below - deleting only the live copy gets it silently
  restored from backup on the next sync cycle). Optional periodic
  auto-delete (default: weekly) via the same in-plugin web UI - useful at a
  location with recurring transient devices (e.g. next to a transit stop,
  where even "drive-by" APs are worth re-attempting daily, so selective
  cleanup isn't enough, but an unbounded list isn't either).
- `scripts/fs-memory-sync.sh` + `systemd/fs-memory-sync.{service,timer}` -
  runs every 2 minutes. For `log`/`pwnagotchi`, writes pwnagotchi's RAM
  mounts back to their stock disk-backing location (the built-in thread for
  this never starts - see problem 1). For handshakes, keeps
  `/etc/pwnagotchi/handshakes` and `/etc/pwnagotchi/handshakes-backup` in
  sync in both directions (missing-file restore one way, backup the other),
  so the backup stays independent of *why* the live directory was emptied -
  not just an external pwnagotchi restart, which the plugin above alone
  depends on.

### Location-aware WiFi uplink

- `scripts/wifi-by-location.py` + `systemd/wifi-by-location.{service,timer}`
  (every 15 min) - reads the live GPS fix from bettercap's own REST API
  (not by parsing `bettercap.log`, which can stop emitting GPS lines after
  a service restart even though the API keeps working), and forces
  NetworkManager onto the right profile for the detected location. Config
  in `wifi-locations.toml.example` (copy to
  `/etc/pwnagotchi/wifi-locations.toml` and fill in your own coordinates -
  the `--add-here NAME CONNECTION` CLI flag captures one from the current
  live fix).
- `scripts/wlan0-watchdog.sh` + `systemd/wlan0-watchdog.{service,timer}`
  (every 2 min) - detects `wlan0` missing entirely or stuck "unavailable"
  and reloads the `brcmfmac` kernel module to recover, instead of needing a
  full reboot.
- `systemd/kernel-dmesg-logger.service` - persists `dmesg` to
  `/var/log/kernel-dmesg.log` across reboots (Raspberry Pi OS ships a
  vendor drop-in forcing the systemd journal itself to volatile/RAM-only
  storage, which otherwise loses all kernel evidence of *why* a reboot
  happened). Any future unexplained outage should be diagnosable from this
  file without having to catch it live.
- `systemd/wifi-event-logger.service` - persists raw `iw event -t` output
  (association/disassociation/scan events with reason codes) to
  `/var/log/wifi-events.log`, for the same reason.

### On-the-move capture timing

- `custom-plugins/speed_personality.py` - see "No captures during a fast
  commute" above. Status/debug page at
  `/plugins/speed_personality/` (current mode, last computed speed,
  both threshold and value sets).

### Battery

- `custom-plugins/ina219_ups.py` - battery percentage display for an
  INA219-based UPS board (e.g. Seengreat Pi Zero UPS HUB - uses a plain
  INA219 chip, not the CW2015/PiSugar protocols the stock `ups_lite.py` /
  `pisugar3.py` plugins expect). Logs a one-time warning on crossing below
  `warn_percent` (default 20%) and `critical_percent` (default 10%), and
  resets when recovering (e.g. after plugging in a charger) - not a log
  line on every UI refresh. Shows a trailing `!` on the display value
  while below either threshold.

### Config

- `config-toml.patch` - the `config.toml` deltas (not a real patch file to
  apply blindly - read it and adjust your own config; excludes secrets
  such as the `wpa-sec`/`pwncrack` API keys).

## Install

1. Copy `custom-plugins/*.py` to your pwnagotchi's `custom-plugins`
   directory (referenced by `main.custom_plugins` in `config.toml`).
2. Copy `scripts/fs-memory-sync.sh`, `scripts/wifi-by-location.py` and
   `scripts/wlan0-watchdog.sh` to `/usr/local/bin/`, `chmod +x`.
3. Copy everything in `systemd/` to `/etc/systemd/system/`, then
   `sudo systemctl daemon-reload` and enable the `.timer` units (and the
   two always-on logger `.service` units) with `systemctl enable --now`.
4. Copy `wifi-locations.toml.example` to
   `/etc/pwnagotchi/wifi-locations.toml` and fill in your own locations.
5. Apply the `config.toml` changes described in `config-toml.patch`.
6. Build/install the patched bettercap from
   [unLieb/bettercap](https://github.com/unLieb/bettercap) (branch
   `fix/wifi-station-wps-race`) until
   [jayofelony/bettercap#1](https://github.com/jayofelony/bettercap/pull/1)
   is merged upstream and picked up by a pwnagotchi image release.

## Environment this was built/tested on

- pwnagotchi v2.9.5.8 (jayofelony fork), Raspberry Pi Zero 2 W
- bettercap v2.41.7-pcapng (jayofelony fork), patched locally per above
- Onboard WiFi (`wlan0`, Broadcom BCM43430/brcmfmac) for the managed
  uplink; Realtek 8812au/8821au USB adapter (`wlan1`/`wlan1mon`) for
  monitor mode
