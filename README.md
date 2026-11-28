# pwnagotchi customizations (jayofelony/pwnagotchi fork, Pi Zero 2 W)

Local changes layered on top of the stock jayofelony/pwnagotchi image to fix
two recurring data-loss bugs with captured WPA handshakes. Kept here instead
of only living untracked on the live SD card.

See also: the companion fix to bettercap itself -
[jayofelony/bettercap#1](https://github.com/jayofelony/bettercap/pull/1),
source at [unLieb/bettercap, branch `fix/wifi-station-wps-race`](https://github.com/unLieb/bettercap/tree/fix/wifi-station-wps-race).

## Background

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

## What's in this repo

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
  (Plugins → incomplete_handshake_cleanup) to find and manually delete
  `.pcapng` files that never got a usable handshake/PMKID (dead weight that
  also makes `handshake_memory_restore` block future attempts against that
  AP). No background auto-delete.
- `scripts/fs-memory-sync.sh` + `systemd/fs-memory-sync.{service,timer}` -
  runs every 2 minutes. For `log`/`pwnagotchi`, writes pwnagotchi's RAM
  mounts back to their stock disk-backing location (the built-in thread for
  this never starts - see problem 1). For handshakes, keeps
  `/etc/pwnagotchi/handshakes` and `/etc/pwnagotchi/handshakes-backup` in
  sync in both directions (missing-file restore one way, backup the other),
  so the backup stays independent of *why* the live directory was emptied -
  not just an external pwnagotchi restart, which the plugin above alone
  depends on.
- `config-toml.patch` - the `config.toml` deltas (not a real patch file to
  apply blindly - read it and adjust your own config; excludes secrets
  such as the `pwncrack` API key).

## Install

1. Copy `custom-plugins/*.py` to your pwnagotchi's `custom-plugins`
   directory (referenced by `main.custom_plugins` in `config.toml`).
2. Copy `scripts/fs-memory-sync.sh` to `/usr/local/bin/`, `chmod +x`.
3. Copy `systemd/fs-memory-sync.{service,timer}` to
   `/etc/systemd/system/`, then
   `sudo systemctl daemon-reload && sudo systemctl enable --now fs-memory-sync.timer`.
4. Apply the `config.toml` changes described in `config-toml.patch`.
5. Build/install the patched bettercap from
   [unLieb/bettercap](https://github.com/unLieb/bettercap) (branch
   `fix/wifi-station-wps-race`) until
   [jayofelony/bettercap#1](https://github.com/jayofelony/bettercap/pull/1)
   is merged upstream and picked up by a pwnagotchi image release.

## Environment this was built/tested on

- pwnagotchi v2.9.5.8 (jayofelony fork), Raspberry Pi Zero 2 W
- bettercap v2.41.7-pcapng (jayofelony fork), patched locally per above
