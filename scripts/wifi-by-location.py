#!/usr/bin/env python3
"""
wifi-by-location - switches the pwnagotchi's managed WiFi uplink (wlan0) to
the NetworkManager connection profile matching the current GPS location.

Background: NetworkManager only re-evaluates which configured connection to
use at boot time / when (re)associating - it does NOT proactively switch to
a higher-priority network that comes into range later while already
connected to a lower-priority one (or stuck on the Pwnagotchi-Hotspot
fallback). Previously this meant a reboot was needed after changing
location. See chat 2026-11-28.

Run periodically via wifi-by-location.timer. GPS location comes from
bettercap's own REST API (http://127.0.0.1:8081/api/session, field "gps") -
no second reader on the serial GPS device, which bettercap/pwnagotchi
already have open. This is the same live fix pwnagotchi's own "gps" plugin
uses (agent.session()["gps"]), only used if recent enough (MAX_AGE_MINUTES
against the fix's own "Updated" timestamp), so a stale fix from e.g. being
parked indoors with no sky view is never acted on.

(An earlier version of this script parsed "[gps.new] latitude:..." lines
from bettercap.log instead - don't go back to that: bettercap stopped
emitting those lines to this log file after a service restart, even though
the gps module kept working fine and the REST API kept reporting fixes.)

Locations are configured in /etc/pwnagotchi/wifi-locations.toml:

    [[location]]
    name = "Kurland"
    lat = 52.5xx
    lon = 13.4xx
    radius_m = 150
    connection = "Kurland-Fallback"

Add a new location from the current (recent) GPS fix:
    sudo wifi-by-location.py --add-here "Name" "NM-Connection-Name"
"""

import argparse
import datetime
import math
import subprocess
import sys
import tomllib
from pathlib import Path

import requests

BETTERCAP_API = "http://127.0.0.1:8081/api/session"
BETTERCAP_AUTH = ("pwnagotchi", "pwnagotchi")
LOCATIONS_FILE = Path("/etc/pwnagotchi/wifi-locations.toml")
MAX_AGE_MINUTES = 30


def latest_fix():
    """Return (lat, lon, age_minutes) for the current GPS fix, read from
    bettercap's own REST API (the same live state pwnagotchi's own "gps"
    plugin uses via agent.session()["gps"]) - or None if bettercap isn't
    reachable or has no fix yet."""
    try:
        r = requests.get(BETTERCAP_API, auth=BETTERCAP_AUTH, timeout=5)
        r.raise_for_status()
        gps = r.json().get("gps") or {}
    except Exception:
        return None

    lat, lon, updated = gps.get("Latitude"), gps.get("Longitude"), gps.get("Updated")
    if not lat or not lon or not updated:
        return None
    try:
        fix_time = datetime.datetime.fromisoformat(updated)
    except ValueError:
        return None
    now = datetime.datetime.now(fix_time.tzinfo)
    age_minutes = (now - fix_time).total_seconds() / 60.0
    return float(lat), float(lon), age_minutes


def haversine_m(lat1, lon1, lat2, lon2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def load_locations():
    if not LOCATIONS_FILE.exists():
        return []
    with LOCATIONS_FILE.open("rb") as f:
        data = tomllib.load(f)
    return data.get("location", [])


def current_connection(device="wlan0"):
    out = subprocess.run(
        ["nmcli", "-t", "-f", "DEVICE,CONNECTION", "device", "status"],
        capture_output=True, text=True, check=False,
    ).stdout
    for line in out.splitlines():
        dev, _, conn = line.partition(":")
        if dev == device:
            return conn or None
    return None


def connection_up(name):
    subprocess.run(["nmcli", "connection", "up", name], check=False)


def add_here(name, connection):
    fix = latest_fix()
    if fix is None:
        print("Kein GPS-Fix im Log gefunden.", file=sys.stderr)
        sys.exit(1)
    lat, lon, age = fix
    if age > MAX_AGE_MINUTES:
        print(
            f"Letzter GPS-Fix ist {age:.0f} Minuten alt (Limit: {MAX_AGE_MINUTES}) - "
            f"drausen mit freier Sicht zum Himmel nochmal versuchen.",
            file=sys.stderr,
        )
        sys.exit(1)
    with LOCATIONS_FILE.open("a") as f:
        f.write(
            f'\n[[location]]\nname = "{name}"\nlat = {lat}\nlon = {lon}\n'
            f'radius_m = 150\nconnection = "{connection}"\n'
        )
    print(f"Hinzugefuegt: {name} ({lat}, {lon}) -> {connection}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--add-here", nargs=2, metavar=("NAME", "CONNECTION"))
    args = parser.parse_args()

    if args.add_here:
        add_here(*args.add_here)
        return

    fix = latest_fix()
    if fix is None:
        print("Kein GPS-Fix im Log gefunden, nichts zu tun.")
        return
    lat, lon, age = fix
    if age > MAX_AGE_MINUTES:
        print(f"Letzter GPS-Fix ist {age:.0f} Minuten alt, wird ignoriert.")
        return

    locations = load_locations()
    match = None
    for loc in locations:
        try:
            dist = haversine_m(lat, lon, float(loc["lat"]), float(loc["lon"]))
        except (KeyError, ValueError, TypeError):
            continue
        if dist <= float(loc.get("radius_m", 150)):
            match = loc
            break

    if match is None:
        print(f"Keine bekannte Position fuer ({lat}, {lon}).")
        return

    active = current_connection()
    if active == match["connection"]:
        print(f"Schon auf {match['connection']} ({match['name']}).")
        return

    print(
        f"An Standort '{match['name']}' erkannt, aber aktiv ist "
        f"'{active}' statt '{match['connection']}' - wechsle."
    )
    connection_up(match["connection"])


if __name__ == "__main__":
    main()
