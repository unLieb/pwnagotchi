"""
speed_personality - Passt die Recon-Timing-Parameter automatisch an, je
nachdem ob sich das Geraet gerade bewegt (zu Fuss/Rad/Auto/Bahn unterwegs)
oder steht (zuhause, Buero).

Hintergrund: pwnagotchis Standardwerte (recon_time=30s, hop_recon_time=10s,
min_recon_time=5s) gehen davon aus, dass man laenger an einem Ort bleibt -
bei einem kurzen Vorbeikommen (z.B. auf dem Arbeitsweg) ist das zu traege:
das Geraet "beobachtet" noch, waehrend man schon laengst weitergezogen ist,
und es kommt nie zum eigentlichen Angriffsversuch. Siehe Chat 2026-11-29/30.

Dieses Plugin berechnet aus zwei aufeinanderfolgenden GPS-Fixes (ueber
bettercaps eigenes GPS-Modul, dieselbe Quelle wie pwnagotchi/gps.py nutzt)
eine grobe Geschwindigkeit in km/h und schaltet bei Ueberschreiten einer
Schwelle auf schnellere ("mobile") Recon-Werte um - und zurueck auf die beim
Start vorgefundenen ("normalen") Werte, sobald die Geschwindigkeit wieder
unter eine niedrigere Schwelle faellt (Hysterese gegen staendiges Hin- und
Herschalten an der Grenze).

Die eigentliche Umschaltung passiert durch direktes Veraendern von
agent._config['personality'][...] - pwnagotchi liest diese Werte bei jedem
Recon-Zyklus frisch aus diesem Dict (agent.py: self._config['personality']
['recon_time'] etc.), ein Neustart ist dafuer nicht noetig (bestaetigt am
Beispiel der channels.py-Strategie, die auf dieselbe Weise funktioniert).

Konfiguration (config.toml):
    [main.plugins.speed_personality]
    enabled = true
    speed_enter_mobile_kmh = 8   # optional, ab hier gilt "mobil"
    speed_exit_mobile_kmh = 4    # optional, erst darunter wieder "normal"
    mobile_recon_time = 5        # optional
    mobile_hop_recon_time = 2    # optional
    mobile_min_recon_time = 1    # optional

Status/Debug: /plugins/speed_personality/ im Web-UI zeigt aktuellen Modus,
letzte berechnete Geschwindigkeit und die Werte fuer beide Modi.
"""

import logging
from datetime import datetime, timezone

from flask import Response

import pwnagotchi.plugins as plugins

PERSONALITY_KEYS = ("recon_time", "hop_recon_time", "min_recon_time")


def _haversine_m(lat1, lon1, lat2, lon2):
    from math import radians, sin, cos, sqrt, atan2
    r = 6371000.0
    p1, p2 = radians(lat1), radians(lat2)
    dp = radians(lat2 - lat1)
    dl = radians(lon2 - lon1)
    a = sin(dp / 2) ** 2 + cos(p1) * cos(p2) * sin(dl / 2) ** 2
    return r * 2 * atan2(sqrt(a), sqrt(1 - a))


class SpeedPersonality(plugins.Plugin):
    __author__ = "unLieb"
    __version__ = "1.0.0"
    __license__ = "GPL3"
    __description__ = (
        "Schaltet bei Bewegung (GPS-Geschwindigkeit) automatisch auf schnellere "
        "Recon-Timing-Werte um, damit kurze Begegnungen unterwegs nicht verpasst werden."
    )

    def on_loaded(self):
        self.enter_kmh = float(self.options.get("speed_enter_mobile_kmh", 8))
        self.exit_kmh = float(self.options.get("speed_exit_mobile_kmh", 4))
        self.mobile_values = {
            "recon_time": float(self.options.get("mobile_recon_time", 5)),
            "hop_recon_time": float(self.options.get("mobile_hop_recon_time", 2)),
            "min_recon_time": float(self.options.get("mobile_min_recon_time", 1)),
        }

        self._base_values = None  # beim ersten on_epoch aus der echten Config uebernommen
        self._last_fix = None     # (lat, lon, updated_dt)
        self.mode = "normal"
        self.last_speed_kmh = None

        logging.info(
            "[speed_personality] geladen (enter: %.1f km/h, exit: %.1f km/h, mobile: %s)",
            self.enter_kmh, self.exit_kmh, self.mobile_values,
        )

    def on_epoch(self, agent, epoch, epoch_data):
        try:
            self._check(agent)
        except Exception:
            logging.exception("[speed_personality] Fehler bei der Geschwindigkeitspruefung")

    def _check(self, agent):
        personality = agent._config["personality"]

        if self._base_values is None:
            # Erststart: das, was gerade in config.toml/defaults.toml steht,
            # ist "normal" - dahin schalten wir zurueck, wenn wieder langsam.
            self._base_values = {k: personality[k] for k in PERSONALITY_KEYS}

        fix = self._read_fix(agent)
        if fix is None:
            return  # kein (brauchbarer) Fix - letzten bekannten Modus beibehalten

        lat, lon, updated = fix
        if self._last_fix is not None:
            last_lat, last_lon, last_updated = self._last_fix
            dt_seconds = (updated - last_updated).total_seconds()
            if dt_seconds > 0.5:  # derselbe/zu nah beieinanderliegender Fix wird ignoriert
                distance_m = _haversine_m(last_lat, last_lon, lat, lon)
                speed_kmh = (distance_m / dt_seconds) * 3.6
                self.last_speed_kmh = speed_kmh
                self._apply_mode(personality, speed_kmh)
                self._last_fix = (lat, lon, updated)
        else:
            self._last_fix = (lat, lon, updated)

    def _read_fix(self, agent):
        try:
            gps = agent.session().get("gps") or {}
        except Exception:
            return None

        lat, lon, updated = gps.get("Latitude"), gps.get("Longitude"), gps.get("Updated")
        if not lat or not lon or not updated or str(gps.get("FixQuality")) == "0":
            return None
        try:
            updated_dt = datetime.fromisoformat(updated)
        except ValueError:
            return None
        return float(lat), float(lon), updated_dt

    def _apply_mode(self, personality, speed_kmh):
        if self.mode == "normal" and speed_kmh >= self.enter_kmh:
            self._switch(personality, "mobile", self.mobile_values)
        elif self.mode == "mobile" and speed_kmh < self.exit_kmh:
            self._switch(personality, "normal", self._base_values)

    def _switch(self, personality, new_mode, values):
        for key, value in values.items():
            personality[key] = value
        self.mode = new_mode
        logging.info(
            "[speed_personality] %.1f km/h -> Modus '%s' (%s)",
            self.last_speed_kmh, new_mode, values,
        )

    # ------------------------------------------------------------------- UI

    def on_webhook(self, path, request):
        html = f"""
<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Speed-Personality</title>
<link rel="icon" type="image/png" href="/images/pwnagotchi.png">
<style>
  body {{ margin: 0; padding: 16px; background: #0a0a0a; color: #d0d0d0; font-family: "Courier New", monospace; }}
  h1 {{ color: #4caf50; font-size: 1.2em; margin: 0 0 14px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9em; }}
  td {{ padding: 6px 8px; border-bottom: 1px solid #222; }}
  td:first-child {{ color: #888; }}
  .mode-mobile {{ color: #ffb300; font-weight: bold; }}
  .mode-normal {{ color: #4caf50; font-weight: bold; }}
</style>
</head>
<body>
  <h1>&#128664; Speed-Personality</h1>
  <table>
    <tr><td>Aktueller Modus</td><td class="mode-{self.mode}">{self.mode}</td></tr>
    <tr><td>Letzte berechnete Geschwindigkeit</td><td>{f"{self.last_speed_kmh:.1f} km/h" if self.last_speed_kmh is not None else "-"}</td></tr>
    <tr><td>Schwelle "mobil ab"</td><td>{self.enter_kmh:.1f} km/h</td></tr>
    <tr><td>Schwelle "normal ab"</td><td>{self.exit_kmh:.1f} km/h</td></tr>
    <tr><td>Werte normal</td><td>{self._base_values or "(noch nicht ermittelt)"}</td></tr>
    <tr><td>Werte mobil</td><td>{self.mobile_values}</td></tr>
  </table>
</body>
</html>
        """
        return Response(html, mimetype="text/html")
