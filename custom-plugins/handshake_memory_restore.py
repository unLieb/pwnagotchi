"""
handshake_memory_restore - Stellt Pwnagotchis "schon erledigt"-Gedaechtnis wieder her

Pwnagotchi merkt sich bereits erfasste Handshakes nur in der Laufzeit-Variable
agent._handshakes (RAM). Diese wird ausschliesslich bei Pwnagotchis EIGENEM
internen Neustart (_reboot()/_restart(), z.B. durch die KI selbst) in eine
Recovery-Datei gesichert und wiederhergestellt - NICHT aber, wenn der Prozess
von aussen per 'systemctl restart pwnagotchi' neu gestartet wird (z.B. nach
Config-Aenderungen). Und beim normalen Hochfahren wird diese Liste auch nicht
aus den bereits vorhandenen .pcapng-Dateien neu aufgebaut.

Ergebnis ohne dieses Plugin: Jeder externe Neustart loescht das Gedaechtnis
komplett. Ein AP, dessen Passwort laengst bekannt ist, wird beim naechsten
Vorbeikommen wieder angegriffen und erneut aufgezeichnet.

Dieses Plugin baut beim Start (on_ready) agent._handshakes aus den
vorhandenen Dateinamen im handshakes-Verzeichnis wieder auf (Konvention:
<SSID>_<bssid-ohne-doppelpunkte>.pcapng), damit zumindest diese Information
einen externen Neustart uebersteht.

Wichtige Einschraenkung: pwnagotchi._should_interact() wird fuer Assoziation
mit dem AP-MAC geprueft (dadurch verhindert dieses Plugin erneute
Assoziations-Versuche gegen bereits bekannte APs zuverlaessig), fuer Deauth
aber mit dem STATION-MAC des jeweiligen Clients (agent.py: deauth() prueft
_should_interact(sta['mac'])). Da aus den Dateinamen nur die AP-BSSID bekannt
ist, nicht die MAC-Adressen der einzelnen Clients, kann dieses Plugin einen
erneuten Deauth-Versuch gegen einen NEUEN/ANDEREN Client desselben, bereits
bekannten APs nicht verhindern - das ist Pwnagotchis Kerndesign (pro
Client-AP-Paar, nicht rein pro AP) und liegt ausserhalb dessen, was sich
sauber von aussen patchen laesst.

Konfiguration (config.toml):
    [main.plugins.handshake_memory_restore]
    enabled = true
    handshake_dir = "/etc/pwnagotchi/handshakes"  # optional, Standardwert siehe oben
"""

import logging
import os
import re

import pwnagotchi.plugins as plugins


class HandshakeMemoryRestore(plugins.Plugin):
    __author__ = "unLieb"
    __version__ = "1.0.0"
    __license__ = "GPL3"
    __description__ = (
        "Baut agent._handshakes beim Start aus den vorhandenen .pcapng-Dateien "
        "wieder auf, damit ein externer Neustart (systemctl restart) nicht dazu "
        "fuehrt, dass bereits erfasste Access Points erneut angegriffen werden."
    )

    def on_loaded(self):
        self.handshake_dir = self.options.get("handshake_dir", "/etc/pwnagotchi/handshakes")
        logging.info("[handshake_memory_restore] geladen (Verzeichnis: %s)", self.handshake_dir)

    def on_ready(self, agent):
        if not os.path.isdir(self.handshake_dir):
            logging.warning(
                "[handshake_memory_restore] Verzeichnis %s existiert nicht, nichts wiederhergestellt",
                self.handshake_dir,
            )
            return

        restored = 0
        for fname in os.listdir(self.handshake_dir):
            if not fname.endswith(".pcapng"):
                continue
            stem = fname[:-len(".pcapng")]
            # Dateiname-Konvention: <SSID-ohne-Sonderzeichen>_<bssid-ohne-doppelpunkte>
            match = re.match(r"^(.*)_([0-9a-fA-F]{12})$", stem)
            if not match:
                continue

            bssid = match.group(2).lower()
            bssid_colon = ":".join(bssid[i:i + 2] for i in range(0, len(bssid), 2))
            # _has_handshake() macht einen simplen Substring-Check auf den Keys
            # von agent._handshakes (Format normalerweise "sta_mac -> ap_mac").
            # Ein Key, der nur die AP-BSSID enthaelt, reicht dafuer aus.
            key = "restored -> %s" % bssid_colon

            if key not in agent._handshakes:
                agent._handshakes[key] = {"restored_from_file": fname}
                restored += 1

        if restored:
            logging.info(
                "[handshake_memory_restore] %d bereits bekannte BSSID(s) wiederhergestellt "
                "(werden nicht erneut assoziiert)",
                restored,
            )
        else:
            logging.info("[handshake_memory_restore] keine vorhandenen Handshakes zum Wiederherstellen gefunden")
