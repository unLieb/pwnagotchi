"""
handshake_backup_restore - Stellt echte Handshake-Dateien aus einem
unabhaengigen Backup-Verzeichnis wieder her, bevor Pwnagotchi zu scannen
beginnt.

Hintergrund: Pwnagotchis eigenes fs.memory-Backing-Verzeichnis fuer
handshakes (/run/pwnagotchi/disk/handshakes) wird offenbar bei JEDEM Boot
auf den Image-Urzustand zurueckgesetzt - vermutlich durch einen internen
rsync --delete-after in der falschen Richtung waehrend setup_mounts(),
noch bevor unser fs-memory-sync.timer ueberhaupt zum ersten Mal laufen
kann (siehe Chat vom 2026-11-28, github.com/jayofelony/pwnagotchi#653).

Deshalb sichert fs-memory-sync.sh die echten Handshakes (und ihre
begleitenden .gps.json-Dateien sowie die Upload-/Crack-Statusdateien)
zusaetzlich in ein komplett unabhaengiges Verzeichnis
(/etc/pwnagotchi/handshakes-backup), das Pwnagotchis fs.memory-Code nie
anfasst. Dieses Plugin kopiert beim Start (on_ready, bevor neue Captures
passieren) alle dort gesicherten Dateien zurueck in die RAM-gehaltene
handshakes-Mount, damit ein Neustart - egal ob sauber oder Stromausriss -
keine bereits gesammelten Handshakes mehr verliert.

Konfiguration (config.toml):
    [main.plugins.handshake_backup_restore]
    enabled = true
"""

import logging
import os
import shutil

import pwnagotchi.plugins as plugins


class HandshakeBackupRestore(plugins.Plugin):
    __author__ = "unLieb"
    __version__ = "1.0.0"
    __license__ = "GPL3"
    __description__ = (
        "Kopiert beim Start Handshakes aus dem unabhaengigen Backup-Verzeichnis "
        "zurueck in die RAM-Mount, da Pwnagotchis eigenes fs.memory-Backing bei "
        "jedem Boot geleert wird."
    )

    def on_loaded(self):
        self.handshake_dir = self.options.get("handshake_dir", "/etc/pwnagotchi/handshakes")
        self.backup_dir = self.options.get("backup_dir", "/etc/pwnagotchi/handshakes-backup")
        logging.info(
            "[handshake_backup_restore] geladen (Backup: %s -> Live: %s)",
            self.backup_dir, self.handshake_dir,
        )

    def on_ready(self, agent):
        if not os.path.isdir(self.backup_dir):
            logging.info(
                "[handshake_backup_restore] kein Backup-Verzeichnis vorhanden, nichts wiederherzustellen"
            )
            return

        restored = 0
        for fname in os.listdir(self.backup_dir):
            src = os.path.join(self.backup_dir, fname)
            dst = os.path.join(self.handshake_dir, fname)
            if not os.path.isfile(src) or os.path.exists(dst):
                continue
            try:
                shutil.copy2(src, dst)
                restored += 1
            except Exception:
                logging.exception(
                    "[handshake_backup_restore] konnte %s nicht wiederherstellen", fname
                )

        if restored:
            logging.info(
                "[handshake_backup_restore] %d Datei(en) aus dem Backup wiederhergestellt",
                restored,
            )
        else:
            logging.info(
                "[handshake_backup_restore] keine neuen Dateien aus dem Backup wiederherzustellen"
            )
