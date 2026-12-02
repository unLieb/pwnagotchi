"""
incomplete_handshake_cleanup - Web-UI zum Pruefen/Loeschen unvollstaendiger Handshakes

Pwnagotchi speichert fuer jeden Angriffsversuch eine .pcapng-Datei, auch wenn
dabei nie ein verwertbarer 4-Way-Handshake oder PMKID erfasst wurde (z.B. weil
der Client nie geantwortet hat). Solche Dateien sind fuer wpa-sec/pwncrack/
hashcat nutzlos, belegen aber dauerhaft Speicherplatz.

Dieses Plugin prueft jede .pcapng-Datei im Handshake-Verzeichnis per scapy auf:
  - PMKID (RSN-Vendor-KDE 00:0f:ac:04 im key_data einer M1-Nachricht), oder
  - ein vollstaendiges Nonce-Paar: mindestens eine ANonce-tragende Nachricht
    (M1 oder M3) UND mindestens eine MIC-Antwort (M2 oder M4).
Fehlt beides, gilt die Datei als unvollstaendig/unbrauchbar.

Alles laeuft primaer ueber die Web-UI (Pwnagotchi-Weboberflaeche -> Plugins
-> incomplete_handshake_cleanup):
  - "Scannen" zeigt fuer jede Datei an, ob sie vollstaendig, unvollstaendig
    oder nicht parsebar ist (Parse-Fehler werden nie zur Loeschung
    vorgeschlagen - im Zweifel aufbewahren).
  - Dateien, die juenger als min_age_minutes sind, werden als "zu neu"
    markiert und von der Loeschung ausgenommen (ein frisch laufender Angriff
    koennte noch nicht fertig sein).
  - Einzelne Dateien lassen sich per Checkbox abwaehlen, oder man loescht
    alle gerade als unvollstaendig erkannten Dateien auf einen Klick
    (mit Bestaetigungsdialog).

Optional gibt es eine automatische Loeschung im Hintergrund (standardmaessig
AUS): in einem festen Abstand (Tage) werden alle aktuell als "unvollstaendig"
erkannten Dateien automatisch geloescht - exakt dieselbe Logik/denselben
Sicherheitscheck wie der manuelle Button. Sinnvoll z.B. an Standorten mit
viel wiederkehrendem Durchgangsverkehr (Haltestelle vor der Tuer o.ae.), wo
auch "zufaellige" Handy-/Auto-Hotspots eine reelle Chance haben, beim
naechsten Mal doch noch einen vollstaendigen Handshake abzugeben, wenn man
sie vorher wieder zum Angriff freigibt.

Ein- und ausschalten sowie der Tage-Abstand lassen sich direkt im Web-UI
oben auf dieser Seite setzen (Checkbox + Tage-Feld + "Speichern") - wirkt
sofort, ohne config.toml anzufassen oder pwnagotchi neu zu starten. Die
config.toml-Werte unten sind nur der Startwert beim allerersten Laden;
danach gewinnt immer das, was zuletzt im Web-UI gespeichert wurde.

Wichtiger Hinweis zum Zusammenspiel mit handshake_memory_restore:
  Das Loeschen einer wirklich unvollstaendigen Datei ist hier erwuenscht,
  damit der zugehoerige AP beim naechsten Vorbeikommen erneut versucht wird
  (handshake_memory_restore verhindert sonst erneute Assoziation anhand des
  Dateinamens). Ein vollstaendiger, bereits geknackter Handshake wird von
  diesem Plugin nie zur Loeschung vorgeschlagen.

Konfiguration (config.toml):
    [main.plugins.incomplete_handshake_cleanup]
    enabled = true
    min_age_minutes = 10        # optional, Standardwert siehe oben
    auto_delete = false         # optional, Standard: aus (nur manueller Button)
    auto_delete_interval_days = 7   # optional, nur relevant wenn auto_delete = true
    backup_dir = "/etc/pwnagotchi/handshakes-backup"  # optional, Standardwert siehe oben
"""

import json
import logging
import os
import re
import time

from flask import Response, jsonify
from scapy.utils import PcapNgReader
from scapy.layers.dot11 import Dot11  # noqa: F401  (wird fuer scapys Layer-Bindings SNAP->EAPOL->EAPOL_KEY benoetigt)
from scapy.layers.eap import EAPOL_KEY

import pwnagotchi.plugins as plugins

PMKID_SIGNATURE = b"\x00\x0f\xac\x04"
ANONCE_MESSAGES = (1, 3)
RESPONSE_MESSAGES = (2, 4)


class IncompleteHandshakeCleanup(plugins.Plugin):
    __author__ = "unLieb"
    __version__ = "1.1.0"
    __license__ = "GPL3"
    __description__ = (
        "Web-UI: zeigt an, welche .pcapng-Dateien keinen vollstaendigen WPA-Handshake/PMKID "
        "enthalten, und erlaubt deren manuelle Loeschung per Knopfdruck. Optional: automatische "
        "Loeschung in einstellbarem Abstand (auto_delete / auto_delete_interval_days)."
    )

    def on_loaded(self):
        self.handshake_dir = self.options.get("handshake_dir", "/etc/pwnagotchi/handshakes")
        self.min_age_minutes = int(self.options.get("min_age_minutes", 10))
        self.backup_dir = self.options.get("backup_dir", "/etc/pwnagotchi/handshakes-backup")
        self._state_file = os.path.join(self.handshake_dir, ".incomplete_cleanup_last_run")
        self._settings_file = os.path.join(self.handshake_dir, ".incomplete_cleanup_settings.json")

        # config.toml liefert die Standardwerte; eine im Web-UI gespeicherte
        # Einstellung (siehe _load_settings_override) ueberschreibt sie beim
        # Laden und wirkt sofort, ohne config.toml anzufassen oder neu zu
        # starten.
        self.auto_delete = bool(self.options.get("auto_delete", False))
        self.auto_delete_interval_days = float(self.options.get("auto_delete_interval_days", 7))
        self._load_settings_override()

        logging.info(
            "[incomplete_handshake_cleanup] geladen (Verzeichnis: %s, min_age_minutes: %d, "
            "auto_delete: %s, auto_delete_interval_days: %s)",
            self.handshake_dir, self.min_age_minutes, self.auto_delete, self.auto_delete_interval_days,
        )

    # --------------------------------------------------------------- webhook

    def on_webhook(self, path, request):
        subpath = (path or "").strip("/")

        if subpath in ("", "/"):
            return Response(self._render_ui(), mimetype="text/html")

        if subpath == "api/scan":
            return jsonify(self._scan())

        if subpath == "api/delete":
            data = request.get_json(force=True, silent=True) or {}
            filenames = data.get("files") or []
            if not isinstance(filenames, list) or not filenames:
                return jsonify({"ok": False, "error": "keine Dateien angegeben"}), 400
            deleted, skipped = self._delete_filenames(filenames)
            return jsonify({"ok": True, "deleted": deleted, "skipped": skipped})

        if subpath == "api/settings" and request.method == "GET":
            return jsonify(self._settings_payload())

        if subpath == "api/settings" and request.method == "POST":
            return self._api_save_settings(request)

        return jsonify({"ok": False, "error": "not found"}), 404

    def _settings_payload(self):
        last_run = self._read_last_run()
        next_run = (last_run + self.auto_delete_interval_days * 86400) if (self.auto_delete and last_run) else None
        return {
            "auto_delete": self.auto_delete,
            "auto_delete_interval_days": self.auto_delete_interval_days,
            "last_run": last_run,
            "next_run": next_run,
        }

    def _api_save_settings(self, request):
        data = request.get_json(force=True, silent=True) or {}
        if "auto_delete" not in data or "auto_delete_interval_days" not in data:
            return jsonify({"ok": False, "error": "auto_delete und auto_delete_interval_days angeben"}), 400

        try:
            interval = float(data["auto_delete_interval_days"])
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "auto_delete_interval_days muss eine Zahl sein"}), 400
        if interval <= 0:
            return jsonify({"ok": False, "error": "auto_delete_interval_days muss groesser als 0 sein"}), 400

        self.auto_delete = bool(data["auto_delete"])
        self.auto_delete_interval_days = interval
        self._save_settings_override()

        logging.info(
            "[incomplete_handshake_cleanup] Einstellungen per Web-UI geaendert: "
            "auto_delete=%s, auto_delete_interval_days=%s",
            self.auto_delete, self.auto_delete_interval_days,
        )
        return jsonify({"ok": True, **self._settings_payload()})

    def _load_settings_override(self):
        try:
            with open(self._settings_file, "r") as fp:
                data = json.load(fp)
            self.auto_delete = bool(data["auto_delete"])
            self.auto_delete_interval_days = float(data["auto_delete_interval_days"])
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            pass

    def _save_settings_override(self):
        try:
            with open(self._settings_file, "w") as fp:
                json.dump(
                    {"auto_delete": self.auto_delete, "auto_delete_interval_days": self.auto_delete_interval_days},
                    fp,
                )
        except OSError:
            logging.exception("[incomplete_handshake_cleanup] Konnte Einstellungen nicht speichern")

    def _delete_filenames(self, filenames):
        """Loescht filenames, aber nur die, die _scan() JETZT noch als
        'unvollstaendig' einstuft - niemals blind auf eine evtl. veraltete
        Liste vertrauen. Gemeinsam genutzt vom manuellen Button und der
        automatischen Loeschung.

        Loescht auch die passende Kopie in backup_dir (falls vorhanden):
        sonst wuerde der naechste Lauf von fs-memory-sync.sh die Datei aus
        dem Backup zurueck ins Live-Verzeichnis kopieren, und die Loeschung
        waere binnen 2 Minuten wieder rueckgaengig gemacht (beobachtet,
        siehe Chat 2026-11-28)."""
        current = {e["filename"]: e for e in self._scan()}

        deleted = []
        skipped = []
        for fname in filenames:
            entry = current.get(fname)
            if entry is None or entry["status"] != "unvollstaendig":
                skipped.append(fname)
                continue
            fpath = os.path.join(self.handshake_dir, fname)
            try:
                os.remove(fpath)
                deleted.append(fname)
                logging.info("[incomplete_handshake_cleanup] geloescht: %s", fname)
            except OSError:
                logging.exception("[incomplete_handshake_cleanup] Konnte %s nicht loeschen", fname)
                skipped.append(fname)
                continue

            backup_path = os.path.join(self.backup_dir, fname)
            try:
                os.remove(backup_path)
            except FileNotFoundError:
                pass
            except OSError:
                logging.exception(
                    "[incomplete_handshake_cleanup] Konnte Backup-Kopie %s nicht loeschen", fname
                )

            gps_fname = fname[:-len(".pcapng")] + ".gps.json" if fname.endswith(".pcapng") else None
            if gps_fname:
                for base in (self.handshake_dir, self.backup_dir):
                    try:
                        os.remove(os.path.join(base, gps_fname))
                    except FileNotFoundError:
                        pass
                    except OSError:
                        logging.exception(
                            "[incomplete_handshake_cleanup] Konnte %s nicht loeschen", gps_fname
                        )

        return deleted, skipped

    # ------------------------------------------------------------- auto-run

    def on_epoch(self, agent, epoch, epoch_data):
        if not self.auto_delete:
            return
        try:
            self._run_auto_delete_if_due()
        except Exception:
            logging.exception("[incomplete_handshake_cleanup] Fehler bei automatischer Loeschung")

    def _run_auto_delete_if_due(self):
        last_run = self._read_last_run()
        interval_seconds = self.auto_delete_interval_days * 86400
        now = time.time()
        if last_run is not None and (now - last_run) < interval_seconds:
            return

        entries = self._scan()
        filenames = [e["filename"] for e in entries if e["status"] == "unvollstaendig"]
        if filenames:
            deleted, skipped = self._delete_filenames(filenames)
            logging.info(
                "[incomplete_handshake_cleanup] automatische Loeschung: %d geloescht, %d uebersprungen",
                len(deleted), len(skipped),
            )
        else:
            logging.info("[incomplete_handshake_cleanup] automatische Loeschung: nichts zu tun")

        self._write_last_run(now)

    def _read_last_run(self):
        try:
            with open(self._state_file, "r") as fp:
                return float(json.load(fp)["last_run"])
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            return None

    def _write_last_run(self, ts):
        try:
            with open(self._state_file, "w") as fp:
                json.dump({"last_run": ts}, fp)
        except OSError:
            logging.exception("[incomplete_handshake_cleanup] Konnte Zeitstempel nicht speichern")

    # ------------------------------------------------------------------ scan

    def _scan(self):
        entries = []
        if not os.path.isdir(self.handshake_dir):
            return entries

        now = time.time()
        min_age_seconds = self.min_age_minutes * 60

        for fname in sorted(os.listdir(self.handshake_dir)):
            if not fname.endswith(".pcapng"):
                continue
            fpath = os.path.join(self.handshake_dir, fname)
            try:
                stat = os.stat(fpath)
            except OSError:
                continue

            stem = fname[:-len(".pcapng")]
            match = re.match(r"^(.*)_([0-9a-fA-F]{12})$", stem)
            ssid = match.group(1) if match else stem
            bssid = match.group(2).lower() if match else ""
            bssid_display = ":".join(bssid[i:i + 2] for i in range(0, len(bssid), 2)) if bssid else "-"

            age_seconds = now - stat.st_mtime
            age_minutes = age_seconds / 60.0

            if age_seconds < min_age_seconds:
                status = "zu_neu"
            else:
                try:
                    status = "vollstaendig" if self._is_complete_handshake(fpath) else "unvollstaendig"
                except Exception:
                    logging.exception("[incomplete_handshake_cleanup] Parse-Fehler bei %s", fname)
                    status = "parse_fehler"

            entries.append({
                "filename": fname,
                "ssid": ssid or "(verstecktes Netzwerk)",
                "bssid": bssid_display,
                "size_kb": round(stat.st_size / 1024.0, 1),
                "age_minutes": round(age_minutes, 1),
                "status": status,
            })

        entries.sort(key=lambda e: (e["status"] != "unvollstaendig", -e["age_minutes"]))
        return entries

    def _is_complete_handshake(self, fpath):
        messages_seen = set()
        has_pmkid = False

        for pkt in PcapNgReader(fpath):
            key_layer = pkt.getlayer(EAPOL_KEY)
            if key_layer is None:
                continue

            msg = self._classify_message(key_layer)
            if msg is not None:
                messages_seen.add(msg)

            if msg == 1 and self._has_pmkid(key_layer):
                has_pmkid = True

        if has_pmkid:
            return True

        has_anonce = bool(messages_seen & set(ANONCE_MESSAGES))
        has_response = bool(messages_seen & set(RESPONSE_MESSAGES))
        return has_anonce and has_response

    @staticmethod
    def _classify_message(key_layer):
        ack = int(key_layer.key_ack)
        mic = int(key_layer.has_key_mic)
        secure = int(key_layer.secure)

        if ack == 1 and mic == 0:
            return 1
        if ack == 0 and mic == 1 and secure == 0:
            return 2
        if ack == 1 and mic == 1 and secure == 1:
            return 3
        if ack == 0 and mic == 1 and secure == 1:
            return 4
        return None

    @staticmethod
    def _has_pmkid(key_layer):
        try:
            key_data = bytes(key_layer.key_data)
        except Exception:
            return False
        return PMKID_SIGNATURE in key_data

    # ------------------------------------------------------------------- UI

    def _render_ui(self):
        csrf_token = ""
        try:
            from flask_wtf.csrf import generate_csrf
            csrf_token = generate_csrf()
        except Exception:
            pass

        html = """
<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<meta name="csrf-token" content="__CSRF_TOKEN__">
<title>Handshake-Cleanup</title>
<link rel="icon" type="image/png" href="/images/pwnagotchi.png">
<link rel="apple-touch-icon" href="/images/pwnagotchi.png">
<style>
  * { box-sizing: border-box; }
  body { margin: 0; padding: 16px; background: #0a0a0a; color: #d0d0d0; font-family: "Courier New", monospace; }
  h1 { color: #4caf50; font-size: 1.2em; margin: 0 0 4px; }
  .sub { font-size: 0.8em; color: #888; margin-bottom: 14px; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
  .btn { padding: 7px 12px; border: 1px solid #4caf50; background: #0a0a0a; color: #4caf50; cursor: pointer; font-family: inherit; font-size: 0.85em; border-radius: 3px; }
  .btn:hover { background: #4caf50; color: #0a0a0a; }
  .btn-del { border-color: #e53935; color: #e53935; }
  .btn-del:hover { background: #e53935; color: #0a0a0a; }
  .summary { font-size: 0.85em; color: #888; }
  .summary b { color: #4caf50; }
  table { width: 100%; border-collapse: collapse; font-size: 0.85em; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #222; }
  th { color: #4caf50; border-bottom: 1px solid #4caf50; text-transform: uppercase; font-size: 0.75em; }
  tr:hover { background: #151515; }
  .mono { font-family: monospace; color: #888; }
  .st-ok { color: #4caf50; font-weight: bold; }
  .st-bad { color: #e53935; font-weight: bold; }
  .st-new { color: #888; }
  .st-err { color: #ffb300; }
  .empty { text-align: center; color: #555; padding: 24px; }
  .msg { margin-top: 10px; font-size: 0.85em; min-height: 16px; }
  .msg.ok { color: #4caf50; }
  .msg.err { color: #e53935; }
  .panel { border: 1px solid #222; border-radius: 4px; padding: 10px 12px; margin-bottom: 14px; }
  .panel-title { color: #4caf50; font-size: 0.8em; text-transform: uppercase; margin-bottom: 8px; }
  .panel-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 0.85em; }
  .panel-row label { display: flex; align-items: center; gap: 6px; cursor: pointer; }
  .panel-row input[type="number"] { width: 70px; background: #0a0a0a; border: 1px solid #333; color: #d0d0d0; padding: 4px 6px; font-family: inherit; }
  .panel-info { font-size: 0.78em; color: #777; margin-top: 6px; }
</style>
</head>
<body>
  <h1>&#128465; Handshake-Cleanup</h1>
  <div class="sub">Dateien ohne vollstaendigen WPA-Handshake/PMKID finden und auf Wunsch loeschen</div>

  <div class="panel">
    <div class="panel-title">Automatische Loeschung</div>
    <div class="panel-row">
      <label><input type="checkbox" id="autoDeleteEnabled"> aktiv</label>
      <span>alle</span>
      <input type="number" id="autoDeleteInterval" min="0.1" step="0.5" value="7">
      <span>Tage</span>
      <button class="btn" onclick="saveSettings()">Speichern</button>
    </div>
    <div class="panel-info" id="settingsInfo"></div>
  </div>

  <div class="bar">
    <button class="btn" onclick="scan()">&#8635; Scannen</button>
    <button class="btn btn-del" onclick="deleteSelected()">Ausgewaehlte loeschen</button>
    <button class="btn btn-del" onclick="deleteAllIncomplete()">Alle unvollstaendigen loeschen</button>
    <span class="summary" id="summary"></span>
  </div>

  <table id="tbl">
    <thead>
      <tr><th></th><th>SSID</th><th>BSSID</th><th>Groesse</th><th>Alter</th><th>Status</th></tr>
    </thead>
    <tbody id="tbody"></tbody>
  </table>
  <div class="msg" id="msg"></div>

<script>
function csrfToken() {
  const m = document.querySelector('meta[name="csrf-token"]');
  return m ? m.getAttribute('content') : '';
}
async function api(url, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (options.method === 'POST') {
    const t = csrfToken();
    if (t) headers['X-CSRFToken'] = t;
  }
  const res = await fetch(url, { ...options, headers });
  let body = {};
  try { body = await res.json(); } catch (e) {}
  return { ok: res.ok, body };
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
const STATUS_LABEL = {
  vollstaendig: ['st-ok', 'vollstaendig'],
  unvollstaendig: ['st-bad', 'unvollstaendig'],
  zu_neu: ['st-new', 'zu neu'],
  parse_fehler: ['st-err', 'Parse-Fehler'],
};
let lastScan = [];
async function scan() {
  const msg = document.getElementById('msg');
  msg.textContent = 'Scanne...';
  msg.className = 'msg';
  const { ok, body } = await api('/plugins/incomplete_handshake_cleanup/api/scan');
  if (!ok) { msg.textContent = 'Fehler beim Scannen'; msg.className = 'msg err'; return; }
  lastScan = body || [];
  render();
  msg.textContent = '';
}
function formatAge(minutes) {
  if (minutes < 60) return `${minutes} min`;
  const hours = minutes / 60;
  if (hours < 24) return `${hours.toFixed(1)} h`;
  return `${(hours / 24).toFixed(1)} d`;
}
function render() {
  const tbody = document.getElementById('tbody');
  const total = lastScan.length;
  const bad = lastScan.filter(e => e.status === 'unvollstaendig').length;
  const good = lastScan.filter(e => e.status === 'vollstaendig').length;
  document.getElementById('summary').innerHTML = `<b>${total}</b> gesamt &middot; <b>${good}</b> vollstaendig &middot; <b>${bad}</b> unvollstaendig`;
  tbody.innerHTML = lastScan.map(e => {
    const [cls, label] = STATUS_LABEL[e.status] || ['', e.status];
    const checkable = e.status === 'unvollstaendig';
    return `
      <tr>
        <td>${checkable ? `<input type="checkbox" class="rowchk" data-fname="${escapeHtml(e.filename)}">` : ''}</td>
        <td>${escapeHtml(e.ssid)}</td>
        <td class="mono">${escapeHtml(e.bssid)}</td>
        <td>${e.size_kb} KB</td>
        <td>${formatAge(e.age_minutes)}</td>
        <td class="${cls}">${label}</td>
      </tr>
    `;
  }).join('') || '<tr><td colspan="6" class="empty">Keine Handshake-Dateien gefunden</td></tr>';
}
async function doDelete(filenames) {
  const msg = document.getElementById('msg');
  if (!filenames.length) { msg.textContent = 'Keine Dateien ausgewaehlt'; msg.className = 'msg err'; return; }
  if (!confirm(`${filenames.length} Datei(en) endgueltig loeschen?`)) return;
  const { ok, body } = await api('/plugins/incomplete_handshake_cleanup/api/delete', { method: 'POST', body: JSON.stringify({ files: filenames }) });
  if (ok && body.ok) {
    msg.textContent = `${body.deleted.length} geloescht${body.skipped.length ? ', ' + body.skipped.length + ' uebersprungen' : ''}`;
    msg.className = 'msg ok';
    scan();
  } else {
    msg.textContent = (body && body.error) || 'Fehler beim Loeschen';
    msg.className = 'msg err';
  }
}
function deleteSelected() {
  const filenames = Array.from(document.querySelectorAll('.rowchk:checked')).map(el => el.dataset.fname);
  doDelete(filenames);
}
function deleteAllIncomplete() {
  const filenames = lastScan.filter(e => e.status === 'unvollstaendig').map(e => e.filename);
  doDelete(filenames);
}
function fmtWhen(unixSeconds) {
  if (!unixSeconds) return null;
  return new Date(unixSeconds * 1000).toLocaleString('de-DE');
}
function renderSettingsInfo(s) {
  const info = document.getElementById('settingsInfo');
  if (!s.auto_delete) { info.textContent = 'Automatische Loeschung ist aus - nur der manuelle Button loescht.'; return; }
  const last = fmtWhen(s.last_run);
  const next = fmtWhen(s.next_run);
  info.textContent = (last ? `Letzter Lauf: ${last}. ` : 'Noch nie gelaufen. ')
    + (next ? `Naechster Lauf: ${next}.` : 'Naechster Lauf: beim naechsten Epoch faellig.');
}
async function loadSettings() {
  const { ok, body } = await api('/plugins/incomplete_handshake_cleanup/api/settings');
  if (!ok) return;
  document.getElementById('autoDeleteEnabled').checked = !!body.auto_delete;
  document.getElementById('autoDeleteInterval').value = body.auto_delete_interval_days;
  renderSettingsInfo(body);
}
async function saveSettings() {
  const msg = document.getElementById('msg');
  const auto_delete = document.getElementById('autoDeleteEnabled').checked;
  const auto_delete_interval_days = parseFloat(document.getElementById('autoDeleteInterval').value);
  if (!(auto_delete_interval_days > 0)) {
    msg.textContent = 'Tage-Wert muss groesser als 0 sein';
    msg.className = 'msg err';
    return;
  }
  const { ok, body } = await api('/plugins/incomplete_handshake_cleanup/api/settings', {
    method: 'POST',
    body: JSON.stringify({ auto_delete, auto_delete_interval_days }),
  });
  if (ok && body.ok) {
    msg.textContent = 'Einstellungen gespeichert';
    msg.className = 'msg ok';
    renderSettingsInfo(body);
  } else {
    msg.textContent = (body && body.error) || 'Fehler beim Speichern';
    msg.className = 'msg err';
  }
}
scan();
loadSettings();
</script>
</body>
</html>
        """
        return html.replace("__CSRF_TOKEN__", csrf_token)
