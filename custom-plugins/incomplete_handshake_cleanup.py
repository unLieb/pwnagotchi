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

Es gibt KEINE automatische Loeschung im Hintergrund. Alles laeuft ueber die
Web-UI (Pwnagotchi-Weboberflaeche -> Plugins -> incomplete_handshake_cleanup):
  - "Scannen" zeigt fuer jede Datei an, ob sie vollstaendig, unvollstaendig
    oder nicht parsebar ist (Parse-Fehler werden nie zur Loeschung
    vorgeschlagen - im Zweifel aufbewahren).
  - Dateien, die juenger als min_age_minutes sind, werden als "zu neu"
    markiert und von der Loeschung ausgenommen (ein frisch laufender Angriff
    koennte noch nicht fertig sein).
  - Einzelne Dateien lassen sich per Checkbox abwaehlen, oder man loescht
    alle gerade als unvollstaendig erkannten Dateien auf einen Klick
    (mit Bestaetigungsdialog).

Wichtiger Hinweis zum Zusammenspiel mit handshake_memory_restore:
  Das Loeschen einer wirklich unvollstaendigen Datei ist hier erwuenscht,
  damit der zugehoerige AP beim naechsten Vorbeikommen erneut versucht wird
  (handshake_memory_restore verhindert sonst erneute Assoziation anhand des
  Dateinamens). Ein vollstaendiger, bereits geknackter Handshake wird von
  diesem Plugin nie zur Loeschung vorgeschlagen.

Konfiguration (config.toml):
    [main.plugins.incomplete_handshake_cleanup]
    enabled = true
    min_age_minutes = 10   # optional, Standardwert siehe oben
"""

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
    __version__ = "1.0.0"
    __license__ = "GPL3"
    __description__ = (
        "Web-UI: zeigt an, welche .pcapng-Dateien keinen vollstaendigen WPA-Handshake/PMKID "
        "enthalten, und erlaubt deren manuelle Loeschung per Knopfdruck."
    )

    def on_loaded(self):
        self.handshake_dir = self.options.get("handshake_dir", "/etc/pwnagotchi/handshakes")
        self.min_age_minutes = int(self.options.get("min_age_minutes", 10))
        logging.info(
            "[incomplete_handshake_cleanup] geladen (Verzeichnis: %s, min_age_minutes: %d)",
            self.handshake_dir, self.min_age_minutes,
        )

    # --------------------------------------------------------------- webhook

    def on_webhook(self, path, request):
        subpath = (path or "").strip("/")

        if subpath in ("", "/"):
            return Response(self._render_ui(), mimetype="text/html")

        if subpath == "api/scan":
            return jsonify(self._scan())

        if subpath == "api/delete":
            return self._api_delete(request)

        return jsonify({"ok": False, "error": "not found"}), 404

    def _api_delete(self, request):
        data = request.get_json(force=True, silent=True) or {}
        filenames = data.get("files") or []
        if not isinstance(filenames, list) or not filenames:
            return jsonify({"ok": False, "error": "keine Dateien angegeben"}), 400

        # Sicherheitscheck: nur Dateien loeschen, die wir selbst gerade als
        # "unvollstaendig" und "alt genug" einstufen - niemals blind auf den
        # vom Client gesendeten Dateinamen vertrauen.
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

        return jsonify({"ok": True, "deleted": deleted, "skipped": skipped})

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
</style>
</head>
<body>
  <h1>&#128465; Handshake-Cleanup</h1>
  <div class="sub">Dateien ohne vollstaendigen WPA-Handshake/PMKID finden und auf Wunsch loeschen</div>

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
        <td>${e.age_minutes} min</td>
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
scan();
</script>
</body>
</html>
        """
        return html.replace("__CSRF_TOKEN__", csrf_token)
