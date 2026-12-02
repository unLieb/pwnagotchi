"""
ina219_ups - Akkustand-Anzeige fuer INA219-basierte UPS-Boards (z.B. Seengreat Pi Zero UPS HUB)

Das verbaute Seengreat UPS-Expansion-Board (wie auch viele andere generische
UPS-HATs, z.B. Waveshare) nutzt den INA219-Chip zur Spannungs-/Strommessung
per I2C, NICHT den CW2015 (Geekworm UPS Lite) oder das proprietaere PiSugar-
Protokoll - die beiden UPS-Plugins, die bei Pwnagotchi standardmaessig
mitgeliefert werden (ups_lite.py, pisugar3.py), passen daher nicht zu diesem
Board.

Dieses Plugin liest direkt das Bus-Voltage-Register des INA219 (Register
0x02, kalibrierungsunabhaengig, LSB=4mV) und rechnet die gemessene Spannung
anhand einer einfachen Entladekurve fuer eine einzelne 3.7V-Lithiumzelle
(18650) in einen groben Prozentwert um. Eine Lade-/Entladerichtung wird
bewusst NICHT angezeigt, da dafuer das Shunt-Voltage-Register kalibriert
und die Stromrichtung (Verkabelung) des jeweiligen Boards bekannt sein
muesste - beides ist aus der Produktseite nicht ersichtlich. Lieber keine
Angabe als eine falsche.

Die I2C-Adresse wurde per Scan ermittelt (0x43 auf Bus 1) - bei anderen
INA219-Boards kann sie abweichen, daher konfigurierbar.

Konfiguration (config.toml):
    [main.plugins.ina219_ups]
    enabled = true
    i2c_bus = 1
    i2c_address = 0x43
"""

import logging

import pwnagotchi.plugins as plugins
import pwnagotchi.ui.fonts as fonts
from pwnagotchi.ui.components import LabeledValue
from pwnagotchi.ui.view import BLACK

REG_BUS_VOLTAGE = 0x02

# Kalibrierung uebernommen von der 4-LED-Anzeige des Seengreat-Boards selbst
# (https://seengreat.com/product/333/..., Tabelle "Four LEDs display the
# current battery voltage status"), damit unser Prozentwert mit der
# Hardware-LED-Anzeige uebereinstimmt. Jede LED-Stufe = 25%.
#   3.87-4.20V -> alle 4 LEDs an   (75-100%)
#   3.70-3.87V -> 3 LEDs an        (50-75%)
#   3.55-3.70V -> 2 LEDs an        (25-50%)
#   3.40-3.55V -> 1 LED an         (0-25%)
VOLTAGE_CURVE = [
    (4.20, 100),
    (3.87, 75),
    (3.70, 50),
    (3.55, 25),
    (3.40, 0),
]


def voltage_to_percent(voltage):
    if voltage >= VOLTAGE_CURVE[0][0]:
        return 100
    if voltage <= VOLTAGE_CURVE[-1][0]:
        return 0
    for (v_hi, p_hi), (v_lo, p_lo) in zip(VOLTAGE_CURVE, VOLTAGE_CURVE[1:]):
        if v_lo <= voltage <= v_hi:
            ratio = (voltage - v_lo) / (v_hi - v_lo)
            return round(p_lo + ratio * (p_hi - p_lo))
    return 0


class Ina219Ups(plugins.Plugin):
    __author__ = "unLieb"
    __version__ = "1.0.0"
    __license__ = "GPL3"
    __description__ = (
        "Zeigt Akkuspannung/-stand eines INA219-basierten UPS-Boards (z.B. Seengreat "
        "Pi Zero UPS HUB) im Display an."
    )

    def __init__(self):
        self._bus = None
        self._level = "ok"  # ok -> warn -> critical, logged only on transition

    def on_loaded(self):
        self.i2c_bus_num = int(self.options.get("i2c_bus", 1))
        self.i2c_address = int(self.options.get("i2c_address", 0x43))
        self.warn_percent = int(self.options.get("warn_percent", 20))
        self.critical_percent = int(self.options.get("critical_percent", 10))

        try:
            import smbus2
            self._bus = smbus2.SMBus(self.i2c_bus_num)
        except Exception:
            logging.exception(
                "[ina219_ups] konnte I2C-Bus %d nicht oeffnen", self.i2c_bus_num
            )
            self._bus = None

        logging.info(
            "[ina219_ups] geladen (Bus: %d, Adresse: 0x%02x)",
            self.i2c_bus_num, self.i2c_address,
        )

    def on_ui_setup(self, ui):
        ui.add_element(
            "ups",
            LabeledValue(
                color=BLACK, label="UPS", value="0%",
                position=(ui.width() / 2 + 15, 0),
                label_font=fonts.Bold, text_font=fonts.Medium,
            ),
        )

    def on_unload(self, ui):
        with ui._lock:
            ui.remove_element("ups")
        if self._bus is not None:
            try:
                self._bus.close()
            except Exception:
                pass

    def on_ui_update(self, ui):
        voltage = self._read_voltage()
        if voltage is None:
            return
        percent = voltage_to_percent(voltage)
        self._check_level(percent)
        suffix = "!" if self._level != "ok" else ""
        ui.set("ups", "%2i%%%s" % (percent, suffix))

    def _check_level(self, percent):
        # Nur beim Ueberschreiten einer Schwelle loggen (nicht bei jedem
        # on_ui_update, das laeuft mehrmals pro Sekunde) - und beim
        # Erholen (z.B. nach Anstecken des Ladegeraets) wieder zuruecksetzen.
        if percent <= self.critical_percent:
            new_level = "critical"
        elif percent <= self.warn_percent:
            new_level = "warn"
        else:
            new_level = "ok"

        if new_level != self._level:
            if new_level == "critical":
                logging.warning("[ina219_ups] Akku kritisch niedrig: %i%%", percent)
            elif new_level == "warn":
                logging.warning("[ina219_ups] Akku wird schwach: %i%%", percent)
            elif self._level != "ok":
                logging.info("[ina219_ups] Akkustand wieder normal: %i%%", percent)
            self._level = new_level

    def _read_voltage(self):
        if self._bus is None:
            return None
        try:
            data = self._bus.read_i2c_block_data(self.i2c_address, REG_BUS_VOLTAGE, 2)
            raw = (data[0] << 8) | data[1]
            return (raw >> 3) * 0.004
        except Exception:
            logging.debug("[ina219_ups] Spannung konnte nicht gelesen werden", exc_info=True)
            return None
