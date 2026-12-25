
"""
Easun SMH-III Inverter MQTT Monitor
====================================
Acts as an MQTT broker that the WiFi dongle connects to.
Uses the real Easun dev_rpc protocol (i=501 "get-all-channels") observed via tcpdump.
Parses the PS4Z channel telemetry (Modbus RTU frames, little-endian uint16 registers).
Exposes data via a simple HTTP API + terminal dashboard.

Protocol notes (from live capture):
  - All MQTT topic data is JSON with fields: c, t (token), s (session), i (msg type), b (body)
  - i=501 / i=502 : we send "get all channels" (b={}), dongle replies with ct=[] channel array
  - i=503 / i=504 : single-register Modbus RTU read (we send ci=base64(ModbusReq), dongle sends co=base64(ModbusResp))
  - Dongle sends dev_prop_post heartbeats; we ACK them
  - Channel "PS4Z" contains 21 live telemetry registers (little-endian uint16)
  - Channel "Sgx0" contains 29 configuration/limits registers (also LE uint16)
  - All channel payloads are base64(Modbus-RTU-response-frame): 05 03 <byte_count> <LE-data...> <crc>
"""

import base64
import json
import socket
import struct
import threading
import time
import logging
import random
import string
import sqlite3
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from typing import Optional
import http.server
import urllib.parse
import urllib.request
import os

# Telegram config loaded from /etc/easun_telegram.conf (optional).
# Format: BOT_TOKEN=...  CHAT_IDS=...,...
# If the file doesn't exist, Telegram alerts are silently disabled.
TELEGRAM_CONF = "/etc/easun_telegram.conf"
TELEGRAM_BOT_TOKEN = None
TELEGRAM_CHAT_IDS = []

def _load_telegram_conf():
    global TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_IDS
    if not os.path.exists(TELEGRAM_CONF):
        return
    try:
        cfg = {}
        with open(TELEGRAM_CONF) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip()
        TELEGRAM_BOT_TOKEN = cfg.get("BOT_TOKEN")
        ids = cfg.get("CHAT_IDS", "")
        TELEGRAM_CHAT_IDS = [x for x in ids.split(",") if x]
    except Exception:
        pass

_load_telegram_conf()
ALERT_THRESHOLD_LOAD = 500  # Watts
ALERT_THRESHOLD_PV_GAP = 500 # Watts
ALERT_PV_THRESHOLD = 500
ALERT_COOLDOWN = 600         # 10 minutes (600 seconds)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("easun")


# ================================================================
# PS4Z channel - 21 live-telemetry registers (little-endian uint16)
# Decoded from real tcpdump: evening capture, 24V battery bank, grid bypass mode.
# ================================================================
# (offset, name, scale, unit, signed)
PS4Z_MAP = [
    (0,  "mode",          1,     "",   False),
    (1,  "grid_voltage",  0.1,   "V",  False),
    (2,  "grid_freq",     0.1,  "Hz", False),  # was 0.1 - 500*0.01=50.0Hz ?
    (3,  "pv_voltage",    0.1,   "V",  False),
    (4,  "pv_power",      1,     "W",  False),
    (5,  "bat_voltage",   0.1,   "V",  False),
    # regs 6,7,8 - zero in both captures, purpose TBD
    (9,  "out_voltage",   0.1,   "V",  False),
    (10, "out_freq",      0.1,  "Hz", False),  # was 0.1
    (11, "out_power",     1,     "W",  True),   # was load_pct - THIS WAS THE BUG
    (12, "bat_current",   0.01,  "A",  True),
    (13, "out_current",   0.1,   "A",  False),
    (14, "pv_current",    0.1,   "A",  False),
    (16, "inv_temp",      0.1,   "C",  True),
    (17, "energy_total",  0.001, "kWh", False),
    (18, "bat_soc",       1,     "%",  False),
    (20, "dcdc_temp",     0.01,  "C",  True),   # NEW - 4200*0.01=42.0C
]

OLD_PS4Z_MAP = [
    (0,  "mode",          1,    "",    False),
    (1,  "grid_voltage",  0.1,  "V",   False),
    (2,  "grid_freq",     0.1,  "Hz",  False),
    (3,  "pv_voltage",    0.1,  "V",   False),  # Was at 15
    (4,  "pv_power",      1,    "W",   False),  # Was at 8
    (5,  "bat_voltage",   0.1,  "V",   False),
    (6,  "out_power",     1,    "W",   False),
    (7,  "out_apparent",  1,    "VA",  False),
    (8,  "grid_power",    1,    "W",   True),   
    (9,  "out_voltage",   0.1,  "V",   False),
    (10, "out_freq",      0.1,  "Hz",  False),
    (11, "load_pct",      1,    "%",   False),
    (12, "bat_current",   0.01, "A",   True),   
    (13, "out_current",   0.1,  "A",   False),
    (14, "pv_current",    0.1,  "A",   False),  
    (16, "inv_temp",      0.1,  "C",   True),
    (17, "energy_total",  1,    "Wh",  False),  # lifetime energy counter
    (18, "bat_soc",       1,    "%",   False),  # 220 in hex usually means 22% or 22.0V
    (19, "energy_total",  1,    "Wh",  False),  # 15300 Wh = 15.3 kWh
]

# Sgx0 channel - 29 configuration registers.
# These appear static (didn't change between captures). Values look like
# limits and settings (e.g. offset 5 = 60, offset 6 = 230, offset 9/10 = 270/282 ? charge
# voltages, offset 17 = 1376 ? 137.6V low-battery cutoff?).  Decode best-effort only.
SGXO_MAP = [
    (0,  "cfg_byte0",        1,   "",  False),
    (1,  "cfg_byte1",        1,   "",  False),
    (5,  "cfg_bat_low_v",    0.1, "V", False),   # raw=60 -> 6.0? or raw=60 meaning 60V?
    (6,  "cfg_bat_full_v",   1,   "V", False),   # raw=230 -> matches 230V? maybe output V setting
    (9,  "cfg_chg_v1",       0.1, "V", False),   # raw=270 -> 27.0V (bulk charge voltage for 24V)
    (10, "cfg_chg_v2",       0.1, "V", False),   # raw=282 -> 28.2V (float charge voltage)
    (12, "cfg_bat_cap",      1,   "Ah",False),   # raw=200
    (13, "cfg_chg_a",        0.1, "A", False),   # raw=292 -> 29.2A max charge current
    (17, "cfg_bat_cut_v",    0.1, "V", False),   # raw=1376 -> 137.6? or 13.76? suspicious
    (21, "cfg_misc1",        1,   "",  False),
    (24, "cfg_misc2",        1,   "",  False),
]

MODE_NAMES = {
    0: "Power On",
    1: "Standby",
    2: "Mains (Grid)",
    3: "Off-Grid",
    4: "Bypass",
    5: "Charging",
    6: "Fault",
}


def calc_bat_soc(bat_v: float) -> dict:
    """Estimate LiFePO4 SOC from battery voltage (voltage-only, no coulomb counting).

    Empirical voltage-to-SOC curve from a full discharge cycle observed Aug 29-30 2026.
    Battery was in bypass mode all night, discharging from household loads only.
    bat_current is meaningless on this inverter (correlated with AC load, not battery),
    so voltage is the only reliable indicator.

    Anchors:
      25.5V = 100% (confirmed resting OCV after full charge)
      ~21.0V = 20% (LiFePO4 knee where curve steepens, ~03:36 Aug 30)
      17.9V = 0% (BMS hard cutoff, 11:25 Aug 30)
    Intermediate points interpolated from smooth overnight discharge data.
    """
    points = [
        (25.5, 100),
        (24.5,  65),
        (23.5,  45),
        (22.5,  30),
        (21.0,  20),
        (19.5,  10),
        (18.0,   0),
    ]
    if bat_v >= points[0][0]:
        return {"value": 100, "unit": "%"}
    if bat_v <= points[-1][0]:
        return {"value": 0, "unit": "%"}
    for (v_hi, soc_hi), (v_lo, soc_lo) in zip(points, points[1:]):
        if bat_v >= v_lo:
            soc = soc_lo + (bat_v - v_lo) * (soc_hi - soc_lo) / (v_hi - v_lo)
            return {"value": round(soc, 0), "unit": "%"}
    return {"value": 0, "unit": "%"}


# ================================================================
# SOC estimator (voltage-only)
# ================================================================
# bat_current on this inverter is meaningless (correlated with AC household
# load even in bypass mode), so coulomb counting is impossible.
# We use voltage-only estimation with a simple exponential moving average
# to smooth out the oscillating voltage readings during mode switches.

_SOC_SMOOTH_ALPHA = 0.3    # EMA smoothing factor (0.1=very smooth, 0.5=responsive)
_soc_smoothed = None


def update_soc_estimate(bat_v: float, bat_a: float) -> dict:
    """Estimate SOC from battery voltage with EMA smoothing.

    The inverter's bat_voltage oscillates when switching between modes
    (e.g. 22V during heavy load -> 27V during light load in bypass).
    An exponential moving average smooths these out while still tracking
    the underlying discharge trend.
    """
    global _soc_smoothed
    if _soc_smoothed is None:
        _soc_smoothed = bat_v
    else:
        _soc_smoothed = _SOC_SMOOTH_ALPHA * bat_v + (1 - _SOC_SMOOTH_ALPHA) * _soc_smoothed

    return calc_bat_soc(_soc_smoothed)


# ================================================================
# Zabbix history writer
# ================================================================
#ZABBIX_DB = "/data/db/sqlite/zabbix.db"
ZABBIX_DB = "/tmp/zabbix.db"

# Maps register name -> (itemid, is_float)
# itemids match the items table in the Zabbix SQLite DB:
#   43816 = Easun PV voltage    (float)
#   43817 = Easun PV power      (int)
#   43818 = Easun grid voltage  (float)
#   43819 = Easun output power  (int)
ZABBIX_ITEMS = {
    "pv_voltage":   (43816, True),
    "pv_power":     (43817, False),
    "grid_voltage": (43818, True),
    "out_power":    (43819, False),
    # Battery & temperature items (added with LiFePO4 battery)
    "bat_voltage":  (44840, True),
    "bat_current":  (44841, True),
    "bat_soc":      (44842, False),
    "inv_temp":     (44843, True),
    "dcdc_temp":    (44844, True),
    "energy_total": (44845, True),
}


def zabbix_insert(decoded: dict):
    """Insert decoded inverter values into the Zabbix history table.
    Each itemid is only written if its value has changed since the last row."""
    clock = int(time.time())
    rows = []
    for reg_name, (itemid, is_float) in ZABBIX_ITEMS.items():
        entry = decoded.get(reg_name)
        if entry is None:
            continue
        raw_value = entry.get("value")
        if raw_value is None:
            continue
        value = float(raw_value) if is_float else int(raw_value)
        rows.append((itemid, clock, value))

    if not rows:
        return

    try:
        with sqlite3.connect(ZABBIX_DB) as db:
            to_insert = []
            for itemid, clock, value in rows:
                row = db.execute(
                    "SELECT value FROM history WHERE itemid=? ORDER BY clock DESC LIMIT 1",
                    (itemid,)
                ).fetchone()
                last_value = row[0] if row else None
                if last_value is None or last_value != value:
                    to_insert.append((itemid, clock, value))

            if to_insert:
                db.executemany(
                    "INSERT INTO history (itemid, clock, value) VALUES (?, ?, ?)",
                    to_insert,
                )
                log.info(f"  ? zabbix: inserted {len(to_insert)}/{len(rows)} rows at clock={clock}")
            else:
                log.debug(f"  ? zabbix: all {len(rows)} values unchanged, skipped")
    except Exception as e:
        log.warning(f"  zabbix DB write failed: {e}")


# ================================================================
# Built-in history graph
# ================================================================
GRAPH_ITEMS = ("out_power", "grid_voltage", "pv_power", "pv_voltage")


def read_history(t_from: int, t_to: int, points: int) -> dict:
    """Downsample history to about `points` buckets: [clock, avg, min, max]."""
    bucket = max(1, (t_to - t_from + points - 1) // points)
    out = {"now": int(time.time()), "bucket": bucket, "series": {}, "alive": False}
    db = sqlite3.connect(ZABBIX_DB)
    try:
        for name in GRAPH_ITEMS:
            itemid = ZABBIX_ITEMS[name][0]
            prev = db.execute(
                "SELECT clock, value FROM history WHERE itemid=? AND clock<? "
                "ORDER BY clock DESC LIMIT 1", (itemid, t_from)).fetchone()
            rows = db.execute(
                "SELECT (clock-?)/? AS k, AVG(value), MIN(value), MAX(value) FROM history "
                "WHERE itemid=? AND clock>=? AND clock<=? GROUP BY k ORDER BY k",
                (t_from, bucket, itemid, t_from, t_to)).fetchall()
            if prev and t_from - prev[0] <= 600:
                out["alive"] = True
            out["series"][name] = {
                "prev": prev[1] if prev else None,
                "points": [[t_from + int(k) * bucket, round(a, 2), lo, hi]
                           for k, a, lo, hi in rows],
            }
    finally:
        db.close()
    return out


# Plain ES5 on purpose (old browsers). Not passed through str.format().
GRAPH_HTML = r"""
<style>
  #graph-box { background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 8px; margin-bottom: 16px; }
  #graph-box button { margin: 0 4px 4px 0; padding: 2px 9px; cursor: pointer; background: transparent; color: var(--text); border: 1px solid var(--border); border-radius: 4px; }
  #graph-box button.on { background: #0284c7; border-color: #0284c7; color: #fff; }
  #graph { display: block; width: 100%; height: 220px; cursor: crosshair; }
  #graph-info, #graph-legend { font-size: 12px; color: var(--text-meta); }
  #graph-legend span { display: inline-block; margin-right: 14px; }
  #graph-legend i { display: inline-block; width: 9px; height: 9px; margin-right: 4px; }
</style>
<div id="graph-box">
  <div id="graph-bar"></div>
  <canvas id="graph"></canvas>
  <div id="graph-legend"></div>
  <div id="graph-info"></div>
</div>
<script>
(function () {
  var SPANS = [['H1',3600],['H4',14400],['H8',28800],['D1',86400],['D30',2592000],['Y1',31536000]];
  var SERIES = [['out_power','Output power W','#c81e1e'],['grid_voltage','Grid V','#1f9d3a'],
                ['pv_power','PV power W','#b8a800'],['pv_voltage','PV V','#5b6ee1']];
  var L = 44, R = 8, T = 6, B = 18, H = 220;
  var cv = document.getElementById('graph'), bar = document.getElementById('graph-bar');
  if (!cv.getContext) return;
  var skew = 0, span = 28800, live = true, a, b, data = null, drag = null, xhr = null, buttons = [];

  function now() { return Math.floor(new Date().getTime() / 1000) + skew; }
  function view(from, to) {
    var n = now();
    span = Math.round(Math.max(60, to - from));
    live = to >= n - Math.max(60, span * 0.01);
    b = Math.round(live ? n : to);
    a = b - span;
    mark(); load();
  }
  function mark() {
    for (var i = 0; i < SPANS.length; i++) buttons[i].className = SPANS[i][1] === span ? 'on' : '';
    buttons[SPANS.length].className = live ? 'on' : '';
  }
  function button(label, fn) {
    var e = document.createElement('button');
    e.type = 'button'; e.innerHTML = label; e.onclick = fn;
    bar.appendChild(e); buttons.push(e);
  }
  function preset(s) {
    return function () {
      if (live) view(now() - s, now());
      else view((a + b - s) / 2, (a + b + s) / 2);   /* keep looking at the same moment */
    };
  }
  for (var i = 0; i < SPANS.length; i++) button(SPANS[i][0], preset(SPANS[i][1]));
  button('Now', function () { view(now() - span, now()); });

  function load() {
    if (xhr) { xhr.onreadystatechange = function () {}; xhr.abort(); }
    var r = xhr = new XMLHttpRequest();
    r.open('GET', '/history?from=' + a + '&to=' + b + '&n=' + Math.max(100, cv.clientWidth - L - R) +
                  '&_=' + new Date().getTime(), true);
    r.onreadystatechange = function () {
      if (r.readyState !== 4) return;
      xhr = null;
      var msg = '';
      try {
        var j = JSON.parse(r.responseText);
        if (j.error) msg = 'Could not read history: ' + j.error;
        else { data = j; data.from = a; data.to = b; skew = j.now - Math.floor(new Date().getTime() / 1000); }
      } catch (e) { msg = 'Could not load history. Is the broker running?'; }
      draw();
      if (msg) document.getElementById('graph-info').innerHTML = msg.replace(/</g, '&lt;');
    };
    r.send();
  }

  function two(n) { return (n < 10 ? '0' : '') + n; }
  function stamp(t, s) {
    var d = new Date(t * 1000), day = two(d.getDate()) + '.' + two(d.getMonth() + 1);
    var hm = two(d.getHours()) + ':' + two(d.getMinutes());
    if (s > 17280000) return two(d.getMonth() + 1) + '.' + d.getFullYear();
    if (s > 604800) return day;
    return s > 86400 ? day + ' ' + hm : hm;
  }

  /* Stretches during which anything at all was logged; longer silence is drawn as a gap. */
  function segments() {
    var t = [], seg = [], gap = Math.max(600, data.bucket * 3), i, k, p;
    if (data.alive) t.push(data.from);
    for (k = 0; k < SERIES.length; k++) {
      p = data.series[SERIES[k][0]].points;
      for (i = 0; i < p.length; i++) t.push(p[i][0]);
    }
    t.sort(function (x, y) { return x - y; });
    for (i = 0; i < t.length; i++) {
      if (seg.length && t[i] - seg[seg.length - 1][1] <= gap) seg[seg.length - 1][1] = t[i];
      else seg.push([t[i], t[i]]);
    }
    for (i = 0; i < seg.length; i++) {
      var end = seg[i][1];
      seg[i][1] = Math.min(data.to, data.to - end <= gap ? data.to : end + data.bucket);
    }
    return seg;
  }

  function draw() {
    var w = cv.clientWidth, ratio = window.devicePixelRatio || 1, g = cv.getContext('2d');
    var dark = /\bdark\b/.test(document.documentElement.className);
    cv.width = w * ratio; cv.height = H * ratio;
    g.scale(ratio, ratio);
    g.font = '11px sans-serif';
    if (!data) return;
    var pw = w - L - R, ph = H - T - B, top = 1, i, k, p, stats = [], html = '';
    for (k = 0; k < SERIES.length; k++) {
      var s = data.series[SERIES[k][0]], lo = null, hi = null, last = data.alive ? s.prev : null;
      if (last !== null) lo = hi = last;
      for (i = 0; i < s.points.length; i++) {
        p = s.points[i];
        if (lo === null || p[2] < lo) lo = p[2];
        if (hi === null || p[3] > hi) hi = p[3];
        last = p[1];
      }
      if (hi > top) top = hi;
      stats.push([lo, hi, last]);
    }
    var mag = Math.pow(10, Math.floor(Math.log(top / 4) / Math.LN10)), step = mag;
    while (step * 4 < top) step += mag;
    top = step * 4;
    function X(t) { return L + (t - data.from) / (data.to - data.from) * pw; }
    function Y(v) { return T + ph - v / top * ph; }

    g.lineWidth = 1;
    g.strokeStyle = dark ? '#3a4658' : '#e2e8f0';
    g.fillStyle = dark ? '#94a3b8' : '#64748b';
    g.textAlign = 'right';
    for (i = 0; i <= 4; i++) {
      var y = Math.round(Y(step * i)) + 0.5;
      g.beginPath(); g.moveTo(L, y); g.lineTo(w - R, y); g.stroke();
      g.fillText(+(step * i).toFixed(2), L - 5, y + 4);
    }
    var len = data.to - data.from, ticks = [10,30,60,300,600,900,1800,3600,7200,10800,21600,43200,86400,172800,432000,864000,2592000,5184000,7776000];
    var most = Math.max(2, Math.floor(pw / 80)), tick = ticks[ticks.length - 1];
    for (i = 0; i < ticks.length; i++) if (len / ticks[i] <= most) { tick = ticks[i]; break; }
    var tz = new Date(data.from * 1000).getTimezoneOffset() * 60;
    g.textAlign = 'center';
    for (var t = Math.ceil((data.from - tz) / tick) * tick + tz; t <= data.to; t += tick) {
      var x = Math.round(X(t)) + 0.5;
      g.beginPath(); g.moveTo(x, T); g.lineTo(x, T + ph); g.stroke();
      g.fillText(stamp(t, len), Math.max(L + 14, Math.min(w - 22, x)), H - 4);
    }

    var seg = segments();
    g.save();
    g.beginPath(); g.rect(L, T - 1, pw, ph + 2); g.clip();
    for (k = 0; k < SERIES.length; k++) {
      p = data.series[SERIES[k][0]].points;
      var val = data.series[SERIES[k][0]].prev, j = 0;
      g.strokeStyle = SERIES[k][2];
      g.beginPath();
      for (i = 0; i < seg.length; i++) {
        var started = val !== null;
        if (started) g.moveTo(X(seg[i][0]), Y(val));
        for (; j < p.length && p[j][0] <= seg[i][1]; j++) {
          if (started) g.lineTo(X(p[j][0]), Y(val));
          else g.moveTo(X(p[j][0]), Y(p[j][1]));
          val = p[j][1]; started = true;
          g.lineTo(X(p[j][0]), Y(val));
        }
        if (started) g.lineTo(X(seg[i][1]), Y(val));
      }
      g.stroke();
    }
    g.restore();
    if (drag) {
      g.fillStyle = 'rgba(2,132,199,0.25)';
      g.fillRect(Math.min(drag[0], drag[1]), T, Math.abs(drag[1] - drag[0]), ph);
    }
    function num(v) { return v === null ? '-' : Math.round(v * 10) / 10; }
    for (k = 0; k < SERIES.length; k++)
      html += '<span><i style="background:' + SERIES[k][2] + '"></i>' + SERIES[k][1] + ': ' + num(stats[k][2]) +
              ' (min ' + num(stats[k][0]) + ', max ' + num(stats[k][1]) + ')</span>';
    document.getElementById('graph-legend').innerHTML = html;
    document.getElementById('graph-info').innerHTML = stamp(data.from, 90000) + ' to ' + stamp(data.to, 90000) +
      (live ? ', live' : ', paused') + (seg.length ? '' : ', no data in this range');
  }

  function mouseX(e) {
    var x = (e || window.event).clientX - cv.getBoundingClientRect().left;
    return Math.max(L, Math.min(cv.clientWidth - R, x));
  }
  cv.onmousedown = function (e) {
    e = e || window.event;
    if (e.button > 1 || !data) return;
    var x = mouseX(e);
    drag = [x, x];
    if (e.preventDefault) e.preventDefault();
    document.onmousemove = function (ev) { drag[1] = mouseX(ev); draw(); };
    document.onmouseup = function (ev) {
      var x0 = drag[0], x1 = mouseX(ev), pw = cv.clientWidth - L - R;
      document.onmousemove = document.onmouseup = null;
      drag = null;
      if (Math.abs(x1 - x0) < 5) { draw(); return; }
      var from = data.from + (Math.min(x0, x1) - L) / pw * (data.to - data.from);
      var to = data.from + (Math.max(x0, x1) - L) / pw * (data.to - data.from);
      if (to - from < 60) { var mid = (from + to) / 2; from = mid - 30; to = mid + 30; }
      view(Math.round(from), Math.round(to));
    };
  };

  /* In-place page refresh (replaces meta refresh, so the zoom survives). */
  function refreshPage() {
    var r = new XMLHttpRequest();
    r.open('GET', '/?_=' + new Date().getTime(), true);
    r.onreadystatechange = function () {
      if (r.readyState !== 4) return;
      setTimeout(refreshPage, 5000);
      if (r.status !== 200) return;
      var doc = document.implementation.createHTMLDocument('');
      doc.documentElement.innerHTML = r.responseText;
      var ids = ['meta', 'live'], f = document.activeElement, i;
      for (i = 0; i < ids.length; i++) {
        var src = doc.getElementById(ids[i]), dst = document.getElementById(ids[i]);
        /* don't yank a control out from under the user */
        if (src && dst && !(f && /^(INPUT|SELECT)$/.test(f.tagName) && f.type !== 'checkbox' && dst.contains(f)))
          dst.innerHTML = src.innerHTML;
      }
      var m = /var LAST_DATA = (\d+)|const lastData = (\d+)/.exec(r.responseText);
      if (m && new Date().getTime() - (m[1] || m[2]) > 60000) {
        var v = document.querySelectorAll('.card-value');
        for (i = 0; i < v.length; i++) v[i].style.opacity = '0.35';
      }
    };
    r.send();
  }

  /* Graph re-reads only while its end is at "now"; wide views re-read less often. */
  setInterval(function () {
    if (live && !drag && !xhr && data && now() - b >= Math.max(5, Math.floor(span / 600))) view(now() - span, now());
    else if (live && !data && !xhr) load();
  }, 1000);
  window.addEventListener('resize', draw, false);
  document.addEventListener('DOMContentLoaded', function () {
    document.getElementById('theme-toggle').addEventListener('click', draw, false);
    setTimeout(refreshPage, 5000);
  }, false);
  view(now() - span, now());
})();
</script>
"""


def random_token(n=8):
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def decode_channel(b64_payload: str, reg_map: list) -> dict:
    """
    Decode a base64-encoded Modbus RTU response frame into a dict of register values.

    Frame format: [dev_addr=0x05][func=0x03][byte_count][LE uint16 data...][crc_lo][crc_hi]
    The reg_map is a list of (offset, name, scale, unit, signed) tuples.
    """
    try:
        raw = base64.b64decode(b64_payload)
    except Exception as e:
        log.warning(f"    base64 decode failed: {e}")
        return {}

    if len(raw) < 5:
        log.warning(f"    channel payload too short: {len(raw)} bytes")
        return {}

    # byte[0]=dev_addr, byte[1]=func_code, byte[2]=byte_count
    byte_count = raw[2]
    data = raw[3 : 3 + byte_count]  # excludes the trailing 2-byte CRC

    if len(data) < byte_count:
        log.warning(f"    truncated: got {len(data)} of {byte_count} data bytes")
        return {}

    n_regs = byte_count // 2
    words = [
        struct.unpack("<H", data[i * 2 : i * 2 + 2])[0] for i in range(n_regs)
    ]

    result = {}
    for off, name, scale, unit, signed in reg_map:
        if off >= n_regs:
            continue
        raw_val = words[off]
        if signed and raw_val >= 0x8000:
            raw_val -= 0x10000
        value = round(raw_val * scale, 3) if scale != 1 else raw_val
        result[name] = {"value": value, "unit": unit, "raw": raw_val}

    return result


# ================================================================
# Shared inverter state
# ================================================================
@dataclass
class InverterState:
    device_id: str = ""
    model: str = ""
    firmware: str = ""
    mac: str = ""
    dtu_model: str = ""
    dtu_firmware: str = ""
    dtu_pv: int = 0
    wifi_signal: int = 0
    ip: str = ""
    last_seen: Optional[datetime] = None
    last_data: Optional[datetime] = None
    connected: bool = False
    data: dict = field(default_factory=dict)   # decoded register values
    raw_channels: dict = field(default_factory=dict)  # raw channel b64 for debug
    settings: dict = field(default_factory=dict)  # current known inverter settings (key -> value)


state = InverterState()
state_lock = threading.Lock()

# Global reference to the active dongle socket + device_id, so the HTTP handler
# can push i=503 write commands without going through the poll loop.
active_conn_lock = threading.Lock()
active_conn = None          # type: Optional[socket.socket]
active_device_id: str = ""

# Pending i=503 tokens: token -> {"key": setting_key, "action": "write"|"query", "value": int}
pending_rpc: dict = {}
pending_rpc_lock = threading.Lock()


# ================================================================
# Minimal MQTT broker primitives
# ================================================================
def _recv_exactly(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf += chunk
    return buf


def decode_remaining_length(sock):
    multiplier, value = 1, 0
    for _ in range(4):
        b = _recv_exactly(sock, 1)
        byte = b[0]
        value += (byte & 127) * multiplier
        if not (byte & 128):
            return value
        multiplier *= 128
    return None


def encode_remaining_length(n):
    result = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            byte |= 0x80
        result.append(byte)
        if not n:
            break
    return bytes(result)


def mqtt_connack(sock):
    sock.sendall(bytes([0x20, 0x02, 0x00, 0x00]))


def mqtt_suback(sock, packet_id, n_topics):
    payload = bytes([0x00] * n_topics)
    sock.sendall(
        bytes([0x90, 2 + len(payload)]) + struct.pack("!H", packet_id) + payload
    )


def mqtt_pingresp(sock):
    sock.sendall(b"\xD0\x00")


def mqtt_publish(sock, topic: str, payload: str):
    """Publish a message TO the dongle (QoS 0)."""
    topic_b = topic.encode()
    payload_b = payload.encode()
    body = struct.pack("!H", len(topic_b)) + topic_b + b"\x00" + payload_b # YES IT NEEDS THE 0x00 THERE, SUE ME
    sock.sendall(bytes([0x30]) + encode_remaining_length(len(body)) + body)


def send_get_all_channels(sock, device_id: str):
    """
    Send the i=501 'get all channels' request.
    The dongle replies with i=502, body contains ct=[] array with all channel data.
    """
    payload = {
        "c":5,
        "t":random_token(8),
        "s":random_token(9),
        "i":501,
        "b":{}
    }
    topic = f"dtu/{device_id}/sub/service/dev_rpc"
    mqtt_publish(sock, topic, json.dumps(payload, separators=(',', ':')))
    log.debug(f"  > sent i=501 get_all_channels to {device_id}")


# ================================================================
# Modbus RTU single-register write via i=503
# ================================================================
def modbus_crc16(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else crc >> 1
    return crc


def modbus_write_frame(reg: int, value: int) -> bytes:
    """Build a Modbus RTU FC06 (Write Single Register) frame for device 0x05."""
    frame = struct.pack(">BBHH", 0x05, 0x06, reg, value)
    crc = modbus_crc16(frame)
    return frame + struct.pack("<H", crc)


def modbus_read_frame(reg: int, count: int = 1) -> bytes:
    """Build a Modbus RTU FC03 (Read Holding Registers) frame for device 0x05."""
    frame = struct.pack(">BBHH", 0x05, 0x03, reg, count)
    crc = modbus_crc16(frame)
    return frame + struct.pack("<H", crc)


# Known writable settings registers.
# Fields:
#   reg        - Modbus write register (FC06)
#   query_reg  - Modbus read register (FC03); may differ from write reg for packed status regs
#   label      - human-readable name
#   type       - "bool" (ON/OFF), "enum" (discrete choices), "int" (numeric)
#   scale      - multiply raw integer by this to get real value (e.g. 0.1 for tenths of volt)
#   unit       - display unit string
#   min/max    - for "int" type, allowed range in raw register units
#   step       - for "int" type, step size in raw register units
#   choices    - for "enum" type: list of (raw_value, display_label) pairs
#   query_decode - optional: lambda raw_word -> register_value (for packed query registers)
SETTINGS_REGISTERS = {
    # ── Inverter behaviour toggles ─────────────────────────────────────────────
    "buzzer": {
        "reg": 0x138F, "query_reg": 0x138F,
        "label": "Buzzer (high-priority power alert)",
        "type": "bool", "scale": 1, "unit": "",
    },
    "backlight": {
        "reg": 0x138C, "query_reg": 0x138C,
        "label": "LCD Backlight",
        "type": "bool", "scale": 1, "unit": "",
    },
    "overload_restart": {
        "reg": 0x138D, "query_reg": 0x11B7,
        "label": "Overload Auto-Restart",
        "type": "bool", "scale": 1, "unit": "",
        # query reg 0x11B7 is a packed flags word; bit 0 = overload restart
        "query_decode": lambda w: bool(w & 0x0001),
    },
    "overtemp_restart": {
        "reg": 0x138E, "query_reg": 0x138E,
        "label": "Over-Temperature Auto-Restart",
        "type": "bool", "scale": 1, "unit": "",
        # query 0x138E directly; bit 8 = over-temp auto-restart flag.
        # (Old query_reg 0x11B7 always returned static 0xCDC1 regardless of state.)
        "query_decode": lambda w: bool(w & 0x0100),
    },
    # ── Battery / equalisation settings ───────────────────────────────────────
    "bat_type": {
        "reg": 0x139C, "query_reg": 0x11BB,
        "label": "Battery Type",
        "type": "enum", "scale": 1, "unit": "",
        # query reg 0x11BB has type in HIGH byte
        "query_decode": lambda w: (w >> 8) & 0xFF,
        "choices": [
            (0, "AGM"),
            (1, "Flooded"),
            (2, "User"),
            (3, "LIB (Li-Ion)"),
            # value 5 = LIP (LiFePO4) exists in app but returns error on this unit
        ],
    },
    "low_bat_cutoff": {
        "reg": 0x13A5, "query_reg": 0x13A5,
        "label": "Low Battery Cutoff Voltage",
        "type": "int", "scale": 0.1, "unit": "V",
        "min": 160, "max": 250, "step": 1,   # raw units (×0.1 V) → 16.0–25.0 V
    },
    "comeback_voltage": {
        "reg": 0x13A2, "query_reg": 0x13A2,
        "label": "Switch to battery if Vbatt &gt;",
        "type": "int", "scale": 0.1, "unit": "V",
        "min": 200, "max": 300, "step": 1,   # 20.0–30.0 V
    },
    "max_chg_current": {
        "reg": 0x139E, "query_reg": 0x139E,
        "label": "Max Total Charge Current",
        "type": "int", "scale": 1, "unit": "A",
        "min": 10, "max": 120, "step": 10,
        "choices": [(v, f"{v} A") for v in range(10, 130, 10)],
    },
    # Battery comeback (restore) voltages
    "comeback_utility_voltage": {
        "reg": 0x13A1, "query_reg": 0x13A1,
        "label": "Switch to utility if Vbatt &lt;",
        "type": "int", "scale": 0.1, "unit": "V",
        "min": 200, "max": 300, "step": 1,   # 20.0-30.0 V
    },
    # Output source priority: 1=SUB (Solar-Utility-Battery), 2=SBU (Solar-Battery-Utility)
    "output_source_priority": {
        "reg": 0x139A, "query_reg": 0x139A,
        "label": "Output Source Priority",
        "type": "enum", "scale": 1, "unit": "",
        "choices": [
            (1, "SUB (Solar-Utility-Battery)"),
            (2, "SBU (Solar-Battery-Utility)"),
        ],
    },
    # Output voltage setting (inverter AC output)
    "output_voltage": {
        "reg": 0x139F, "query_reg": 0x139F,
        "label": "Output Voltage Setting",
        "type": "int", "scale": 0.1, "unit": "V",
        "min": 180, "max": 260, "step": 1,   # 18.0-26.0 V (for 24V systems)
    },
    # Battery equalization: enables/disables the battery-type-dependent
    # charge-current profile (AGM/Flooded/User/LIB have different curves).
    "battery_equalization": {
        "reg": 0x1393, "query_reg": 0x1393,
        "label": "Battery Equalization",
        "type": "bool", "scale": 1, "unit": "",
    },
    # Charging priority: what sources can charge the battery
    # 0=CSO (Solar first), 1=SNU (Solar+utility at the same time), 2=OSO (Only Solar)
    "charging_priority": {
        "reg": 0x1399, "query_reg": 0x1399,
        "label": "Charging Priority",
        "type": "enum", "scale": 1, "unit": "",
        "choices": [
            (0, "CSO (Solar first)"),
            (1, "SNU (Solar+utility constantly)"),
            (2, "OSO (Only solar)"),
        ],
    },
    # Max utility charge current (A) - limits grid power used for battery charging
    "max_utility_charge_current": {
        "reg": 0x13A0, "query_reg": 0x13A0,
        "label": "Max Utility Charge Current",
        "type": "int", "scale": 1, "unit": "A",
        "min": 0, "max": 120, "step": 1,
    },
    # Overload-to-bypass: when overloaded, switch to bypass instead of shutting down
    "overload_to_bypass": {
        "reg": 0x1391, "query_reg": 0x1391,
        "label": "Overload-to-Bypass",
        "type": "bool", "scale": 1, "unit": "",
        # Echo word has bit 8 = flag (0x01BD enabled vs 0x0049 disabled)
        "query_decode": lambda w: bool(w & 0x0100),
    },
}


def send_modbus_write(sock, device_id: str, setting_key: str, value: int) -> str:
    """
    Send an i=503 dev_rpc message to write a single Modbus register.
    Returns the token so the caller can match the i=504 reply.
    """
    s = SETTINGS_REGISTERS.get(setting_key)
    if not s:
        raise ValueError(f"Unknown setting key: {setting_key!r}")
    frame = modbus_write_frame(s["reg"], value)
    ci = base64.b64encode(frame).decode()
    tok = random_token(8)
    payload = {
        "c": 5,
        "t": tok,
        "s": random_token(9),
        "i": 503,
        "b": {"ci": ci, "no": 0, "rs": 0},
    }
    topic = f"dtu/{device_id}/sub/service/dev_rpc"
    mqtt_publish(sock, topic, json.dumps(payload, separators=(',', ':')))
    log.info(f"  > i=503 write {setting_key} reg=0x{s['reg']:04X} val={value}  tok={tok}")
    return tok


def send_modbus_query(sock, device_id: str, setting_key: str) -> str:
    """
    Send an i=503 dev_rpc message to read a single Modbus register.
    Returns the token so the caller can match the i=504 reply.
    """
    s = SETTINGS_REGISTERS.get(setting_key)
    if not s:
        raise ValueError(f"Unknown setting key: {setting_key!r}")
    frame = modbus_read_frame(s.get("query_reg", s["reg"]))
    ci = base64.b64encode(frame).decode()
    tok = random_token(8)
    payload = {
        "c": 5,
        "t": tok,
        "s": random_token(9),
        "i": 503,
        "b": {"ci": ci, "no": 0, "rs": 0},
    }
    topic = f"dtu/{device_id}/sub/service/dev_rpc"
    mqtt_publish(sock, topic, json.dumps(payload, separators=(',', ':')))
    log.info(f"  > i=503 query {setting_key} reg=0x{s['reg']:04X}  tok={tok}")
    return tok


def parse_publish_packet(data):
    """Returns (topic, payload_bytes) from a PUBLISH packet body."""
    try:
        topic_len = struct.unpack("!H", data[:2])[0]
        topic = data[2 : 2 + topic_len].decode(errors="ignore")
        pos = 2 + topic_len
        return topic, data[pos:]
    except Exception as e:
        log.warning(f"Bad PUBLISH: {e}")
        return None, b""


# ================================================================
# Channel data processor
# ================================================================
def process_channel_array(ct: list):
    """
    Parse the ct[] array from a dev_rpc_reply i=502 message.
    Each entry: {"cn": "PS4Z", "co": "<base64 Modbus RTU response>"}
    Returns a merged dict of decoded register values.
    """
    merged = {}
    raw = {}

    for ch in ct:
        cn = ch.get("cn", "")
        co = ch.get("co", "")
        raw[cn] = co

        if cn == "PS4Z":
            if not co:
                log.warning("  PS4Z: empty payload in this i=502 (dongle not ready yet), skipping")
                continue
            print('[DBG] PS4Z:', co, '->', base64.b64decode(co))
            decoded = decode_channel(co, PS4Z_MAP)
            if decoded:
                merged.update(decoded)
                out_power = decoded.get("out_power", {}).get("raw", 0)
                rated = state.data.get("rated_power", {}).get("value", 3600)  # from hIg6/Modbus reg 643
                if rated:
                    merged["load_pct"] = {"value": round(out_power / rated * 100, 1), "unit": "%", "raw": out_power}
                # SOC: combine voltage estimate with coulomb counting
                # Voltage-only is unreliable under load/charge, so we track
                # a simple coulomb counter seeded from the last good voltage reading.
                bat_v = decoded.get("bat_voltage", {}).get("value")
                bat_a = decoded.get("bat_current", {}).get("value")
                if bat_v is not None and bat_v > 10 and bat_a is not None:
                    # Inverter always reports bat_current as positive magnitude.
                    # Determine direction from mode: mode 3/7=off-grid (discharging),
                    # mode 4/5=bypass/charging (charging).
                    mode_val = decoded.get("mode", {}).get("value", 0)
                    if mode_val in (3, 7):
                        bat_a = -abs(bat_a)  # discharging
                    else:
                        bat_a = abs(bat_a)   # charging or idle
                    merged["bat_soc_calc"] = update_soc_estimate(bat_v, bat_a)
    
                log.info(
                    f"  ? PS4Z: {len(decoded)} regs  "
                    f"grid={decoded.get('grid_voltage', {}).get('value','?')}V  "
                    f"bat={decoded.get('bat_voltage', {}).get('value','?')}V  "
                    f"mode={decoded.get('mode', {}).get('value','?')}"
                )
            else:
                log.warning("  PS4Z decode returned nothing")

        elif cn == "Sgx0":
            decoded = decode_channel(co, SGXO_MAP)
            if decoded:
                # prefix config values so they don't collide with live data
                merged.update(decoded)
                log.debug(f"  ? Sgx0: {len(decoded)} config regs")

        elif cn == "hIg6":
            # hIg6 appears to hold rated-capacity and reference voltages/frequencies.
            # 8 registers LE: [bat_cap_wh, bat_cap_wh, bat_v, bat_a, ?, ?, grid_freq, ?]
            try:
                raw_b = base64.b64decode(co)
                bc = raw_b[2]
                words = [
                    struct.unpack("<H", raw_b[3 + i * 2 : 3 + i * 2 + 2])[0]
                    for i in range(bc // 2)
                ]
                if len(words) >= 8:
                    merged["rated_bat_capacity_wh"] = {"value": words[0], "unit": "Wh", "raw": words[0]}
                    merged["rated_bat_voltage"] = {"value": round(words[2] * 0.1, 1), "unit": "V", "raw": words[2]}
            except Exception:
                pass

        elif cn == "zsui":
            # Single register, unknown purpose (observed value ~1376)
            try:
                raw_b = base64.b64decode(co)
                val = struct.unpack("<H", raw_b[3:5])[0]
                merged["zsui_raw"] = {"value": val, "unit": "", "raw": val}
            except Exception:
                pass

        else:
            log.debug(f"  unknown channel: cn={cn!r}")

    return merged, raw


# ================================================================
# Per-client handler
# ================================================================
def handle_client(conn, addr):
    global active_conn, active_device_id
    device_id = None
    pending_tokens = {}   # token -> request type, for matching replies

    # Signalled by the dtu_prop_post handler once the dongle has identified itself.
    # The poll loop waits on this before sending the first i=501, so we never ask
    # for channel data while the dongle's internal Modbus cache is still cold.
    dtu_ready = threading.Event()

    def poll_loop():
        """Periodically send i=501 to refresh all channel data."""
        # Wait until the dongle has sent its dtu_prop_post self-identification.
        # Sometimes querying too quickly results in a fail state?
        if not dtu_ready.wait(timeout=35):
            log.warning("  poll_loop: timed out waiting for dtu_prop_post, polling anyway")
        while True:
            with state_lock:
                if not state.connected:
                    return
                # If dongle already pushed fresh data recently, don't pile on with our own request
                last = state.last_data
            if last and (datetime.now() - last).total_seconds() < 4:
                time.sleep(2)
                continue
            try:
                send_get_all_channels(conn, device_id)
            except Exception:
                return
            time.sleep(5)   # refresh every 5 s

    log.info(f"New connection from {addr}")
    try:
        while True:
            hdr = conn.recv(1)
            if not hdr:
                break
            ptype = hdr[0] >> 4

            rlen = decode_remaining_length(conn)
            if rlen is None:
                break
            body = _recv_exactly(conn, rlen)

            # || CONNECT ||||||||||||||||||||||||||||||||||||||||||
            if ptype == 1:
                try:
                    pl = struct.unpack("!H", body[:2])[0]
                    pos = 2 + pl + 4   # skip proto-name + level + flags + keepalive
                    cid_len = struct.unpack("!H", body[pos : pos + 2])[0]
                    raw_id = body[pos + 2 : pos + 2 + cid_len].decode(errors="ignore")
                    device_id = raw_id[4:] if raw_id.startswith("dtu_") else raw_id
                except Exception:
                    pass

                mqtt_connack(conn)
                with state_lock:
                    state.device_id = device_id or "unknown"
                    state.connected = True
                    state.last_seen = datetime.now()
                with active_conn_lock:
                    active_conn = conn
                    active_device_id = device_id or ""
                log.info(f"  CONNECT device_id={device_id}")

            # || SUBSCRIBE ||||||||||||||||||||||||||||||||||||||||
            elif ptype == 8:
                packet_id = struct.unpack("!H", body[:2])[0]
                n, pos = 0, 2
                while pos < len(body):
                    tl = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2 + tl + 1
                    n += 1
                mqtt_suback(conn, packet_id, n)

                if device_id:
                    t = threading.Thread(target=poll_loop, daemon=True)
                    t.start()
                    log.info(f"  Polling started for {device_id}")
                    # Kick off a one-shot query for all known settings registers
                    def _query_all_settings():
                        time.sleep(6)  # wait for i=501 round-trip to settle
                        # Avoid querying the same query_reg twice; use first key that maps to it
                        seen_qregs = set()
                        for skey, sreg in list(SETTINGS_REGISTERS.items()):
                            qreg = sreg.get("query_reg", sreg["reg"])
                            with active_conn_lock:
                                s2 = active_conn; d2 = active_device_id
                            if s2 and d2:
                                try:
                                    tok2 = send_modbus_query(s2, d2, skey)
                                    with pending_rpc_lock:
                                        pending_rpc[tok2] = {"key": skey, "action": "query"}
                                    # For shared query_reg (packed registers), also register sibling keys
                                    if qreg in seen_qregs:
                                        pass  # already queried this physical reg; reply will update it
                                    seen_qregs.add(qreg)
                                except Exception as eq:
                                    log.warning(f"  settings query {skey}: {eq}")
                            time.sleep(0.4)
                    threading.Thread(target=_query_all_settings, daemon=True).start()

            # || PUBLISH (from dongle) ||||||||||||||||||||||||||||
            elif ptype == 3:
                topic, payload_b = parse_publish_packet(body)
                if not topic:
                    continue

                # Strip leading null bytes some dongles prepend
                while payload_b and payload_b[0] == 0:
                    payload_b = payload_b[1:]

                try:
                    msg = json.loads(payload_b.decode(errors="ignore"))

                except Exception:
                    log.debug(f"  Non-JSON payload on {topic}: {payload_b[:60]}")
                    continue

                msg_i = msg.get("i")
                msg_t = msg.get("t", "")    # echo token back in ACK
                msg_b = msg.get("b", {})
                msg_s = msg.get("s", "")

                # || dev_prop_post: heartbeat / device info / channel push |||||
                if "dev_prop_post" in topic and "reply" not in topic:
                    b = msg_b
                    # Some dongle models send device info fields (md, sv, mc, etc.)
                    # Others (ours) send the same ct[] channel array as i=502.
                    # Some may send both. Process whichever is present.
                    ct = b.get("ct", [])
                    has_device_info = any(b.get(f) for f in ("md", "sv", "mc", "rs", "ip"))
                    if ct:
                        # Channel data push - process identically to i=502
                        decoded, raw_ch = process_channel_array(ct)
                        ts = b.get("ts", "")
                        with state_lock:
                            state.data.update(decoded)
                            state.raw_channels = raw_ch
                            state.last_data = datetime.now()
                            state.last_seen  = datetime.now()
                        zabbix_insert(decoded)
                        log.info(
                            f"  ? prop_post (channel push): {len(decoded)} values  ts={ts}"
                        )
                    if has_device_info:
                        # Device info fields
                        with state_lock:
                            state.model       = b.get("md", state.model)
                            state.firmware    = b.get("sv", state.firmware)
                            state.mac         = b.get("mc", state.mac)
                            state.wifi_signal = b.get("rs", state.wifi_signal)
                            state.ip          = b.get("ip", state.ip)
                            state.last_seen   = datetime.now()
                        log.info(
                            f"  ? prop_post  model={state.model}  fw={state.firmware}"
                            f"  wifi={state.wifi_signal}%  ip={state.ip}"
                        )

                    # ACK the prop_post regardless of format
                    ack_topic   = f"dtu/{device_id}/sub/event/dev_prop_post_reply"
                    ack_payload = json.dumps({
                        "c": msg.get("c", 1),
                        "t": msg_t,
                        "s": random_token(9),
                        "i": msg_i + 1 if msg_i else 102,
                        "e": 0,
                    },separators=(',', ':'))
                    mqtt_publish(conn, ack_topic, ack_payload)
                    # Signal that the dongle is ready - prop_post means cache is warm
                    dtu_ready.set()

                # || dtu_prop_post: DTU dongle info ||||||||||||||||
                elif "dtu_prop_post" in topic and "reply" not in topic:
                    b = msg_b
                    with state_lock:
                        state.dtu_model    = b.get("md", state.dtu_model)
                        state.dtu_firmware = b.get("sv", state.dtu_firmware)
                        state.dtu_pv       = b.get("pv", state.dtu_pv)
                        state.wifi_signal  = b.get("rs", state.wifi_signal)
                        state.ip           = b.get("ip", state.ip)
                        state.mac          = b.get("mc", state.mac)
                        state.last_seen    = datetime.now()

                    ack_topic   = f"dtu/{device_id}/sub/event/dtu_prop_post_reply"
                    ack_payload = json.dumps({
                        "c": msg.get("c", 21),
                        "t": msg_t,
                        "s": random_token(9),
                        "i": 2102,
                        "e": 0,
                    }, separators=(',', ':'))
                    mqtt_publish(conn, ack_topic, ack_payload)
                    log.info(f"  ? dtu_post   model={state.dtu_model}  fw={state.dtu_firmware}  sig={state.wifi_signal}%")
                    # Unblock the poll loop: the dongle has finished its startup
                    # handshake and its internal Modbus cache should now be warm.
                    dtu_ready.set()


                # || dev_rpc_reply i=502: all-channels response ||||
                elif "dev_rpc_reply" in topic and msg_i == 502:
                    ct = msg_b.get("ct", [])
                    ts = msg_b.get("ts", "")
                    if ct:
                        decoded, raw_ch = process_channel_array(ct)
                        with state_lock:
                            state.data.update(decoded)
                            state.raw_channels = raw_ch
                            state.last_data = datetime.now()
                        zabbix_insert(decoded)
                        log.info(
                            f"  ? i=502 all-channels: {len(decoded)} values  ts={ts}"
                        )
                    else:
                        log.warning(f"  i=502 but ct=[] empty")

                # || dev_rpc_reply i=504: single-register response |
                elif "dev_rpc_reply" in topic and msg_i == 504:
                    co = msg_b.get("co", "")
                    tok = msg.get("t", "")
                    log.debug(f"  i=504 single-reg reply: co={co}  tok={tok}")
                    with pending_rpc_lock:
                        entry = pending_rpc.pop(tok, None)
                    if entry and co:
                        try:
                            raw = base64.b64decode(co)
                            key  = entry["key"]
                            sreg = SETTINGS_REGISTERS.get(key, {})
                            stype = sreg.get("type", "bool")
                            decode_fn = sreg.get("query_decode")

                            if raw[1] == 0x86:
                                # Modbus exception response - log and skip
                                log.warning(f"  i=504 {key}: Modbus exception code {raw[2]:#04x} (write rejected by inverter)")

                            elif len(raw) >= 6 and raw[1] == 0x06:
                                # FC06 echo: [dev][06][reg_hi][reg_lo][val_hi][val_lo][crc_lo][crc_hi]
                                # The echoed word is the register's new full value (upper bits preserved)
                                word = (raw[4] << 8) | raw[5]
                                if stype == "bool":
                                    # high byte 0x00=OFF, 0x01=ON (bit0 of high byte is the flag)
                                    stored = bool(raw[4] & 0x01)
                                elif stype == "enum":
                                    stored = raw[5]  # low byte = enum value as written
                                else:  # int
                                    stored = word
                                with state_lock:
                                    state.settings[key] = stored
                                log.info(f"  i=504 FC06 echo {key} word=0x{word:04X} -> stored={stored}")

                            elif len(raw) >= 5 and raw[1] == 0x03:
                                # FC03 read response: [dev][03][byte_count][data...][crc]
                                bc = raw[2]
                                data = raw[3:3+bc]
                                word = int.from_bytes(data, "big") if data else 0
                                # Update all settings that share this same query_reg (packed registers)
                                qreg_used = sreg.get("query_reg", sreg.get("reg"))
                                with state_lock:
                                    for sib_key, sib_sreg in SETTINGS_REGISTERS.items():
                                        if sib_sreg.get("query_reg", sib_sreg.get("reg")) != qreg_used:
                                            continue
                                        sib_decode = sib_sreg.get("query_decode")
                                        sib_type   = sib_sreg.get("type", "bool")
                                        if sib_decode:
                                            sib_val = sib_decode(word)
                                        elif sib_type == "bool":
                                            sib_val = bool(word & 0x0001)
                                        elif sib_type == "enum":
                                            sib_val = word & 0x00FF
                                        else:
                                            sib_val = word
                                        state.settings[sib_key] = sib_val
                                        log.info(f"  i=504 FC03 packed {sib_key} word=0x{word:04X} -> {sib_val}")

                        except Exception as ex:
                            log.warning(f"  i=504 decode error: {ex}", exc_info=True)
                    elif not entry:
                        log.debug(f"  i=504 unmatched token {tok!r}")

                # || anything else |||||||||||||||||||||||||||||||||
                else:
                    log.debug(f"  Unhandled: {topic}  i={msg_i}  b={str(msg_b)[:80]}")

            # || PINGREQ ||||||||||||||||||||||||||||||||||||||||||
            elif ptype == 12:
                mqtt_pingresp(conn)

    except ConnectionError:
        pass
    except Exception as e:
        log.warning(f"Client error: {e}", exc_info=True)
    finally:
        conn.close()
        with state_lock:
            state.connected = False
        with active_conn_lock:
            if active_conn is conn:
                active_conn = None
        log.info(f"Disconnected {addr}")


# ================================================================
# HTTP API  (GET /  dashboard,  GET /data  JSON)
# ================================================================
HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<noscript><meta http-equiv="refresh" content="5"></noscript>
<title>Easun Monitor</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}

  /* ── Light mode (default) ── */
  :root {{
    --bg:           #f1f5f9;
    --bg-card:      #ffffff;
    --border:       #e2e8f0;
    --text:         #1e293b;
    --text-meta:    #64748b;
    --text-unit:    #64748b;
    --heading:      #0369a1;
    --h1:           #0284c7;
    --section:      #0369a1;
    --section-line: #cbd5e1;

    --badge-green-bg:  #dcfce7; --badge-green-fg:  #15803d;
    --badge-yellow-bg: #fef9c3; --badge-yellow-fg: #a16207;
    --badge-red-bg:    #fee2e2; --badge-red-fg:    #b91c1c;
    --badge-gray-bg:   #f1f5f9; --badge-gray-fg:   #64748b;

    --pv-color:   #d97706;
    --bat-color:  #059669;
    --grid-color: #2563eb;
    --load-color: #db2777;

    --soc-yellow-bg: #fffde7;   --soc-yellow-border: #fdd835;
    --soc-green-bg:  #e8f5e9;   --soc-green-border:  #43a047;
    --soc-red-bg:    #ffebee;   --soc-red-border:    #e53935;
    --soc-orange-bg: #fff3e0;   --soc-orange-border: #fb8c00;

    --toggle-bg:  #0284c7;
    --toggle-fg:  #ffffff;
  }}

  /* ── Dark mode ── */
  html.dark {{
    --bg:           #0f172a;
    --bg-card:      #1e293b;
    --border:       #334155;
    --text:         #e2e8f0;
    --text-meta:    #64748b;
    --text-unit:    #94a3b8;
    --heading:      #38bdf8;
    --h1:           #38bdf8;
    --section:      #7dd3fc;
    --section-line: #334155;

    --badge-green-bg:  #14532d; --badge-green-fg:  #4ade80;
    --badge-yellow-bg: #422006; --badge-yellow-fg: #fbbf24;
    --badge-red-bg:    #450a0a; --badge-red-fg:    #f87171;
    --badge-gray-bg:   #1e293b; --badge-gray-fg:   #94a3b8;

    --pv-color:   #fbbf24;
    --bat-color:  #34d399;
    --grid-color: #60a5fa;
    --load-color: #f472b6;

    --soc-yellow-bg: #332b00;   --soc-yellow-border: #f9a825;
    --soc-green-bg:  #1b3a1b;   --soc-green-border:  #2e7d32;
    --soc-red-bg:    #3a1212;   --soc-red-border:    #c62828;
    --soc-orange-bg: #332000;   --soc-orange-border: #ef6c00;

    --toggle-bg:  #334155;
    --toggle-fg:  #e2e8f0;
  }}

  body {{ font-family: 'Segoe UI', sans-serif; background: var(--bg); color: var(--text); padding: 20px; transition: background .2s, color .2s; }}

  .topbar {{ display: flex; align-items: baseline; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 4px; }}
  h1 {{ color: var(--h1); font-size: 1.4rem; }}

  #theme-toggle {{
    cursor: pointer;
    background: var(--toggle-bg);
    color: var(--toggle-fg);
    border: none;
    border-radius: 999px;
    padding: 4px 14px;
    font-size: .75rem;
    font-weight: 600;
    letter-spacing: .04em;
    user-select: none;
    transition: background .2s, color .2s;
  }}
  #theme-toggle:hover {{ opacity: .85; }}

  .meta {{ color: var(--text-meta); font-size: .8rem; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 12px; }}
  .card {{ background: var(--bg-card); border-radius: 10px; padding: 16px; border: 1px solid var(--border); transition: background .2s, border-color .2s; }}
  .card-title {{ font-size: .68rem; text-transform: uppercase; color: var(--text-meta); letter-spacing: .05em; margin-bottom: 6px; }}
  .card-value {{ font-size: 1.55rem; font-weight: 700; }}
  .card-unit  {{ font-size: .8rem; color: var(--text-unit); margin-left: 3px; }}
  .section-heading {{ color: var(--section); font-size: .85rem; text-transform: uppercase;
                      letter-spacing: .08em; margin: 22px 0 10px;
                      border-bottom: 1px solid var(--section-line); padding-bottom: 4px; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: .72rem; font-weight: 600; }}
  .badge-green  {{ background: var(--badge-green-bg);  color: var(--badge-green-fg); }}
  .badge-yellow {{ background: var(--badge-yellow-bg); color: var(--badge-yellow-fg); }}
  .badge-red    {{ background: var(--badge-red-bg);    color: var(--badge-red-fg); }}
  .badge-gray   {{ background: var(--badge-gray-bg);   color: var(--badge-gray-fg); border: 1px solid var(--border); }}
  .pv-color   {{ color: var(--pv-color); }}
  .bat-color  {{ color: var(--bat-color); }}
  .grid-color {{ color: var(--grid-color); }}
  .load-color {{ color: var(--load-color); }}

  /* SOC card background colors */
  .soc-bg-yellow {{ background: var(--soc-yellow-bg);  border-color: var(--soc-yellow-border); }}
  .soc-bg-green  {{ background: var(--soc-green-bg);   border-color: var(--soc-green-border); }}
  .soc-bg-red    {{ background: var(--soc-red-bg);     border-color: var(--soc-red-border); }}
  .soc-bg-orange {{ background: var(--soc-orange-bg);  border-color: var(--soc-orange-border); }}
  /* ── Settings panel ── */
  .settings-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 12px;
  }}
  .setting-card {{
    background: var(--bg-card);
    border-radius: 10px;
    padding: 14px 18px;
    border: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    transition: background .2s, border-color .2s;
  }}
  .setting-label {{
    font-size: .82rem;
    color: var(--text);
    flex: 1;
  }}
  .setting-label small {{
    display: block;
    font-size: .68rem;
    color: var(--text-meta);
    margin-top: 2px;
  }}
  /* pill toggle switch */
  .sw {{ position: relative; display: inline-block; width: 46px; height: 26px; flex-shrink: 0; }}
  .sw input {{ opacity: 0; width: 0; height: 0; }}
  .sw-track {{
    position: absolute; inset: 0;
    border-radius: 999px;
    background: var(--border);
    cursor: pointer;
    transition: background .2s;
  }}
  .sw-track::before {{
    content: '';
    position: absolute;
    width: 20px; height: 20px;
    left: 3px; top: 3px;
    border-radius: 50%;
    background: #fff;
    transition: transform .2s;
    box-shadow: 0 1px 3px rgba(0,0,0,.25);
  }}
  .sw input:checked + .sw-track {{ background: #22c55e; }}
  .sw input:checked + .sw-track::before {{ transform: translateX(20px); }}
  .sw input:disabled + .sw-track {{ opacity: .5; cursor: not-allowed; }}
  .setting-status {{
    font-size: .65rem;
    color: var(--text-meta);
    min-width: 54px;
    text-align: right;
  }}
  .setting-status.ok   {{ color: #22c55e; }}
  .setting-status.err  {{ color: #ef4444; }}
  .setting-status.busy {{ color: var(--text-meta); }}
  .section-subheading {{
    color: var(--text-meta);
    font-size: .72rem;
    text-transform: uppercase;
    letter-spacing: .07em;
    margin: 14px 0 8px;
  }}
  .setting-select {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 8px;
    font-size: .82rem;
    cursor: pointer;
    min-width: 120px;
    transition: border-color .15s;
  }}
  .setting-select:focus {{ outline: none; border-color: #0284c7; }}
  .setting-card-wide {{ grid-column: span 1; }}
  .setting-num-row {{ display: flex; align-items: center; gap: 6px; }}
  .setting-num {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 8px;
    font-size: .9rem;
    font-weight: 600;
    width: 90px;
    text-align: right;
    transition: border-color .15s;
  }}
  .setting-num:focus {{ outline: none; border-color: #0284c7; }}
  .setting-unit {{ font-size: .75rem; color: var(--text-meta); }}
  .refresh-all-btn {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 3px 10px;
    font-size: .78rem;
    cursor: pointer;
    float: right;
    margin-top: 4px;
    transition: border-color .15s;
  }}
  .refresh-all-btn:hover {{ border-color: #0284c7; }}
  .setting-refresh {{
    display: inline-block;
    margin-left: 4px;
    cursor: pointer;
    opacity: 0.4;
    font-size: .85em;
    transition: opacity .15s;
    user-select: none;
  }}
  .setting-refresh:hover {{ opacity: 1; }}
</style>
</head>
<body>
<div class="topbar">
  <h1>⚡ Easun SMH-III Monitor</h1>
  <button id="theme-toggle" onclick="toggleTheme()">🌙 Dark mode</button>
</div>
<div class="meta" id="meta">
  {device_info}
  &nbsp;|&nbsp; Auto-refresh 5s &nbsp;|&nbsp; Last data: {last_data}
</div>
{graph}
<div id="live">{content}</div>
<script>
  /* ── Stale-data dimming ── */
  const lastData = {last_data_ts};
  if (Date.now() - lastData > 60000) {{
    document.querySelectorAll('.card-value').forEach(e => e.style.opacity = '0.35');
  }}

  /* ── Theme toggle (light default, persisted in localStorage) ── */
  const btn = document.getElementById('theme-toggle');
  function applyTheme(dark) {{
    document.documentElement.classList.toggle('dark', dark);
    btn.textContent = dark ? '☀️ Light mode' : '🌙 Dark mode';
  }}
  function toggleTheme() {{
    const dark = !document.documentElement.classList.contains('dark');
    localStorage.setItem('easun-theme', dark ? 'dark' : 'light');
    applyTheme(dark);
  }}
  /* On load: respect saved pref; default = light */
  applyTheme(localStorage.getItem('easun-theme') === 'dark');

  /* ── Settings panel ── */
  // Poll /settings every 3 s to keep state fresh (faster than page refresh)
  const _pendingSet = {{}};  // key -> timeout id (for debounce)

  async function fetchSettings() {{
    try {{
      const r = await fetch('/settings');
      if (!r.ok) return;
      const s = await r.json();
      for (const [key, val] of Object.entries(s)) {{
        const el = document.getElementById('sw-' + key);
        const st = document.getElementById('st-' + key);
        if (!el || el.disabled) continue;
        if (el.type === 'checkbox') {{
          el.checked = !!val;
        }} else if (el.tagName === 'SELECT') {{
          el.value = String(val);
        }} else if (el.type === 'number' && !_pendingSet[key]) {{
          // Only sync numeric if no pending debounce (user may be typing)
          el.value = val;
        }}
        if (st && st.classList.contains('busy')) {{
          st.textContent = '';
          st.className = 'setting-status';
        }}
      }}
    }} catch(e) {{}}
  }}
  setInterval(fetchSettings, 3000);
  fetchSettings();

  async function setSetting(key, value) {{
    const el  = document.getElementById('sw-' + key);
    const st  = document.getElementById('st-' + key);
    if (!el) return;
    const prevVal = el.type === 'checkbox' ? el.checked : el.value;
    el.disabled = true;
    if (st) {{ st.textContent = 'sending…'; st.className = 'setting-status busy'; }}
    try {{
      const r = await fetch('/set', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{key, value}})
      }});
      const j = await r.json();
      if (r.ok && j.ok) {{
        if (st) {{ st.textContent = '✓ sent'; st.className = 'setting-status ok'; }}
        setTimeout(() => {{ if (st) {{ st.textContent = ''; st.className = 'setting-status'; }} }}, 2500);
      }} else {{
        if (st) {{ st.textContent = j.error || 'error'; st.className = 'setting-status err'; }}
        // Revert control to previous value
        if (el.type === 'checkbox') el.checked = !value;
        else el.value = prevVal;
      }}
    }} catch(e) {{
      if (st) {{ st.textContent = 'network err'; st.className = 'setting-status err'; }}
      if (el.type === 'checkbox') el.checked = !value;
      else el.value = prevVal;
    }}
    el.disabled = false;
  }}

  // Debounced setter for numeric inputs — waits 800 ms after last keystroke
  function queueSet(key, value) {{
    if (_pendingSet[key]) clearTimeout(_pendingSet[key]);
    const st = document.getElementById('st-' + key);
    if (st) {{ st.textContent = '…'; st.className = 'setting-status busy'; }}
    _pendingSet[key] = setTimeout(async () => {{
      delete _pendingSet[key];
      await setSetting(key, value);
    }}, 800);
  }}

  /* Refresh one or all settings from the inverter */
  async function refreshSetting(key) {{
    const st = document.getElementById('st-' + key);
    if (st) {{ st.textContent = '\u21bb'; st.className = 'setting-status busy'; }}
    try {{
      const r = await fetch('/query', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{key}})
      }});
      if (r.ok && st) {{ st.textContent = '\u2713'; st.className = 'setting-status ok'; }}
      if (st) setTimeout(() => {{ if (st.textContent === '\u2713') {{ st.textContent=''; st.className='setting-status'; }} }}, 2000);
    }} catch(e) {{ if (st) {{ st.textContent='err'; st.className='setting-status err'; }} }}
  }}
  async function refreshAllSettings() {{
    document.querySelectorAll('.setting-status').forEach(s => {{ s.textContent='\u21bb'; s.className='setting-status busy'; }});
    try {{
      const r = await fetch('/query', {{ method:'POST', headers:{{'Content-Type':'application/json'}}, body:JSON.stringify({{key:'all'}}) }});
      if (r.ok) {{
        document.querySelectorAll('.setting-status').forEach(s => {{ s.textContent='\u2713'; s.className='setting-status ok'; }});
        setTimeout(() => {{ document.querySelectorAll('.setting-status').forEach(s => {{ if(s.textContent==='\u2713'){{s.textContent='';s.className='setting-status';}}}}); }}, 2000);
      }}
    }} catch(e) {{}}
  }}
</script>
</body>
</html>
"""


def badge_mode(mode_id):
    try:
        mid = int(mode_id)
    except (TypeError, ValueError):
        mid = -1
    name = MODE_NAMES.get(mid, f"Unknown ({mode_id})")
    cls = {0:"gray", 1:"gray", 2:"green", 3:"yellow", 4:"yellow", 5:"green", 6:"red"}.get(mid, "gray")
    return f'<span class="badge badge-{cls}">{name}</span>'


def card(title, val, unit, color_class=""):
    val_str = f"{val:.1f}" if isinstance(val, float) else str(val)
    return (
        f'<div class="card">'
        f'<div class="card-title">{title}</div>'
        f'<div class="card-value {color_class}">{val_str}'
        f'<span class="card-unit">{unit}</span></div>'
        f'</div>'
    )


def build_dashboard():
    with state_lock:
        d = state.data.copy()
        s = state

        def get(name):
            e = d.get(name)
            return (e["value"], e["unit"]) if e else ("-", "")

        mode_val, _ = get("mode")
        last_data_str = s.last_data.strftime("%H:%M:%S") if s.last_data else "never"
        last_data_ts  = int(s.last_data.timestamp() * 1000) if s.last_data else 0

        conn_badge = ('<span class="badge badge-green">Connected</span>'
                      if s.connected else
                      '<span class="badge badge-red">Disconnected</span>')
        device_info = (
            f'{conn_badge} &nbsp; Inverter: {s.model or "?"} (fw:{s.firmware or "?"})'
            f' &nbsp;|&nbsp; DTU: {s.dtu_model or "?"} (fw:{s.dtu_firmware or "?"})'
            f' &nbsp;|&nbsp; WiFi: {s.wifi_signal}% &nbsp; IP: {s.ip}'
        )

        html = ""

        # System
        html += '<div class="section-heading">System</div><div class="grid">'
        html += (f'<div class="card"><div class="card-title">Operating Mode</div>'
                 f'<div class="card-value">{badge_mode(mode_val)}</div></div>')
        for n, t, cc in [
            ("bat_soc_calc", "Battery SOC",  "bat-color"),
            ("inv_temp",     "Inverter Temp",""),
            ("dcdc_temp",    "DCDC Temp",    ""),
            ("energy_total", "Lifetime produced", ""),
        ]:
            v, u = get(n)
            html += card(t, v, u, cc)
        html += "</div>"

        # Solar PV
        html += '<div class="section-heading">Solar PV</div><div class="grid">'
        for n, t in [
            ("pv_voltage", "PV Voltage"),
            ("pv_current", "PV Current"),
            ("pv_power",   "PV Power"),
        ]:
            v, u = get(n)
            html += card(t, v, u, "pv-color")
        html += "</div>"

        # Battery
        html += '<div class="section-heading">Battery</div><div class="grid">'
        for n, t in [
            ("bat_voltage",  "Voltage"),
            ("bat_current",  "Current"),
            ("bat_capacity", "Rated Capacity"),
        ]:
            v, u = get(n)
            html += card(t, v, u, "bat-color")
        # SOC: show calculated (from voltage), with inverter raw as footnote
        # Background color indicates charging state:
        #   yellow = charging (PV surplus)
        #   green  = SOC >= 80% AND not charging (well stocked)
        #   red    = SOC < 40% AND discharging (low + draining)
        #   orange = discharging from mid-range SOC
        soc_calc_v, _ = get("bat_soc_calc")
        soc_raw_v, _ = get("bat_soc")
        soc_extra = ""
        if soc_raw_v != "-" and str(soc_raw_v) != str(soc_calc_v):
            soc_extra = f' <span style="opacity:.5;font-size:.75em">(inv:{soc_raw_v})</span>'

        pv_w = d.get("pv_power", {}).get("value")
        out_w = d.get("out_power", {}).get("value")
        bat_a = d.get("bat_current", {}).get("value")
        soc_val = float(soc_calc_v) if soc_calc_v != "-" else 0

        soc_bg_class = ""
        # Use bat_current as the primary charging indicator (more reliable than
        # pv_power vs out_power, which has ~100W systematic discrepancy).
        # Threshold: >120W surplus on the power readings corresponds to
        # batA > ~4.5A at 27V, which is clearly charging. We use a lower
        # batA threshold of 2A to catch light charging too.
        # Inverter reports bat_current as positive magnitude regardless of
        # direction. Use mode to determine: mode 3/7 = off-grid (discharging),
        # mode 4/5 = bypass/charging.
        mode_val = d.get("mode", {}).get("value", 0)
        if bat_a is not None and bat_a > 2.0:
            is_charging = mode_val not in (3, 7)
            is_discharging = mode_val in (3, 7)
        else:
            is_charging = False
            is_discharging = False

        if is_charging:
            soc_bg_class = 'soc-bg-yellow'
        elif not is_discharging:
            # At rest or unclear: color based on SOC alone
            if soc_val >= 80:
                soc_bg_class = 'soc-bg-green'
            elif soc_val < 40:
                soc_bg_class = 'soc-bg-red'
            # else: no special color (mid-range, at rest)
        else:
            # Actively discharging
            if soc_val >= 80:
                soc_bg_class = 'soc-bg-green'
            elif soc_val < 40:
                soc_bg_class = 'soc-bg-red'
            else:
                soc_bg_class = 'soc-bg-orange'

        html += (f'<div class="card {soc_bg_class}"><div class="card-title">State of Charge</div>'
                 f'<div class="card-value bat-color">{soc_calc_v}'
                 f'<span class="card-unit">%</span>{soc_extra}</div></div>')
        html += "</div>"

        # Grid
        html += '<div class="section-heading">Grid</div><div class="grid">'
        for n, t in [
            ("grid_voltage", "Voltage"),
            ("grid_freq",    "Frequency"),
            ("grid_power",   "Power"),
        ]:
            v, u = get(n)
            html += card(t, v, u, "grid-color")
        html += "</div>"

        # Output / Load
        html += '<div class="section-heading">Output / Load</div><div class="grid">'
        for n, t in [
            ("out_voltage",  "Voltage"),
            ("out_current",  "Current"),
            ("out_freq",     "Frequency"),
            ("out_power",    "Active Power"),
            ("out_apparent", "Apparent Power"),
            ("load_pct",     "Load %"),
        ]:
            v, u = get(n)
            html += card(t, v, u, "load-color")
        html += "</div>"

        # ── Settings panel ──────────────────────────────────────
        html += '<div class="section-heading">Inverter Settings ' \
                '<button class="refresh-all-btn" onclick="refreshAllSettings()">&#x21bb; Refresh All</button></div>'

        # Group into sections
        bool_settings = {k: v for k, v in SETTINGS_REGISTERS.items() if v["type"] == "bool"}
        other_settings = {k: v for k, v in SETTINGS_REGISTERS.items() if v["type"] != "bool"}

        # Boolean toggles
        html += '<div class="section-subheading">Behaviour Switches</div>'
        html += '<div class="settings-grid">'
        for key, sreg in bool_settings.items():
            cur     = s.settings.get(key)   # True/False/None
            checked = 'checked' if cur else ''
            unknown = cur is None
            label   = sreg['label']
            reg_hex = f"0x{sreg['reg']:04X}"
            if unknown:
                state_hint = f'Reg {reg_hex} · state unknown'
            else:
                state_hint = f"Reg {reg_hex} · {'ON' if cur else 'OFF'}"
            on_change = f"setSetting('{key}', this.checked)"
            html += (
                f'<div class="setting-card">'
                f'<div class="setting-label">{label}<span class="setting-refresh" onclick="refreshSetting(\'{key}\')" title="Re-query">&#x21bb;</span><small>{state_hint}</small></div>'
                f'<label class="sw" title="{label}">'
                f'<input type="checkbox" id="sw-{key}" {checked} onchange="{on_change}">'
                f'<span class="sw-track"></span>'
                f'</label>'
                f'<span class="setting-status" id="st-{key}"></span>'
                f'</div>'
            )
        html += '</div>'

        # Enum and numeric settings
        html += '<div class="section-subheading" style="margin-top:18px">Battery &amp; Charging</div>'
        html += '<div class="settings-grid">'
        for key, sreg in other_settings.items():
            cur   = s.settings.get(key)
            label = sreg['label']
            reg_hex = f"0x{sreg['reg']:04X}"
            stype = sreg['type']
            scale = sreg.get('scale', 1)
            unit  = sreg.get('unit', '')
            unknown = cur is None

            if stype == 'enum':
                choices = sreg.get('choices', [])
                cur_int = int(cur) if cur is not None else -1
                opts = ''.join(
                    f'<option value="{v}" {"selected" if v == cur_int else ""}>{lbl}</option>'
                    for v, lbl in choices
                )
                state_hint = f"Reg {reg_hex}"
                on_change = f"setSetting('{key}', parseInt(this.value))"
                html += (
                    f'<div class="setting-card">'
                    f'<div class="setting-label">{label}<span class="setting-refresh" onclick="refreshSetting(\'{key}\')" title="Re-query">&#x21bb;</span><small>{state_hint}</small></div>'
                    f'<select class="setting-select" id="sw-{key}" onchange="{on_change}">{opts}</select>'
                    f'<span class="setting-status" id="st-{key}"></span>'
                    f'</div>'
                )
            else:  # int
                mn_raw  = sreg.get('min', 0)
                mx_raw  = sreg.get('max', 9999)
                step_raw = sreg.get('step', 1)
                mn_disp  = round(mn_raw * scale, 3)
                mx_disp  = round(mx_raw * scale, 3)
                step_disp = round(step_raw * scale, 3)
                # Displayed value: raw * scale
                if cur is not None:
                    disp_val = round(cur * scale, 2) if scale != 1 else cur
                    val_str  = str(disp_val)
                else:
                    val_str = ''
                state_hint = f"Reg {reg_hex} · {mn_disp}–{mx_disp} {unit}"
                # If there are named steps (like current), use a select
                if 'choices' in sreg:
                    choices = sreg['choices']
                    cur_int = int(cur) if cur is not None else -1
                    opts = ''.join(
                        f'<option value="{v}" {"selected" if v == cur_int else ""}>{lbl}</option>'
                        for v, lbl in choices
                    )
                    on_change = f"setSetting('{key}', parseInt(this.value))"
                    html += (
                        f'<div class="setting-card">'
                        f'<div class="setting-label">{label}<span class="setting-refresh" onclick="refreshSetting(\'{key}\')" title="Re-query">&#x21bb;</span><small>{state_hint}</small></div>'
                        f'<select class="setting-select" id="sw-{key}" onchange="{on_change}">{opts}</select>'
                        f'<span class="setting-status" id="st-{key}"></span>'
                        f'</div>'
                    )
                else:
                    on_change = f"queueSet('{key}', parseFloat(this.value))"
                    html += (
                        f'<div class="setting-card setting-card-wide">'
                        f'<div class="setting-label">{label}<span class="setting-refresh" onclick="refreshSetting(\'{key}\')" title="Re-query">&#x21bb;</span><small>{state_hint}</small></div>'
                        f'<div class="setting-num-row">'
                        f'<input type="number" class="setting-num" id="sw-{key}"'
                        f' min="{mn_disp}" max="{mx_disp}" step="{step_disp}"'
                        f' value="{val_str}" onchange="{on_change}">'
                        f'<span class="setting-unit">{unit}</span>'
                        f'</div>'
                        f'<span class="setting-status" id="st-{key}"></span>'
                        f'</div>'
                    )
        html += '</div>'

    return HTML_TEMPLATE.format(
        device_info=device_info,
        last_data=last_data_str,
        last_data_ts=last_data_ts,
        content=html,
        graph=GRAPH_HTML,
    )


class APIHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # suppress default access log

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/data":
            with state_lock:
                payload = {
                    "device_id":    state.device_id,
                    "model":        state.model,
                    "firmware":     state.firmware,
                    "mac":          state.mac,
                    "wifi_signal":  state.wifi_signal,
                    "ip":           state.ip,
                    "connected":    state.connected,
                    "last_seen":    state.last_seen.isoformat() if state.last_seen else None,
                    "last_data":    state.last_data.isoformat() if state.last_data else None,
                    "registers":    state.data,
                }
            body = json.dumps(payload, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        elif path == "/raw":
            # Raw channel payloads for debugging
            with state_lock:
                body = json.dumps(state.raw_channels, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        elif path in ("/", "/dashboard"):
            body = build_dashboard().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        elif path == "/history":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                t_from, t_to = int(q["from"][0]), int(q["to"][0])
                points = min(1500, max(50, int(q.get("n", ["600"])[0])))
                if t_to <= t_from:
                    raise ValueError("empty time range")
                self._json_reply(200, read_history(t_from, t_to, points))
            except Exception as e:
                self._json_reply(400, {"error": str(e)})

        elif path == "/settings":
            with state_lock:
                sett = state.settings.copy()
            body = json.dumps(sett).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", len(body))
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/set":
            self._handle_set()
        elif path == "/query":
            self._handle_query()
        else:
            self.send_response(404)
            self.end_headers()
            return

    def _handle_set(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._json_reply(400, {"error": "bad JSON"})
            return

        key   = req.get("key", "")
        value = req.get("value")  # bool or int

        if key not in SETTINGS_REGISTERS:
            self._json_reply(400, {"error": f"unknown key: {key!r}"})
            return

        with active_conn_lock:
            sock = active_conn
            dev  = active_device_id

        if sock is None or not dev:
            self._json_reply(503, {"error": "dongle not connected"})
            return

        sreg  = SETTINGS_REGISTERS[key]
        stype = sreg.get("type", "bool")
        scale = sreg.get("scale", 1)

        # Convert the incoming value to the raw Modbus integer
        try:
            if stype == "bool":
                int_val = 1 if value else 0
                optimistic = bool(int_val)
            elif stype == "enum":
                int_val = int(value)
                optimistic = int_val
            else:  # int — value arrives already in display units; convert to raw
                if scale and scale != 1:
                    int_val = round(float(value) / scale)
                else:
                    int_val = int(value)
                # Clamp to declared range
                mn = sreg.get("min"); mx = sreg.get("max")
                if mn is not None: int_val = max(mn, int_val)
                if mx is not None: int_val = min(mx, int_val)
                optimistic = int_val
        except (TypeError, ValueError) as e:
            self._json_reply(400, {"error": f"bad value: {e}"})
            return

        try:
            tok = send_modbus_write(sock, dev, key, int_val)
            with pending_rpc_lock:
                pending_rpc[tok] = {"key": key, "action": "write", "value": int_val}
            # Optimistically update state so the UI reflects the change immediately
            with state_lock:
                state.settings[key] = optimistic
            self._json_reply(200, {"ok": True, "key": key, "raw": int_val, "tok": tok})
        except Exception as e:
            log.warning(f"  /set error: {e}")
            self._json_reply(500, {"error": str(e)})

    def _json_reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _handle_query(self):
        """Re-query one or all settings from the inverter."""
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            req = json.loads(body)
        except Exception:
            self._json_reply(400, {"error": "bad JSON"})
            return

        key = req.get("key", "all")
        with active_conn_lock:
            sock = active_conn
            dev  = active_device_id
        if sock is None or not dev:
            self._json_reply(503, {"error": "dongle not connected"})
            return

        keys = list(SETTINGS_REGISTERS.keys()) if key == "all" else [key]

        def _do_query():
            for skey in keys:
                try:
                    tok = send_modbus_query(sock, dev, skey)
                    with pending_rpc_lock:
                        pending_rpc[tok] = {"key": skey, "action": "query"}
                except Exception as e:
                    log.warning(f"  /query {skey}: {e}")
                time.sleep(0.4)

        threading.Thread(target=_do_query, daemon=True).start()
        self._json_reply(200, {"ok": True, "queried": keys})

def _send_telegram_msg(chat_id: str, message: str):
    """Send a message via Telegram Bot API. Silently skips if no token configured."""
    if not TELEGRAM_BOT_TOKEN:
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
    }).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(req, timeout=10) as response:
            pass
    except Exception as e:
        log.error(f"Telegram alert failed: {e}")


def send_telegram_msg(message: str):
    """Broadcast a Telegram message to all configured chat IDs."""
    for cid in TELEGRAM_CHAT_IDS:
        _send_telegram_msg(cid, message)

def watchdog():
    while True:
        time.sleep(10)
        with state_lock:
            last_data = state.last_data
        if last_data:
            if last_data < datetime.now() - timedelta(minutes=5):
                os._exit(1)
                #raise SystemExit # fuck this, unhandled

def alert_monitor_loop():
    """Background thread to monitor load/PV conditions and send alerts."""
    last_alert_time = 0
    is_in_alarm = False  # Track if we are currently in an alert state
    
    log.info("Alert monitor started.")
    while True:
        # Check every 30 seconds        
        with state_lock:
            if not state.data:
                continue
            
            # Extract values safely
            out_power = state.data.get("out_power", {}).get("value", 0)
            pv_power = state.data.get("pv_power", {}).get("value", 0)
            
            # Ensure we are dealing with numbers
            try:
                out_power = float(out_power)
                pv_power = float(pv_power)
            except (ValueError, TypeError):
                continue

        # Define the alarm condition
        # Condition: Load > 1000W AND PV is at least 500W less than Load
        alarm_condition_met = (pv_power > ALERT_PV_THRESHOLD and out_power > ALERT_THRESHOLD_LOAD and 
                               pv_power <= (out_power - ALERT_THRESHOLD_PV_GAP))

        now = time.time()

        if alarm_condition_met:
            # If we weren't in alarm before, or if the cooldown has passed, send/re-send alert
            if not is_in_alarm or (now - last_alert_time > ALERT_COOLDOWN):
                msg = (
                    f"<b>⚠️ High Inverter Load Alert</b>\n\n"
                    f"<b>Output Load:</b> {out_power} W\n"
                    f"<b>PV Generation:</b> {pv_power} W\n"
                    f"<b>Deficit:</b> {out_power - pv_power} W\n"
                    f"<i>Condition: Load > 1000W and PV gap > 500W</i>"
                )
                send_telegram_msg(msg)
                last_alert_time = now
                is_in_alarm = True
        else:
            # The system is in the "Safe Zone". 
            # Check if we were previously in an alarm state to send a recovery message.
            if is_in_alarm:
                msg = (
                    f"<b>✅ Inverter Load Normalized</b>\n\n"
                    f"<b>Output Load:</b> {out_power} W\n"
                    f"<b>PV Generation:</b> {pv_power} W\n"
                    f"<i>The system has returned to the safe operating zone.</i>"
                )
                send_telegram_msg(msg)
                is_in_alarm = False # Reset the state
        time.sleep(30)

# ================================================================
# Terminal dashboard
# ================================================================
def terminal_dashboard():
    while True:
        time.sleep(20)
        with state_lock:
            if not state.data:
                continue
            d    = state.data.copy()
            conn = state.connected
            mdl  = state.model
            sig  = state.wifi_signal
            ip   = state.ip
            ld   = state.last_data

        def g(name):
            e = d.get(name)
            return (e["value"], e["unit"]) if e else ("-", "")

        mode_v, _ = g("mode")
        try:
            mode_name = MODE_NAMES.get(int(mode_v), f"?({mode_v})")
        except (TypeError, ValueError):
            mode_name = str(mode_v)

        print("\n" + "=" * 64)
        print(
            f"  ? EASUN {mdl}  |  WiFi:{sig}%  {ip}"
            f"  |  {'LIVE' if conn else 'OFFLINE'}"
        )
        print(
            f"  Mode: {mode_name}   "
            f"Last data: {ld.strftime('%H:%M:%S') if ld else 'never'}"
        )
        print("=" * 64)

        pv_v, _ = g("pv_voltage"); pv_a, _ = g("pv_current"); pv_w, _ = g("pv_power")
        print(f"   PV        {pv_v} V  /  {pv_a} A  >  {pv_w} W")

        bat_v, _ = g("bat_voltage"); bat_a, _ = g("bat_current")
        bat_soc, _ = g("bat_soc")
        try:
            direction = "^ chg" if float(str(bat_a).replace("-","0")) > 0 else "_ dchg"
        except ValueError:
            direction = ""
        print(f"  Battery   {bat_v} V  /  {bat_a} A {direction}  |  {bat_soc}% SOC")

        gv, _ = g("grid_voltage"); gf, _ = g("grid_freq"); gw, _ = g("grid_power")
        print(f"  Grid      {gv} V  /  {gf} Hz  >  {gw} W")

        ov, _ = g("out_voltage"); oa, _ = g("out_current")
        ow, _ = g("out_power"); ol, _ = g("load_pct")
        print(f"  Output    {ov} V  /  {oa} A  >  {ow} W  ({ol}% load)")

        it, _ = g("inv_temp")
        dcdc, _ = g("dcdc_temp")
        print(f"  ? Temp      Inv:{it}C  DCDC:{dcdc}C")
        print("=" * 64)


# ================================================================
# Entry point
# ================================================================
MQTT_HOST = "0.0.0.0"
MQTT_PORT = 1883
HTTP_PORT = 8081


def start_mqtt_broker():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((MQTT_HOST, MQTT_PORT))
        srv.listen(5)
        log.info(f"MQTT broker listening on {MQTT_HOST}:{MQTT_PORT}")
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()


def start_http_server():
    server = http.server.HTTPServer(("0.0.0.0", HTTP_PORT), APIHandler)
    log.info(f"HTTP dashboard on http://0.0.0.0:{HTTP_PORT}/")
    server.serve_forever()


if __name__ == "__main__":
    print("-==============================================-")
    print("-   Easun SMH-III MQTT Monitor                 -")
    print(f"-   MQTT  > port {MQTT_PORT}                        -")
    print(f"-   HTTP  > http://localhost:{HTTP_PORT}/        -")
    print("L==============================================-")
    print()
    print("Point the WiFi dongle at this machine's IP on port 1883.")
    print("(via Easun app 'custom server', or iptables redirect)")
    print()
    threading.Thread(target=start_http_server, daemon=True).start()
    threading.Thread(target=terminal_dashboard, daemon=True).start()
    threading.Thread(target=alert_monitor_loop, daemon=True).start()
    threading.Thread(target=watchdog, daemon=True).start()
    start_mqtt_broker()   # blocks