"""
Hybrid Physical-Cyber IDS - Flask Admin Backend
Group 4 | Jawaharlal College of Engineering & Technology
Runs on Linux with HC-SR04, RC522 RFID, udev USB detection
"""

from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import sqlite3
import datetime
import threading
import time
import subprocess
import os
import json
import psutil
import random  # Used only for demo simulation mode

app = Flask(__name__)
app.config['SECRET_KEY'] = 'ids_secret_key_2024'
socketio = SocketIO(app, cors_allowed_origins="*")

DB_PATH = "ids_events.db"
SIMULATION_MODE = True  # Set False when real hardware is connected

# ─────────────────────────────────────────────
#  DATABASE SETUP
# ─────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS events (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type TEXT NOT NULL,
        source    TEXT NOT NULL,
        description TEXT NOT NULL,
        risk_level  TEXT DEFAULT 'LOW',
        timestamp TEXT NOT NULL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        risk_level TEXT NOT NULL,
        reason    TEXT NOT NULL,
        acknowledged INTEGER DEFAULT 0,
        timestamp TEXT NOT NULL
    )''')
    conn.commit()
    conn.close()

def log_event(event_type, source, description, risk_level="LOW"):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "INSERT INTO events (event_type, source, description, risk_level, timestamp) VALUES (?,?,?,?,?)",
        (event_type, source, description, risk_level, ts)
    )
    conn.commit()
    conn.close()
    # Emit to all connected dashboard clients
    socketio.emit('new_event', {
        'event_type': event_type,
        'source': source,
        'description': description,
        'risk_level': risk_level,
        'timestamp': ts
    })
    return ts

def log_alert(risk_level, reason):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "INSERT INTO alerts (risk_level, reason, timestamp) VALUES (?,?,?)",
        (risk_level, reason, ts)
    )
    conn.commit()
    conn.close()
    socketio.emit('new_alert', {
        'risk_level': risk_level,
        'reason': reason,
        'timestamp': ts
    })

# ─────────────────────────────────────────────
#  ✅ NEW: USB PENDRIVE MONITOR (psutil-based)
#  Detects real USB drives plugged into THIS machine.
#  Emits 'usb_alert' → triggers popup in dashboard.
# ─────────────────────────────────────────────

def get_usb_drives():
    """Return set of removable/USB mounted partitions."""
    drives = set()
    for part in psutil.disk_partitions(all=False):
        # On Linux: look for /media or /run/media mounts (USB drives)
        # On Windows: look for removable drives
        opts = part.opts.lower()
        if ("removable" in opts or
            part.mountpoint.startswith("/media") or
            part.mountpoint.startswith("/run/media") or
            part.mountpoint.startswith("/mnt")):
            drives.add((part.device, part.mountpoint))
    return drives

def monitor_usb_psutil():
    """
    ✅ NEW FUNCTION
    Uses psutil to detect pendrive insertions on THIS computer.
    When a new USB drive mounts:
      1. Logs to DB as PHYSICAL/HIGH event
      2. Emits 'usb_alert' socket event → shows popup in browser
      3. Logs alert for correlation engine
    Runs every 2 seconds in background thread.
    """
    known_drives = get_usb_drives()
    print("[USB MONITOR] psutil USB monitor started")

    while True:
        try:
            current_drives = get_usb_drives()

            # ── New drives plugged in ──────────────────────────
            new_drives = current_drives - known_drives
            for device, mountpoint in new_drives:
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                # Get drive label/name if possible
                drive_label = mountpoint.split("/")[-1] or device.split("/")[-1]
                description = f"Pendrive connected: {device} mounted at {mountpoint}"

                print(f"[USB ALERT] New drive: {device} → {mountpoint}")

                # 1. Log to event table
                log_event(
                    "PHYSICAL",
                    "USB_PSUTIL",
                    description,
                    "HIGH"
                )

                # 2. Log as alert
                log_alert("HIGH", f"USB device inserted: {drive_label} ({device})")

                # 3. ✅ Emit 'usb_alert' → triggers popup in index.html
                socketio.emit('usb_alert', {
                    'device':     device,
                    'mountpoint': mountpoint,
                    'label':      drive_label,
                    'timestamp':  ts,
                    'risk':       'HIGH',
                    'message':    f'Pendrive "{drive_label}" connected to this device'
                })

            # ── Drives removed ────────────────────────────────
            removed_drives = known_drives - current_drives
            for device, mountpoint in removed_drives:
                drive_label = mountpoint.split("/")[-1] or device.split("/")[-1]
                log_event(
                    "PHYSICAL",
                    "USB_PSUTIL",
                    f"Pendrive removed: {device} from {mountpoint}",
                    "LOW"
                )
                # ✅ Notify dashboard of removal too
                socketio.emit('usb_removed', {
                    'device':    device,
                    'label':     drive_label,
                    'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                })

            known_drives = current_drives

        except Exception as e:
            print(f"[USB MONITOR ERROR] {e}")

        time.sleep(2)


# ─────────────────────────────────────────────
#  ✅ NEW: SIMULATE USB for testing in browser
#  Hit /api/simulate_usb to trigger popup without
#  physically plugging a drive.
# ─────────────────────────────────────────────

@app.route('/api/simulate_usb', methods=['POST'])
def simulate_usb():
    """
    ✅ NEW ROUTE
    Call this from browser console or curl to test USB popup:
      fetch('/api/simulate_usb', {method:'POST'})
    """
    ts    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    label = "SanDisk-USB-SIM"
    log_event("PHYSICAL", "USB_PSUTIL",
              f"[SIM] Pendrive connected: /dev/sdb1 → /media/{label}", "HIGH")
    log_alert("HIGH", f"[SIM] USB device inserted: {label} (/dev/sdb1)")
    socketio.emit('usb_alert', {
        'device':     '/dev/sdb1',
        'mountpoint': f'/media/{label}',
        'label':      label,
        'timestamp':  ts,
        'risk':       'HIGH',
        'message':    f'[SIMULATED] Pendrive "{label}" connected to this device'
    })
    return jsonify({"status": "usb_alert emitted", "label": label})


# ─────────────────────────────────────────────
#  MONITORING MODULES (unchanged from original)
# ─────────────────────────────────────────────

# --- USB Detection via udev (Linux) ---
def monitor_usb_udev():
    """Monitors /proc/bus/usb or udevadm for device events on Linux."""
    known_devices = set()
    try:
        result = subprocess.run(['lsusb'], capture_output=True, text=True)
        known_devices = set(result.stdout.strip().split('\n'))
    except Exception:
        pass

    while True:
        try:
            result = subprocess.run(['lsusb'], capture_output=True, text=True)
            current_devices = set(result.stdout.strip().split('\n'))
            new_devs = current_devices - known_devices
            rem_devs = known_devices - current_devices
            for d in new_devs:
                if d.strip():
                    log_event("PHYSICAL", "USB_MONITOR",
                              f"USB Device Inserted: {d.strip()}", "MEDIUM")
            for d in rem_devs:
                if d.strip():
                    log_event("PHYSICAL", "USB_MONITOR",
                              f"USB Device Removed: {d.strip()}", "LOW")
            known_devices = current_devices
        except Exception as e:
            log_event("SYSTEM", "USB_MONITOR", f"Monitor error: {e}", "LOW")
        time.sleep(3)

# --- File System Watcher (Cyber) ---
def monitor_filesystem():
    """Watches critical directories for unauthorized file changes."""
    WATCH_PATHS = ["/etc", "/home", "/var/log", "/tmp"]
    snapshots = {}
    for path in WATCH_PATHS:
        try:
            snapshots[path] = set(os.listdir(path))
        except Exception:
            snapshots[path] = set()

    while True:
        for path in WATCH_PATHS:
            try:
                current = set(os.listdir(path))
                prev = snapshots.get(path, set())
                added   = current - prev
                removed = prev - current
                for f in added:
                    log_event("CYBER", "FILE_MONITOR",
                              f"New file detected: {path}/{f}", "MEDIUM")
                for f in removed:
                    log_event("CYBER", "FILE_MONITOR",
                              f"File removed: {path}/{f}", "LOW")
                snapshots[path] = current
            except Exception:
                pass
        time.sleep(5)

# --- Process Monitor (Cyber) ---
SUSPICIOUS = ["nmap","netcat","nc","wireshark","tcpdump","metasploit","aircrack"]

def monitor_processes():
    known_pids = {p.pid for p in psutil.process_iter(['pid'])}
    while True:
        try:
            for proc in psutil.process_iter(['pid', 'name', 'username']):
                pid  = proc.info['pid']
                name = (proc.info['name'] or "").lower()
                user = proc.info.get('username', 'unknown')
                if pid not in known_pids:
                    known_pids.add(pid)
                    if any(s in name for s in SUSPICIOUS):
                        log_event("CYBER", "PROCESS_MONITOR",
                                  f"Suspicious process: {name} (PID {pid}) by {user}",
                                  "HIGH")
        except Exception:
            pass
        time.sleep(4)

# --- Correlation Engine ---
def correlation_engine():
    """Detects hybrid attacks by correlating physical + cyber events."""
    last_alert = None
    while True:
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            cutoff = (datetime.datetime.now() -
                      datetime.timedelta(seconds=45)).strftime("%Y-%m-%d %H:%M:%S")
            c.execute("SELECT event_type FROM events WHERE timestamp > ?", (cutoff,))
            rows = c.fetchall()
            conn.close()

            physical = [r for r in rows if r[0] == "PHYSICAL"]
            cyber    = [r for r in rows if r[0] == "CYBER"]
            now = datetime.datetime.now()

            if physical and cyber:
                risk   = "HIGH"
                reason = (f"HYBRID ATTACK: {len(physical)} physical + "
                          f"{len(cyber)} cyber events in 45s window")
            elif physical:
                risk   = "MEDIUM"
                reason = f"Physical intrusion activity: {len(physical)} events"
            elif cyber:
                risk   = "MEDIUM"
                reason = f"Cyber intrusion activity: {len(cyber)} events"
            else:
                risk, reason = None, None

            if risk and (last_alert is None or
                         (now - last_alert).seconds > 60):
                log_alert(risk, reason)
                last_alert = now
        except Exception as e:
            pass
        time.sleep(10)

# --- Simulation Mode (Demo without real hardware) ---
SIM_EVENTS = [
    ("PHYSICAL", "ULTRASONIC_SENSOR", "Object detected at 45cm — Zone A", "MEDIUM"),
    ("PHYSICAL", "RFID_READER",       "Unauthorized RFID UID: 0x4F2A9C", "HIGH"),
    ("PHYSICAL", "USB_MONITOR",       "USB Drive inserted: SanDisk Ultra", "MEDIUM"),
    ("CYBER",    "FILE_MONITOR",      "Suspicious file created: /tmp/.hidden_payload", "HIGH"),
    ("CYBER",    "PROCESS_MONITOR",   "Suspicious process: nmap (PID 4821)", "HIGH"),
    ("CYBER",    "FILE_MONITOR",      "Config file modified: /etc/passwd", "HIGH"),
    ("PHYSICAL", "RFID_READER",       "Authorized access: RFID UID 0x1A2B3C", "LOW"),
    ("CYBER",    "PROCESS_MONITOR",   "New process: python3 (PID 5102)", "LOW"),
    ("PHYSICAL", "ULTRASONIC_SENSOR", "Object detected at 12cm — Zone B (close range)", "HIGH"),
]

def simulation_thread():
    time.sleep(3)
    while SIMULATION_MODE:
        ev = random.choice(SIM_EVENTS)
        log_event(*ev)
        time.sleep(random.randint(4, 12))

# ─────────────────────────────────────────────
#  FLASK ROUTES (unchanged from original)
# ─────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/events')
def api_events():
    limit  = request.args.get('limit', 50, type=int)
    filter_type = request.args.get('type', None)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    if filter_type:
        c.execute("SELECT * FROM events WHERE event_type=? ORDER BY id DESC LIMIT ?",
                  (filter_type, limit))
    else:
        c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    rows = c.fetchall()
    conn.close()
    events = [{"id":r[0],"event_type":r[1],"source":r[2],
               "description":r[3],"risk_level":r[4],"timestamp":r[5]}
              for r in rows]
    return jsonify(events)

@app.route('/api/alerts')
def api_alerts():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 30")
    rows = c.fetchall()
    conn.close()
    alerts = [{"id":r[0],"risk_level":r[1],"reason":r[2],
               "acknowledged":r[3],"timestamp":r[4]}
              for r in rows]
    return jsonify(alerts)

@app.route('/api/alerts/acknowledge/<int:alert_id>', methods=['POST'])
def acknowledge_alert(alert_id):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok"})

@app.route('/api/stats')
def api_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM events")
    total_events = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM events WHERE event_type='PHYSICAL'")
    physical_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM events WHERE event_type='CYBER'")
    cyber_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM alerts WHERE risk_level='HIGH'")
    high_alerts = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged=0")
    unacked = c.fetchone()[0]
    conn.close()
    return jsonify({
        "total_events": total_events,
        "physical_count": physical_count,
        "cyber_count": cyber_count,
        "high_alerts": high_alerts,
        "unacknowledged": unacked,
        "uptime": get_uptime(),
        "cpu": psutil.cpu_percent(),
        "memory": psutil.virtual_memory().percent,
        "mode": "SIMULATION" if SIMULATION_MODE else "LIVE"
    })

@app.route('/api/clear', methods=['POST'])
def clear_events():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM events")
    c.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()
    return jsonify({"status": "cleared"})

START_TIME = datetime.datetime.now()
def get_uptime():
    delta = datetime.datetime.now() - START_TIME
    h, rem = divmod(int(delta.total_seconds()), 3600)
    m, s   = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"

# ─────────────────────────────────────────────
#  STARTUP
# ─────────────────────────────────────────────

@socketio.on('connect')
def on_connect():
    emit('status', {'msg': 'Connected to IDS Admin Panel'})

def start_background_threads():
    init_db()
    threads = []
    if SIMULATION_MODE:
        threads.append(threading.Thread(target=simulation_thread, daemon=True))
    else:
        threads.append(threading.Thread(target=monitor_usb_udev,    daemon=True))
        threads.append(threading.Thread(target=monitor_filesystem,   daemon=True))
        threads.append(threading.Thread(target=monitor_processes,    daemon=True))

    # ✅ NEW: Always run psutil USB monitor (works in both modes)
    # This is what detects real pendrives and triggers the popup
    threads.append(threading.Thread(target=monitor_usb_psutil, daemon=True))

    threads.append(threading.Thread(target=correlation_engine, daemon=True))
    for t in threads:
        t.start()
    print(f"[IDS] Started in {'SIMULATION' if SIMULATION_MODE else 'LIVE'} mode")
    print("[IDS] USB psutil monitor running — plug a pendrive to trigger popup")

if __name__ == '__main__':
    start_background_threads()
    socketio.run(app, host='0.0.0.0', port=5000, debug=False)