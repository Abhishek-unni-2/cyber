#!/bin/bash
# ─────────────────────────────────────────────
#  Hybrid IDS Admin Panel — Linux Setup Script
#  Group 4 | JCET Cyber Security
# ─────────────────────────────────────────────

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║   HYBRID PHYSICAL-CYBER IDS SETUP        ║"
echo "║   Group 4 | JCET Cyber Security          ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "[ERROR] Python3 not found. Install with: sudo apt install python3"
    exit 1
fi

echo "[1/3] Installing Python dependencies..."
pip3 install flask flask-socketio psutil eventlet --break-system-packages -q

echo "[2/3] Setting permissions..."
chmod +x run.sh

echo "[3/3] Launching IDS Admin Panel..."
echo ""
echo "  → Open your browser at: http://localhost:5000"
echo "  → To run on network:    http://$(hostname -I | awk '{print $1}'):5000"
echo "  → Press Ctrl+C to stop"
echo ""

# Run in simulation mode by default
python3 app.py
