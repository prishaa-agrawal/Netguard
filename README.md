# ⬡ NetGuard — Real-Time Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

A lightweight, real-time **Network Intrusion Detection System (NIDS)** built in Python. NetGuard captures live network traffic, runs rule-based attack detection, and displays alerts on a live SOC-style dashboard.

---

## 🔍 What It Detects

| Attack | Description |
|---|---|
| **Port Scan** | Flags hosts probing multiple ports (Nmap-style recon) |
| **SYN Flood** | Detects TCP SYN flood DoS attacks |
| **ARP Spoofing** | Catches MITM attacks via ARP reply inconsistencies |
| **ICMP Sweep** | Detects ping sweeps across subnet ranges |
| **DNS Tunneling** | Flags unusually long DNS queries (data exfiltration) |

---

## 🏗 Architecture

```
Live Traffic → Packet Sniffer (Scapy)
                      ↓
             Detection Engine
           (Rule-Based Analysis)
                      ↓
          ┌───────────┴──────────────┐
       Console               SQLite DB
       Alerts                    ↓
                         Flask Dashboard
                                ↓
                         PDF Incident Report
```

---

## ⚡ Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/yourusername/netguard.git
cd netguard
pip install -r requirements.txt
```

### 2. Run NetGuard (needs root for packet capture)

```bash
sudo python3 main.py --interface eth0
```

### 3. View Dashboard

Open `http://localhost:5000` in your browser.

### 4. Simulate Attacks (on your own VMs only)

```bash
# Edit TARGET_IP in simulations/simulate_attacks.py first
sudo python3 simulations/simulate_attacks.py
```

---

## 📁 Project Structure

```
netguard/
├── main.py                      # Entry point
├── requirements.txt
├── src/
│   ├── sniffer.py               # Packet capture (Scapy)
│   ├── detector.py              # Detection engine
│   ├── logger.py                # Alerting + SQLite
│   ├── geoip.py                 # IP geolocation
│   └── report.py                # PDF report generator
├── dashboard/
│   ├── app.py                   # Flask + SocketIO
│   └── templates/dashboard.html # Live web UI
├── simulations/
│   └── simulate_attacks.py      # Attack simulation scripts
├── tests/
│   └── test_detector.py         # Unit tests (pytest)
├── reports/                     # Auto-generated alert DB + PDFs
└── docs/
    └── ARCHITECTURE.md
```

---

## 🧪 Run Tests

```bash
pytest tests/ -v
```

---

## 📊 Generate PDF Report

```bash
python3 -m src.report
```

---

## 🛡 Disclaimer

This tool is for **educational and authorized security testing only**.  
Only use it on networks and systems you own or have explicit permission to test.

---

## 🔮 Future Improvements

- ML-based anomaly detection (scikit-learn baseline modeling)
- PCAP file replay for offline analysis
- Email/Slack alert integrations
- Packet rate visualization (time-series)
- Integration with threat intelligence feeds (AbuseIPDB)
