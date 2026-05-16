# NetGuard — System Architecture

## High-Level Overview

```
┌──────────────────────────────────────────────────────────────────┐
│                        NetGuard NIDS                             │
│                                                                  │
│  ┌─────────────┐    ┌──────────────────┐    ┌────────────────┐  │
│  │   Packet    │    │   Detection      │    │   Output       │  │
│  │   Capture   │───▶│   Engine         │───▶│   Layer        │  │
│  │  (Scapy)    │    │  (Rule-Based)    │    │                │  │
│  └─────────────┘    └──────────────────┘    │  ┌──────────┐ │  │
│                              │              │  │ Console  │ │  │
│   Live network               │ Alert events │  │ (color)  │ │  │
│   interface:                 ▼              │  └──────────┘ │  │
│   eth0/wlan0        ┌──────────────────┐    │  ┌──────────┐ │  │
│                     │  Alert Logger    │───▶│  │ SQLite   │ │  │
│                     │  (SQLite)        │    │  │ Database │ │  │
│                     └──────────────────┘    │  └──────────┘ │  │
│                                             │  ┌──────────┐ │  │
│                     ┌──────────────────┐    │  │  Flask   │ │  │
│                     │   Flask Web UI   │◀───┘  │Dashboard │ │  │
│                     │  (Dashboard)     │       └──────────┘ │  │
│                     └──────────────────┘    │  ┌──────────┐ │  │
│                                             │  │   PDF    │ │  │
│                     ┌──────────────────┐    │  │  Report  │ │  │
│                     │ Report Generator │───▶│  └──────────┘ │  │
│                     │  (ReportLab)     │    └────────────────┘  │
│                     └──────────────────┘                        │
└──────────────────────────────────────────────────────────────────┘
```

---

## Component Breakdown

| Component | File | Responsibility |
|---|---|---|
| **Packet Sniffer** | `src/sniffer.py` | Captures raw network packets via Scapy `sniff()` on a live interface |
| **Detection Engine** | `src/detector.py` | Rule-based analysis; maintains state (IP/MAC tables, counters, timestamps) |
| **Alert Logger** | `src/logger.py` | Color-coded console output + SQLite persistence |
| **Flask Dashboard** | `dashboard/app.py` | REST API (`/api/alerts`, `/api/stats`) consumed by the web UI |
| **Dashboard UI** | `dashboard/templates/dashboard.html` | Real-time browser UI with Chart.js visualizations (polled every 3 s) |
| **Report Generator** | `src/report.py` | PDF incident report from SQLite alert log using ReportLab |
| **Geo-IP** | `src/geoip.py` | Maps IPs to countries via GeoLite2 MaxMind database (optional) |
| **Attack Simulator** | `simulations/simulate_attacks.py` | Safe test scripts for demonstrating all detection rules in a lab VM |

---

## Detection Rules

| Attack | Method | Trigger |
|---|---|---|
| **Port Scan** | Count unique dst ports per src IP | > 20 ports from one IP |
| **SYN Flood** | Count SYN-only packets per src IP per second | > 200 SYN/sec from one IP |
| **ARP Spoofing** | Maintain IP→MAC table; alert on inconsistency | Any MAC change for existing IP |
| **ICMP Sweep** | Count unique dst IPs per src IP | > 10 unique hosts pinged |
| **DNS Tunneling** | Inspect DNS query string length | Query name > 50 characters |

---

## Data Flow

```
Network Interface
      │
      │ raw packets
      ▼
PacketSniffer.start()
      │
      │ packet objects
      ▼
DetectionEngine.analyze(packet)
      │
      ├──[ARP]──▶ _detect_arp_spoof()
      ├──[TCP]──▶ _detect_port_scan()
      │           _detect_syn_flood()
      ├──[ICMP]─▶ _detect_icmp_sweep()
      └──[DNS]──▶ _detect_dns_tunneling()
                      │
                      │ on threshold breach
                      ▼
               AlertLogger.alert()
                      │
               ┌──────┴──────┐
               ▼             ▼
          Console         SQLite
          output          alerts.db
                             │
                      ┌──────┴──────┐
                      ▼             ▼
                  Flask API     PDF Report
                 /api/alerts    (on demand)
                      │
                      ▼
               Browser Dashboard
              (refreshes every 3 s)
```

---

## Future Enhancements

- **ML Anomaly Detection** — train a baseline on normal traffic, flag statistical outliers using scikit-learn
- **PCAP Replay** — analyze saved `.pcap` files offline (great for CTF forensics)
- **Threat Intel Integration** — cross-reference src IPs against AbuseIPDB or OTX feeds
- **Email / Slack Alerts** — push critical alerts in real time via webhook
- **Docker Support** — containerize for easy portable deployment
