#!/usr/bin/env python3
"""
NetGuard - Real-Time Network Intrusion Detection System
Entry point: sudo python3 main.py --interface eth0
"""

import argparse
import threading
from src.sniffer import PacketSniffer
from src.detector import DetectionEngine
from src.logger import AlertLogger
from dashboard.app import run_dashboard

def main():
    parser = argparse.ArgumentParser(description="NetGuard NIDS")
    parser.add_argument("--interface", "-i", default="eth0", help="Network interface to sniff")
    parser.add_argument("--no-dashboard", action="store_true", help="Run without web dashboard")
    parser.add_argument("--log-file", default="reports/alerts.db", help="SQLite log file path")
    args = parser.parse_args()

    print("""
  ███╗   ██╗███████╗████████╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
  ██╔██╗ ██║█████╗     ██║   ██║  ███╗██║   ██║███████║██████╔╝██║  ██║
  ██║╚██╗██║██╔══╝     ██║   ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
  ██║ ╚████║███████╗   ██║   ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
  ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ 
  Real-Time Network Intrusion Detection System v1.0
    """)

    logger = AlertLogger(db_path=args.log_file)
    engine = DetectionEngine(logger=logger)
    sniffer = PacketSniffer(interface=args.interface, engine=engine)

    if not args.no_dashboard:
        dash_thread = threading.Thread(target=run_dashboard, args=(logger,), daemon=True)
        dash_thread.start()
        print(f"[*] Dashboard running at http://localhost:5000")

    print(f"[*] Sniffing on interface: {args.interface}")
    print(f"[*] Logs saving to: {args.log_file}\n")

    try:
        sniffer.start()
    except KeyboardInterrupt:
        print("\n[!] NetGuard stopped by user.")

if __name__ == "__main__":
    main()
