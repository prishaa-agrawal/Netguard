"""
Flask Dashboard
Serves a real-time SOC-style web UI for NetGuard.
Streams alert and stats data via REST endpoints (polled every 3 s by the frontend).
"""

from flask import Flask, render_template, jsonify

app = Flask(__name__)

_logger = None  # injected by main.py


@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/api/alerts")
def api_alerts():
    alerts = _logger.get_recent_alerts(50) if _logger else []
    return jsonify(alerts)


@app.route("/api/stats")
def api_stats():
    stats = _logger.get_stats() if _logger else {"total": 0, "by_type": {}}
    return jsonify(stats)


def run_dashboard(logger, host: str = "0.0.0.0", port: int = 5000):
    """Start the Flask dev server (called in a daemon thread from main.py)."""
    global _logger
    _logger = logger
    app.run(host=host, port=port, debug=False, use_reloader=False)
