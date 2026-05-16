"""
Geo-IP Lookup
Maps IP addresses to country names using the GeoLite2 database (local file).

Setup:
    1. Register free at https://www.maxmind.com/en/geolite2/signup
    2. Download GeoLite2-Country.mmdb
    3. Place it at: data/GeoLite2-Country.mmdb

Usage:
    from src.geoip import lookup
    info = lookup("8.8.8.8")
    # {'country': 'United States', 'iso': 'US'}
"""

import os


_DB_PATH = os.path.join(os.path.dirname(__file__), "../data/GeoLite2-Country.mmdb")
_reader = None


def _get_reader():
    """Lazy-load the GeoIP2 reader so import doesn't fail if geoip2 is absent."""
    global _reader
    if _reader is None:
        try:
            import geoip2.database
            if os.path.exists(_DB_PATH):
                _reader = geoip2.database.Reader(_DB_PATH)
            else:
                print(
                    "[!] GeoLite2-Country.mmdb not found. "
                    "Place it in data/ for Geo-IP lookups. Skipping."
                )
        except ImportError:
            print("[!] geoip2 not installed. Run: pip install geoip2")
    return _reader


def lookup(ip: str) -> dict:
    """Return {'country': str, 'iso': str} for an IP address."""
    reader = _get_reader()
    if reader is None:
        return {"country": "Unknown", "iso": "XX"}
    try:
        response = reader.country(ip)
        return {
            "country": response.country.name or "Unknown",
            "iso":     response.country.iso_code or "XX",
        }
    except Exception:
        return {"country": "Unknown", "iso": "XX"}
