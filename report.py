"""
Incident Report Generator
Auto-generates a PDF summary from the alert log using ReportLab.

Usage:
    python3 -m src.report
    python3 -m src.report --db reports/alerts.db --out reports/my_report.pdf
"""

import sqlite3
import argparse
import os
from datetime import datetime


def generate_report(db_path: str = "reports/alerts.db", output_path: str = None) -> str:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Table, TableStyle,
            Paragraph, Spacer, HRFlowable
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
    except ImportError:
        print("[!] reportlab not installed. Run: pip install reportlab")
        return ""

    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = f"reports/incident_{ts}.pdf"

    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    # Fetch data
    conn = sqlite3.connect(db_path)
    alerts = conn.execute(
        "SELECT timestamp, attack_type, src_ip, severity, detail FROM alerts ORDER BY id DESC"
    ).fetchall()
    by_type = conn.execute(
        "SELECT attack_type, COUNT(*) FROM alerts GROUP BY attack_type"
    ).fetchall()
    conn.close()

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    elements = []

    # Title
    title_style = ParagraphStyle("title", parent=styles["Title"],
                                 fontSize=20, spaceAfter=6)
    elements.append(Paragraph("NetGuard — Incident Report", title_style))
    elements.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | "
        f"Total Alerts: {len(alerts)}",
        styles["Normal"]
    ))
    elements.append(Spacer(1, 12))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#1a1a2e")))
    elements.append(Spacer(1, 12))

    # Summary table
    if by_type:
        elements.append(Paragraph("Alert Summary by Type", styles["Heading2"]))
        elements.append(Spacer(1, 8))
        summary_data = [["Attack Type", "Count"]] + [[r[0], str(r[1])] for r in by_type]
        summary_table = Table(summary_data, colWidths=[10*cm, 3*cm])
        summary_table.setStyle(TableStyle([
            ("BACKGROUND",  (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",   (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",    (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f0f4f8")]),
            ("GRID",        (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN",       (1, 0), (1, -1),  "CENTER"),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 18))

    # Full alert log
    if alerts:
        elements.append(Paragraph("Full Alert Log", styles["Heading2"]))
        elements.append(Spacer(1, 8))
        data = [["Timestamp", "Attack", "Source IP", "Severity", "Detail"]]
        for row in alerts:
            data.append(list(row))

        col_widths = [3.8*cm, 2.8*cm, 2.8*cm, 2*cm, 5.5*cm]
        table = Table(data, colWidths=col_widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND",  (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
            ("TEXTCOLOR",   (0, 0), (-1, 0),  colors.white),
            ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",    (0, 0), (-1, -1), 7.5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f5f8fa")]),
            ("GRID",        (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
            ("VALIGN",      (0, 0), (-1, -1), "TOP"),
            ("WORDWRAP",    (4, 1), (4, -1),  True),
        ]))
        elements.append(table)

    doc.build(elements)
    print(f"[*] Report saved: {output_path}")
    return output_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate NetGuard PDF report")
    parser.add_argument("--db",  default="reports/alerts.db", help="SQLite database path")
    parser.add_argument("--out", default=None, help="Output PDF path")
    args = parser.parse_args()
    generate_report(db_path=args.db, output_path=args.out)
