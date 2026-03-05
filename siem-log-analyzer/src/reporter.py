"""
Générateur de rapport HTML — SIEM Log Analyzer
Produit un rapport visuel des alertes détectées
"""

from datetime import datetime
from typing import List
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyzer import Alert


SEVERITY_STYLES = {
    "CRITICAL": {"bg": "#7B0000", "fg": "#FFFFFF"},
    "HIGH":     {"bg": "#B94A00", "fg": "#FFFFFF"},
    "MEDIUM":   {"bg": "#7A6000", "fg": "#FFFFFF"},
    "LOW":      {"bg": "#1A5C2A", "fg": "#FFFFFF"},
}

ICONS = {
    "CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"
}


def generate_html_report(alerts: List[Alert], log_file: str, total_events: int) -> str:
    now = datetime.now().strftime("%d/%m/%Y à %H:%M:%S")

    # Compter les alertes par sévérité
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        counts[a.severity] = counts.get(a.severity, 0) + 1

    # Construire les cartes d'alertes
    alert_rows = ""
    for a in alerts:
        s    = SEVERITY_STYLES.get(a.severity, SEVERITY_STYLES["LOW"])
        icon = ICONS.get(a.severity, "ℹ️")
        alert_rows += f"""
        <div class="alert-card" data-severity="{a.severity}">
            <div class="alert-header" style="background:{s['bg']}; color:{s['fg']}">
                <span class="alert-icon">{icon}</span>
                <span class="alert-severity">{a.severity}</span>
                <span class="alert-rule">{a.rule}</span>
                <span class="alert-time">{a.timestamp}</span>
            </div>
            <div class="alert-body">
                <div class="alert-desc">
                    <strong>📋 Description :</strong><br>{a.description}
                </div>
                <div class="alert-meta">
                    <span><strong>🌐 IP Source :</strong> {a.source_ip}</span>
                    <span><strong>👤 Utilisateur :</strong> {a.user}</span>
                </div>
                <div class="alert-remediation">
                    <strong>🛠 Remédiation :</strong><br>{a.remediation}
                </div>
                <div class="alert-raw">
                    <strong>📄 Log brut :</strong><br><code>{a.raw_line}</code>
                </div>
            </div>
        </div>"""

    # Construire le HTML complet
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<title>Rapport SIEM — {now}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Segoe UI', Arial, sans-serif;
    background: #0D1117;
    color: #E6EDF3;
    padding: 24px;
  }}
  .header {{
    background: linear-gradient(135deg, #1B4F8A, #0D2A4A);
    border-radius: 12px;
    padding: 28px 32px;
    margin-bottom: 24px;
    border-left: 6px solid #4A9EFF;
  }}
  .header h1 {{ font-size: 26px; color: #FFFFFF; margin-bottom: 6px; }}
  .header p  {{ color: #A0B8D0; font-size: 13px; }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 12px;
    margin-bottom: 24px;
  }}
  .stat-card {{
    background: #161B22;
    border-radius: 10px;
    padding: 16px;
    text-align: center;
    border: 1px solid #30363D;
  }}
  .stat-card .count {{ font-size: 32px; font-weight: bold; }}
  .stat-card .label {{ font-size: 12px; color: #8B949E; margin-top: 4px; }}
  .stat-card.critical .count {{ color: #FF4444; }}
  .stat-card.high     .count {{ color: #FF6B35; }}
  .stat-card.medium   .count {{ color: #FFD700; }}
  .stat-card.low      .count {{ color: #4CAF50; }}
  .stat-card.total    .count {{ color: #4A9EFF; }}
  .filters {{
    display: flex; gap: 10px; margin-bottom: 20px;
  }}
  .filter-btn {{
    padding: 6px 16px;
    border-radius: 20px;
    border: none;
    cursor: pointer;
    font-size: 13px;
    font-weight: bold;
  }}
  .filter-btn.all      {{ background: #4A9EFF; color: #fff; }}
  .filter-btn.critical {{ background: #FF4444; color: #fff; }}
  .filter-btn.high     {{ background: #FF6B35; color: #fff; }}
  .filter-btn.medium   {{ background: #FFD700; color: #000; }}
  .filter-btn.low      {{ background: #4CAF50; color: #fff; }}
  .alert-card {{
    background: #161B22;
    border: 1px solid #30363D;
    border-radius: 10px;
    margin-bottom: 16px;
    overflow: hidden;
  }}
  .alert-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    font-weight: bold;
  }}
  .alert-icon     {{ font-size: 20px; }}
  .alert-severity {{ font-size: 13px; padding: 2px 10px;
                     border-radius: 12px; background: rgba(255,255,255,0.2); }}
  .alert-rule     {{ flex: 1; font-family: monospace; font-size: 13px; }}
  .alert-time     {{ font-size: 12px; opacity: 0.85; }}
  .alert-body     {{ padding: 16px; display: grid; gap: 10px; }}
  .alert-desc     {{ background: #0D1117; border-radius: 6px;
                     padding: 10px; font-size: 14px; line-height: 1.5; }}
  .alert-meta     {{ display: flex; gap: 24px; font-size: 13px; color: #8B949E; }}
  .alert-remediation {{
    background: #0F2A1A;
    border-left: 4px solid #4CAF50;
    border-radius: 4px;
    padding: 10px;
    font-size: 13px;
    line-height: 1.6;
    color: #A8D5B5;
  }}
  .alert-raw {{
    background: #0D1117;
    border-radius: 4px;
    padding: 8px 12px;
    font-size: 12px;
    color: #8B949E;
  }}
  .alert-raw code {{ font-family: monospace; word-break: break-all; }}
  .hidden {{ display: none; }}
  .footer {{
    text-align: center;
    color: #8B949E;
    font-size: 12px;
    margin-top: 24px;
    padding-top: 16px;
    border-top: 1px solid #30363D;
  }}
</style>
</head>
<body>

<div class="header">
  <h1>🛡️ Rapport d'Analyse SIEM</h1>
  <p>📂 Fichier : <strong>{log_file}</strong> &nbsp;|&nbsp;
     📊 Événements : <strong>{total_events}</strong> &nbsp;|&nbsp;
     🕐 Généré le : <strong>{now}</strong></p>
</div>

<div class="stats">
  <div class="stat-card total">
    <div class="count">{len(alerts)}</div>
    <div class="label">Total alertes</div>
  </div>
  <div class="stat-card critical">
    <div class="count">{counts['CRITICAL']}</div>
    <div class="label">🚨 CRITICAL</div>
  </div>
  <div class="stat-card high">
    <div class="count">{counts['HIGH']}</div>
    <div class="label">🔴 HIGH</div>
  </div>
  <div class="stat-card medium">
    <div class="count">{counts['MEDIUM']}</div>
    <div class="label">🟡 MEDIUM</div>
  </div>
  <div class="stat-card low">
    <div class="count">{counts['LOW']}</div>
    <div class="label">🟢 LOW</div>
  </div>
</div>

<div class="filters">
  <button class="filter-btn all"      onclick="filterAlerts('all')">Toutes ({len(alerts)})</button>
  <button class="filter-btn critical" onclick="filterAlerts('CRITICAL')">CRITICAL ({counts['CRITICAL']})</button>
  <button class="filter-btn high"     onclick="filterAlerts('HIGH')">HIGH ({counts['HIGH']})</button>
  <button class="filter-btn medium"   onclick="filterAlerts('MEDIUM')">MEDIUM ({counts['MEDIUM']})</button>
  <button class="filter-btn low"      onclick="filterAlerts('LOW')">LOW ({counts['LOW']})</button>
</div>

{alert_rows}

<div class="footer">
  SIEM Log Analyzer — Ariane Sephora YEPDJIO TAGNE &nbsp;|&nbsp;
  Master 1 Cybersécurité, ECE Paris &nbsp;|&nbsp;
  github.com/ArianeSephora
</div>

<script>
function filterAlerts(severity) {{
  document.querySelectorAll('.alert-card').forEach(card => {{
    if (severity === 'all' || card.dataset.severity === severity) {{
      card.classList.remove('hidden');
    }} else {{
      card.classList.add('hidden');
    }}
  }});
}}
</script>
</body>
</html>"""
    return html