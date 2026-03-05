import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from analyzer import parse_log_line, DetectionEngine
from reporter import generate_html_report

RESET  = "\033[0m"
BOLD   = "\033[1m"
BLUE   = "\033[94m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
PURPLE = "\033[95m"
CYAN   = "\033[96m"

SEVERITY_COLOR = {
    "CRITICAL": PURPLE,
    "HIGH":     RED,
    "MEDIUM":   YELLOW,
    "LOW":      GREEN,
}

SEVERITY_ICON = {
    "CRITICAL": "🚨",
    "HIGH":     "🔴",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

def print_banner():
    print(f"{BLUE}{BOLD}")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║          SIEM Log Analyzer  v1.0                            ║")
    print("║          Ariane Sephora YEPDJIO TAGNE                       ║")
    print("║          Master 1 Cybersecurite  ECE Paris                  ║")
    print(f"╚══════════════════════════════════════════════════════════════╝{RESET}")

def print_alert(alert):
    color = SEVERITY_COLOR.get(alert.severity, BLUE)
    icon  = SEVERITY_ICON.get(alert.severity, "?")
    print(f"\n{color}{BOLD}{'─'*60}{RESET}")
    print(f"{color}{icon}  [{alert.severity}] {alert.rule}{RESET}")
    print(f"   {BOLD}Horodatage  :{RESET} {alert.timestamp}")
    print(f"   {BOLD}Description :{RESET} {alert.description}")
    print(f"   {BOLD}IP Source   :{RESET} {alert.source_ip}")
    print(f"   {BOLD}Utilisateur :{RESET} {alert.user}")
    print(f"   {BOLD}Remediation :{RESET} {GREEN}{alert.remediation}{RESET}")

def main():
    print_banner()

    log_file = sys.argv[1] if len(sys.argv) > 1 else "logs/auth.log"

    if not os.path.exists(log_file):
        print(f"{RED}Fichier introuvable : {log_file}{RESET}")
        sys.exit(1)

    print(f"{CYAN}Analyse du fichier : {BOLD}{log_file}{RESET}")
    print(f"{CYAN}{'─'*60}{RESET}")

    events = []
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            event = parse_log_line(line)
            if event:
                events.append(event)

    print(f"✅ {len(events)} evenements parses\n")

    engine = DetectionEngine()
    engine.analyze(events)
    alerts = engine.alerts

    if not alerts:
        print(f"{GREEN}Aucune alerte detectee.{RESET}")
    else:
        print(f"{RED}{BOLD}⚠️  {len(alerts)} alerte(s) detectee(s) :{RESET}")
        for alert in alerts:
            print_alert(alert)

    print(f"\n{BLUE}{BOLD}{'═'*60}")
    print("  RESUME")
    print(f"{'═'*60}{RESET}")
    counts = {}
    for a in alerts:
        counts[a.severity] = counts.get(a.severity, 0) + 1
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        c = counts.get(sev, 0)
        if c:
            color = SEVERITY_COLOR[sev]
            icon  = SEVERITY_ICON[sev]
            print(f"  {color}{icon}  {sev:<10} : {c} alerte(s){RESET}")

    print(f"\n  Total evenements analyses : {len(events)}")
    print(f"  Total alertes generees    : {len(alerts)}")

    os.makedirs("reports", exist_ok=True)
    report_path = "reports/rapport_siem.html"
    html = generate_html_report(alerts, log_file, len(events))
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"\n{GREEN}{BOLD}Rapport HTML genere : {report_path}{RESET}")
    print(f"{BLUE}Ouvre-le dans ton navigateur pour le visualiser.{RESET}\n")

if __name__ == "__main__":
    main()