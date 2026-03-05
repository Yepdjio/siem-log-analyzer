"""
SIEM Log Analyzer — Moteur de détection
Auteur : Ariane Sephora YEPDJIO TAGNE
Description : Analyse les logs système et détecte les comportements suspects
              (brute force SSH, connexions root, utilisateurs inconnus, SYN flood)
"""

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import List, Dict


BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_CRITICAL  = 8


@dataclass
class Alert:
    timestamp:   str
    severity:    str
    rule:        str
    description: str
    source_ip:   str
    user:        str
    raw_line:    str
    remediation: str


@dataclass
class ParsedEvent:
    timestamp: str
    level:     str
    process:   str
    message:   str
    raw:       str


def parse_log_line(line: str) -> ParsedEvent | None:
    pattern = r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\w+)\s+(\S+):\s+(.*)"
    m = re.match(pattern, line.strip())
    if not m:
        return None
    return ParsedEvent(
        timestamp=m.group(1),
        level=m.group(2),
        process=m.group(3),
        message=m.group(4),
        raw=line.strip()
    )


def extract_ip(message: str) -> str:
    m = re.search(r"from ([\d.]+)", message)
    return m.group(1) if m else "unknown"


def extract_user(message: str) -> str:
    for pattern in [
        r"for (\S+) from",
        r"user (\S+) from",
    ]:
        m = re.search(pattern, message)
        if m:
            return m.group(1)
    return "unknown"


class DetectionEngine:
    def __init__(self):
        self.failed_attempts: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.alerts: List[Alert] = []

    def analyze(self, events: List[ParsedEvent]):
        for event in events:
            self._rule_brute_force(event)
            self._rule_root_login(event)
            self._rule_invalid_user(event)
            self._rule_syn_flood(event)
            self._rule_suspicious_sudo(event)

    def _rule_brute_force(self, event: ParsedEvent):
        if "Failed password" not in event.message:
            return
        ip   = extract_ip(event.message)
        user = extract_user(event.message)
        self.failed_attempts[ip][user] += 1
        count = self.failed_attempts[ip][user]

        if count == BRUTE_FORCE_THRESHOLD:
            self._add_alert(
                event, "HIGH",
                "BRUTE_FORCE_SSH",
                f"Brute force SSH détecté — {count} tentatives échouées pour '{user}' depuis {ip}",
                ip, user,
                f"Bloquer l'IP {ip} via firewall (iptables -A INPUT -s {ip} -j DROP). "
                f"Désactiver l'authentification par mot de passe SSH (PasswordAuthentication no)."
            )
        elif count == BRUTE_FORCE_CRITICAL:
            self._add_alert(
                event, "CRITICAL",
                "BRUTE_FORCE_SSH_CRITICAL",
                f"Brute force SSH massif — {count} tentatives pour '{user}' depuis {ip}",
                ip, user,
                f"ACTION IMMÉDIATE : Bloquer {ip} en entrée/sortie. "
                f"Vérifier si une connexion a réussi depuis cette IP. Activer MFA."
            )

    def _rule_root_login(self, event: ParsedEvent):
        if "Accepted password for root" not in event.message:
            return
        ip = extract_ip(event.message)
        self._add_alert(
            event, "CRITICAL",
            "ROOT_LOGIN_SUCCESS",
            f"Connexion ROOT réussie depuis {ip} — accès administrateur non autorisé",
            ip, "root",
            "Désactiver la connexion root via SSH (PermitRootLogin no). "
            "Auditer immédiatement les actions effectuées par ce compte. "
            "Vérifier si l'IP est connue."
        )

    def _rule_invalid_user(self, event: ParsedEvent):
        if "Invalid user" not in event.message:
            return
        ip   = extract_ip(event.message)
        user = extract_user(event.message)
        self._add_alert(
            event, "MEDIUM",
            "INVALID_USER_ATTEMPT",
            f"Tentative de connexion avec un utilisateur inexistant '{user}' depuis {ip}",
            ip, user,
            f"Surveiller les prochaines tentatives depuis {ip}. "
            f"Envisager un blocage temporaire si la fréquence augmente."
        )

    def _rule_syn_flood(self, event: ParsedEvent):
        if "SYN flood" not in event.message:
            return
        ip = extract_ip(event.message)
        self._add_alert(
            event, "CRITICAL",
            "SYN_FLOOD_DETECTED",
            f"Possible attaque DoS/SYN Flood détectée depuis {ip}",
            ip, "N/A",
            "Activer SYN cookies (sysctl net.ipv4.tcp_syncookies=1). "
            f"Limiter les connexions depuis {ip} via firewall. "
            "Contacter l'opérateur réseau si l'attaque persiste."
        )

    def _rule_suspicious_sudo(self, event: ParsedEvent):
        if "sudo" not in event.process or "USER=root" not in event.message:
            return
        m = re.search(r"^(\S+)\s+:", event.message)
        user = m.group(1) if m else "unknown"
        cmd  = re.search(r"COMMAND=(.+)$", event.message)
        command = cmd.group(1) if cmd else "unknown"
        severity = "HIGH" if "/bin/bash" in command else "LOW"
        self._add_alert(
            event, severity,
            "SUDO_ROOT_ESCALATION",
            f"Élévation de privilèges sudo → root par '{user}' — commande : {command}",
            "localhost", user,
            "Vérifier que cette élévation est légitime. "
            "Restreindre les commandes sudo autorisées dans /etc/sudoers."
        )

    def _add_alert(self, event, severity, rule, description, ip, user, remediation):
        self.alerts.append(Alert(
            timestamp=event.timestamp,
            severity=severity,
            rule=rule,
            description=description,
            source_ip=ip,
            user=user,
            raw_line=event.raw,
            remediation=remediation
        ))