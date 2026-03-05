# 🛡️ SIEM Log Analyzer

> Outil d'analyse de logs système et de détection automatique d'incidents de sécurité.

**Auteure :** Ariane Sephora YEPDJIO TAGNE  
**Formation :** Master 1 Management de la Cybersécurité — ECE Paris (labellisé SecNumEdu ANSSI)

---

## 📋 Description

SIEM Log Analyzer est un outil Python qui simule le fonctionnement d'un **Security Operations Center (SOC)** en analysant des fichiers de logs système pour détecter automatiquement des comportements suspects.

L'outil génère des **alertes classifiées par sévérité** (CRITICAL / HIGH / MEDIUM / LOW) avec des recommandations de remédiation, et produit un **rapport HTML interactif**.

---

## 🎯 Incidents détectés

| Règle | Sévérité | Description |
|-------|----------|-------------|
| `BRUTE_FORCE_SSH` | HIGH | 5+ tentatives de connexion échouées depuis une même IP |
| `BRUTE_FORCE_SSH_CRITICAL` | CRITICAL | 8+ tentatives — attaque massive |
| `ROOT_LOGIN_SUCCESS` | CRITICAL | Connexion root réussie via SSH |
| `INVALID_USER_ATTEMPT` | MEDIUM | Tentative avec un utilisateur inexistant |
| `SYN_FLOOD_DETECTED` | CRITICAL | Possible attaque DoS/SYN Flood |
| `SUDO_ROOT_ESCALATION` | HIGH/LOW | Élévation de privilèges sudo vers root |

---

## 🚀 Installation et Utilisation

### Prérequis
- Python 3.10+
- Aucune dépendance externe

### Lancer l'analyse

git clone https://github.com/TON_USERNAME/siem-log-analyzer.git
cd siem-log-analyzer
python main.py logs/auth.log

---

## 📁 Structure du projet

siem-log-analyzer/
├── main.py               # Point d'entrée principal
├── src/
│   ├── analyzer.py       # Moteur de détection et règles de sécurité
│   └── reporter.py       # Générateur de rapport HTML
├── logs/
│   └── auth.log          # Fichier de logs exemple
├── reports/              # Rapports HTML générés
└── README.md

---

## 🛠️ Technologies utilisées

- **Python 3** — logique de détection, parsing regex, génération de rapports
- **HTML/CSS/JavaScript** — rapport interactif
- **Bibliothèque standard** — re, collections, dataclasses, datetime

---

## 📌 Améliorations futures

- Support des logs Windows Event Log
- Intégration AbuseIPDB pour réputation des IPs
- Export CSV des alertes
- Surveillance en temps réel
- Intégration Splunk via API

---

## 📄 Licence

MIT License