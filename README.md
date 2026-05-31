# 🛡️ IDS/IPS Intelligent Hybride - Version 2.0

[![Version](https://img.shields.io/badge/version-2.0-blue.svg)]()
[![Python](https://img.shields.io/badge/Python-3.10%2B-green.svg)]()
[![Snort](https://img.shields.io/badge/Snort-2.9.15.1-red.svg)]()
[![License](https://img.shields.io/badge/license-MIT-yellow.svg)]()

## 📋 Description

Système de **détection et prévention d'intrusions intelligent** combinant :

| Composant | Technologie | Rôle |
|-----------|-------------|------|
| 🔍 Signature | Snort (règles communautaires + locales) | Détection prioritaire |
| 🧠 Comportementale | IA (Arbre + Réseau de neurones) | Détection 0-day |
| ✅ Validation croisée | Snort + IA | Confirmation mutuelle |
| 🔒 Blocage | iptables | Blocage 2 minutes |
| 📊 Dashboard | Grafana + InfluxDB | Visualisation temps réel |
| 📱 Alertes | Telegram | Notifications instantanées |

## 🏗️ Architecture
Trafic Réseau
↓
┌─────────────────────────────────────┐
│ Packet Analyzer │
├─────────────────────────────────────┤
│ 🔴 SNORT (PRIORITAIRE) │
│ ↓ │
│ 🧠 IA (Comportementale) │
│ ↓ │
│ ✅ Validation croisée │
├─────────────────────────────────────┤
│ IPS Blocker (iptables) │
│ ⏱️ Durée: 2 minutes │
├─────────────────────────────────────┤
│ Dashboard Grafana │
│ 📊 Visualisation │
└─────────────────────────────────────┘



## 🚀 Installation rapide

```bash
# 1. Cloner le dépôt
git clone https://github.com/dif737/IDS-IPS-Hybrid-V2.0.git
cd IDS-IPS-Hybrid-V2.0

# 2. Installer dépendances système
sudo apt update
sudo apt install -y snort iptables influxdb2 grafana

# 3. Installer dépendances Python
pip3 install -r requirements.txt

# 4. Copier les modèles IA
cp models/*.pkl ~/

# 5. Copier les règles Snort
sudo cp snort_rules/local.rules /etc/snort/rules/

# 6. Lancer l'IDS/IPS
sudo python3 ids_ips_final.py
📊 Dashboard Grafana
Métrique	Description
Alertes/minute	Taux d'alertes
Top IPs	IPs les plus actives
Snort vs IA	Répartition des détections
Niveau de confiance	Score IA
Accès : http://localhost:3000 (admin/admin)

📁 Structure du projet

IDS-IPS-Hybrid-V2.0/
├── ids_ips_final.py          # Script principal
├── models/                   # Modèles IA
│   ├── voting_modern.pkl
│   └── scaler_modern.pkl
├── snort_rules/              # Règles Snort
│   └── local.rules
├── dashboard/                # Dashboard Grafana
│   └── grafana_dashboard.json
├── README.md                 # Documentation (ce fichier)
├── INSTALLATION.md           # Guide d'installation
├── CONFIGURATION.md          # Paramètres
├── TEST_REPORT.md            # Rapport de tests
└── requirements.txt          # Dépendances
🧪 Tests effectués
Attaque		Commande					Détection	Blocage
Scan Nmap	nmap -sS 192.168.146.136			✅ Snort	✅
Ping Flood	ping -f 192.168.146.136 -c 200			✅ Snort	✅
SYN Flood	sudo hping3 -S --flood 192.168.146.136 -c 100	✅ IA		✅
SSH Brute	hydra -l root -p pass ssh://192.168.146.136	✅ Snort	✅

⚙️ Configuration
Telegram (obligatoire pour les alertes)

TELEGRAM_TOKEN = "votre_token_ici"
CHAT_ID = "votre_chat_id_ici"

Réseau

INTERFACE = "ens33"
UBUNTU_IP = "192.168.146.136"

IPS

BLOCK_DURATION = 120  # secondes (2 minutes)
CONFIDENCE_THRESHOLD = 0.60

👤 Auteur
dif737 - Projet IDS/IPS Version 2.0

📄 License
MIT License

🔗 Liens utiles
Documentation Snort :https://www.snort.org/documents

Documentation Grafana :https://grafana.com/docs/

VirusTotal API :https://docs.virustotal.com/
