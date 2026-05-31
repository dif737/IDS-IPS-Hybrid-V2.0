# Guide d'installation - IDS/IPS Version 2.0

## Prérequis
- Ubuntu 22.04/24.04
- Python 3.10+
- Interface réseau (ens33)

## Installation complète

### 1. Mise à jour du système ( Bismillah :) )
```bash
sudo apt update && sudo apt upgrade -y

2. Installation des dépendances système
```bash
sudo apt install -y python3-pip python3-venv git
sudo apt install -y snort iptables
sudo apt install -y influxdb2 grafana

3. Installation des dépendances Python
```bash
pip3 install scapy joblib numpy requests influxdb-client python-telegram-bot scikit-learn

4. Configuration des modèles IA
```bash
mkdir -p ~/models
cp models/voting_modern.pkl ~/
cp models/scaler_modern.pkl ~/

5. Configuration des règles Snort
```bash
sudo cp snort_rules/local.rules /etc/snort/rules/
sudo snort -c /etc/snort/snort.conf -T

6. Démarrage des services
```bash
sudo systemctl start influxdb grafana-server
sudo systemctl enable influxdb grafana-server

7. Lancement de l'IDS/IPS
```bash
sudo python3 ids_ips_final.py

8. Vérification
```bash
# Vérifier Snort
sudo pgrep -f snort

# Vérifier les IPs bloquées
sudo iptables -L INPUT -n | grep DROP

# Vérifier Grafana
curl http://localhost:3000
