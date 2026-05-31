# Configuration - IDS/IPS Version 2.0

## Variables à modifier dans ids_ips_final.py

### Telegram (OBLIGATOIRE)
```python
#  bot déjà créé avec @BotFather sur Telegram
TELEGRAM_TOKEN = "8676160797:AAH1uc9rbZ91y4CEehrWK36t9EqRU9tmdeY" token de ips_ids_notif bot 
CHAT_ID = "123456789"  # Obtenir avec @userinfobot et a remplacer dans code ids_ips_final.py

Configuration réseau
```python
INTERFACE = "ens33"  # Votre interface (ifconfig)
UBUNTU_IP = "192.168.146.136"  # IP de votre machine

Paramètres IPS
```python
BLOCK_DURATION = 120  # Durée de blocage (secondes)
CONFIDENCE_THRESHOLD = 0.60  # Seuil de confiance IA (60%)

API externes (enrichissement du validation croisee)
```python
VT_API_KEY = "a7e585abd5ace673c66cf8273b8a334c0a795db771bc8d845a79bb51076c3e49"
ABUSEIPDB_API_KEY = "42819894da7746bff9de8cf1f63c5b3c0438c80589dda6d88c6aaa8c64dad65f41c8dadf11af1c08"

InfluxDB / Grafana
```python
INFLUXDB_URL = "http://localhost:8086"
INFLUXDB_TOKEN = "my-super-secret-token"
INFLUXDB_ORG = "ids"
INFLUXDB_BUCKET = "ids_alerts"
