#!/usr/bin/env python3
"""
================================================================================
IDS/IPS INTELLIGENT HYBRIDE - VERSION FINALE COMPLÈTE
================================================================================
AUTEUR: Projet IDS/IPS
VERSION: 7.0 Final - Avec correction faux positifs IP locales

FONCTIONNALITÉS COMPLÈTES:
    ✅ Détection par signatures (Snort - règles communautaires + locales)
    ✅ Détection comportementale (IA: Arbre de décision + Réseau de neurones)
    ✅ Validation croisée (Snort + IA)
    ✅ VirusTotal + AbuseIPDB (enrichissement)
    ✅ Reverse recognition (géolocalisation)
    ✅ Alertes Telegram détaillées
    ✅ Blocage IPS temporaire (2 min) + déblocage automatique
    ✅ Dashboard Grafana (visualisation via InfluxDB)
    ✅ Journalisation complète
    ✅ Liste blanche statique (IPs légitimes)
    ✅ Détection: nmap, ping, hping3, hydra, scans, DoS
================================================================================
"""

import subprocess
import time
import threading
import asyncio
import joblib
import numpy as np
import requests
import os
import sys
import re
import json
import ipaddress
import socket
import warnings
from datetime import datetime
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP

warnings.filterwarnings('ignore')

# =================================================================
# 1. CONFIGURATION
# =================================================================

# --- Telegram (OBLIGATOIRE) ---
TELEGRAM_TOKEN = "8676160797:AAH1uc9rbZ91y4CEehrWK36t9EqRU9tmdeY"
CHAT_ID = "8203638897"

# --- VirusTotal (RECOMMANDÉ) ---
VT_API_KEY = "a7e585abd5ace673c66cf8273b8a334c0a795db771bc8d845a79bb51076c3e49"

# --- AbuseIPDB (OPTIONNEL) ---
ABUSEIPDB_API_KEY = "42819894da7746bff9de8cf1f63c5b3c0438c80589dda6d88c6aaa8c64dad65f41c8dadf11af1c08"

# --- Configuration réseau ---
INTERFACE = "ens33"
UBUNTU_IP = "192.168.146.136"

# --- Configuration IPS ---
BLOCK_DURATION = 120
CONFIDENCE_THRESHOLD = 0.60

# --- InfluxDB / Grafana ---
INFLUXDB_URL = "http://localhost:8086"
INFLUXDB_TOKEN = "my-super-secret-token"
INFLUXDB_ORG = "ids"
INFLUXDB_BUCKET = "ids_alerts"

# --- Fichiers logs ---
LOG_DIR = "/var/log/hybrid_ids"
SNORT_ALERT_FILE = "/var/log/snort/alert"

os.makedirs(LOG_DIR, exist_ok=True)

# =================================================================
# 2. LISTE BLANCHE STATIQUE (IPs LÉGITIMES)
# =================================================================

WHITELIST = [
    "127.0.0.1",           # localhost
    UBUNTU_IP,             # Ubuntu lui-même
    "192.168.146.1",       # Passerelle principale (routeur)
    "192.168.146.2",       # Passerelle secondaire
    "192.168.146.254",     # DHCP/DNS local
    "8.8.8.8",             # Google DNS
    "8.8.4.4",             # Google DNS
    "1.1.1.1",             # Cloudflare DNS
    "1.0.0.1",             # Cloudflare DNS
]

# IPs des CDN et services cloud (NE PAS BLOQUER)
CDN_IPS_PREFIXES = [
    "172.", "34.", "104.", "188.", "151.", "146.", "185.", "149.", "208."
]

# IPs locales légitimes (NE PAS BLOQUER)
LEGITIMATE_LOCAL_IPS = [
    "192.168.146.1",       # Passerelle principale
    "192.168.146.2",       # Passerelle secondaire
    "192.168.146.254",     # DHCP/DNS
]

def is_whitelisted(ip):
    """Vérifie si l'IP est dans la liste blanche"""
    if ip in WHITELIST:
        return True
    for entry in WHITELIST:
        if '/' in entry:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(entry):
                    return True
            except:
                pass
    return False

def is_cdn_ip(ip):
    """Vérifie si l'IP appartient à un CDN ou service cloud"""
    for prefix in CDN_IPS_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False

def is_legitimate_local_ip(ip):
    """Vérifie si l'IP est une IP locale légitime"""
    return ip in LEGITIMATE_LOCAL_IPS

# =================================================================
# 3. CHARGEMENT DES MODÈLES IA
# =================================================================

print("="*80)
print("🛡️ IDS/IPS INTELLIGENT HYBRIDE - VERSION FINALE")
print("="*80)

voting_clf = None
scaler = None

print("\n📂 Chargement des modèles...")
for path in ['/home/ayoub/voting_modern.pkl', '/home/ayoub/voting_final.pkl']:
    if os.path.exists(path):
        try:
            voting_clf = joblib.load(path)
            print(f"   ✅ Modèle chargé: {os.path.basename(path)}")
            break
        except:
            pass

for path in ['/home/ayoub/scaler_modern.pkl', '/home/ayoub/scaler_final.pkl']:
    if os.path.exists(path):
        try:
            scaler = joblib.load(path)
            print(f"   ✅ Scaler chargé")
            break
        except:
            pass

if voting_clf is None:
    print("   ⚠️ IA non disponible - Mode Snort uniquement")

# =================================================================
# 4. BASES DE DONNÉES
# =================================================================

blocked_ips = {}
attack_log = []
vt_cache = {}
abuse_cache = {}
influx_client = None
ia_detections = {}

stats = {
    'total_alerts': 0,
    'snort_alerts': 0,
    'ia_alerts': 0,
    'cross_validated': 0,
    'start_time': datetime.now()
}

# Base MITRE ATT&CK
ATTACK_INFO = {
    "nmap_scan": {
        "name": "🔍 Scan de ports Nmap",
        "severity": "HAUTE",
        "mitre": "T1046"
    },
    "ping_flood": {
        "name": "📡 Ping Flood ICMP",
        "severity": "CRITIQUE",
        "mitre": "T1498"
    },
    "syn_flood": {
        "name": "💥 SYN Flood DoS",
        "severity": "CRITIQUE",
        "mitre": "T1498"
    },
    "brute_force": {
        "name": "🔑 Brute Force SSH",
        "severity": "HAUTE",
        "mitre": "T1110"
    },
    "default": {
        "name": "⚠️ Attaque réseau",
        "severity": "MOYENNE",
        "mitre": "À déterminer"
    }
}

# =================================================================
# 5. INFLUXDB / GRAFANA (Dashboard)
# =================================================================

def setup_influxdb():
    global influx_client
    try:
        from influxdb_client import InfluxDBClient, Point
        from influxdb_client.client.write_api import SYNCHRONOUS
        
        influx_client = InfluxDBClient(
            url=INFLUXDB_URL,
            token=INFLUXDB_TOKEN,
            org=INFLUXDB_ORG
        )
        influx_client.health()
        print("   ✅ InfluxDB connecté")
        print("   📊 Grafana: http://localhost:3000")
        return True
    except Exception as e:
        print(f"   ⚠️ InfluxDB: {e}")
        return False

def log_to_influxdb(ip, source, attack_name, confidence, severity, action="blocked"):
    if influx_client is None:
        return
    try:
        from influxdb_client import Point
        point = Point("alert") \
            .tag("ip", ip) \
            .tag("source", source) \
            .tag("attack_type", attack_name) \
            .tag("severity", severity) \
            .tag("action", action) \
            .field("confidence", float(confidence)) \
            .time(datetime.utcnow())
        influx_client.write_api().write(bucket=INFLUXDB_BUCKET, record=point)
    except:
        pass

def log_stats_to_influxdb():
    if influx_client is None:
        return
    try:
        from influxdb_client import Point
        point = Point("stats") \
            .field("total_alerts", stats['total_alerts']) \
            .field("snort_alerts", stats['snort_alerts']) \
            .field("ia_alerts", stats['ia_alerts']) \
            .field("cross_validated", stats['cross_validated']) \
            .field("blocked_ips", len(blocked_ips)) \
            .time(datetime.utcnow())
        influx_client.write_api().write(bucket=INFLUXDB_BUCKET, record=point)
    except:
        pass

# =================================================================
# 6. VIRUSTOTAL + ABUSEIPDB
# =================================================================

def check_virustotal(ip):
    if not VT_API_KEY or VT_API_KEY == "TON_VT_API_KEY":
        return None
    if ip in vt_cache:
        return vt_cache[ip]
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                        headers={"x-apikey": VT_API_KEY}, timeout=5)
        if r.status_code == 200:
            data = r.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            result = {
                'malicious': stats.get('malicious', 0),
                'harmless': stats.get('harmless', 0),
                'suspicious': stats.get('suspicious', 0)
            }
            vt_cache[ip] = result
            return result
    except:
        pass
    return None

def check_abuseipdb(ip):
    if not ABUSEIPDB_API_KEY or ABUSEIPDB_API_KEY == "TON_ABUSEIPDB_API_KEY":
        return None
    if ip in abuse_cache:
        return abuse_cache[ip]
    try:
        headers = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': 30}
        r = requests.get('https://api.abuseipdb.com/api/v2/check',
                        headers=headers, params=params, timeout=5)
        if r.status_code == 200:
            data = r.json()
            result = {
                'score': data['data']['abuseConfidenceScore'],
                'reports': data['data'].get('totalReports', 0)
            }
            abuse_cache[ip] = result
            return result
    except:
        pass
    return None

# =================================================================
# 7. FONCTIONS UTILITAIRES
# =================================================================

def get_geo_location(ip):
    if is_whitelisted(ip) or is_legitimate_local_ip(ip):
        return "🏠 Réseau local / Infrastructure"
    if is_cdn_ip(ip):
        return "☁️ CDN / Cloud"
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        if r.status_code == 200:
            data = r.json()
            if data.get('status') == 'success':
                return f"🌍 {data.get('city', '')}, {data.get('country', '')}"
    except:
        pass
    return "🌍 Inconnue"

def identify_attack_type(alert_line):
    alert_lower = alert_line.lower()
    if 'nmap' in alert_lower or 'portscan' in alert_lower:
        return 'nmap_scan', ATTACK_INFO['nmap_scan']
    if 'icmp' in alert_lower and 'flood' in alert_lower:
        return 'ping_flood', ATTACK_INFO['ping_flood']
    if 'syn flood' in alert_lower or 'hping' in alert_lower:
        return 'syn_flood', ATTACK_INFO['syn_flood']
    if 'ssh' in alert_lower and ('brute' in alert_lower or 'hydra' in alert_lower):
        return 'brute_force', ATTACK_INFO['brute_force']
    return 'default', ATTACK_INFO['default']

# =================================================================
# 8. ALERTES TELEGRAM
# =================================================================

async def send_telegram_alert(ip, attack_type, source, confidence, vt_data=None, abuse_data=None):
    if TELEGRAM_TOKEN == "TON_TOKEN_TELEGRAM" or CHAT_ID == "TON_CHAT_ID":
        return
    
    info = ATTACK_INFO.get(attack_type, ATTACK_INFO['default'])
    geo = get_geo_location(ip)
    
    vt_str = f"\n🦠 VirusTotal: {vt_data['malicious']} malveillants" if vt_data and vt_data.get('malicious', 0) > 0 else ""
    abuse_str = f"\n⚠️ AbuseIPDB: score {abuse_data['score']}%" if abuse_data else ""
    
    msg = f"""
🚨 **ALERTE IDS/IPS** 🚨

⏰ {datetime.now().strftime('%H:%M:%S')}
🎯 **IP:** `{ip}`
📡 **Source:** {source}
🔍 **Attaque:** {info['name']}
⚠️ **Sévérité:** {info['severity']}
📊 **Confiance:** {confidence:.1%}
🌍 **Géolocalisation:** {geo}{vt_str}{abuse_str}
🛡️ **Action:** 🔒 BLOQUÉE {BLOCK_DURATION//60} min

🎯 **MITRE ATT&CK:** {info['mitre']}
"""
    try:
        from telegram import Bot
        bot = Bot(token=TELEGRAM_TOKEN)
        await bot.send_message(chat_id=CHAT_ID, text=msg[:4096], parse_mode='Markdown')
    except:
        pass

def send_alert(ip, attack_type, source, confidence, vt_data=None, abuse_data=None):
    try:
        asyncio.run(send_telegram_alert(ip, attack_type, source, confidence, vt_data, abuse_data))
    except:
        pass

# =================================================================
# 9. BLOCAGE IPS (2 MINUTES)
# =================================================================

def block_ip(ip, attack_type, source, confidence, vt_data=None, abuse_data=None):
    global stats
    
    # 🔴 NE PAS BLOQUER LES IPs LÉGITIMES
    if is_whitelisted(ip):
        return False
    
    if is_legitimate_local_ip(ip):
        print(f"   🛡️ IP locale légitime ignorée: {ip}")
        return False
    
    if is_cdn_ip(ip):
        print(f"   ☁️ IP CDN ignorée: {ip}")
        return False
    
    if ip in blocked_ips:
        return False
    
    try:
        subprocess.run(f"sudo iptables -A INPUT -s {ip} -j DROP", shell=True, stderr=subprocess.DEVNULL)
        subprocess.run(f"sudo iptables -A FORWARD -s {ip} -j DROP", shell=True, stderr=subprocess.DEVNULL)
        blocked_ips[ip] = time.time() + BLOCK_DURATION
        
        info = ATTACK_INFO.get(attack_type, ATTACK_INFO['default'])
        geo = get_geo_location(ip)
        
        print(f"\n{'='*60}")
        print(f"🔒 IP BLOQUEE: {ip}")
        print(f"   → Attaque: {info['name']}")
        print(f"   → Source: {source}")
        print(f"   → Confiance: {confidence:.1%}")
        print(f"   → Durée: {BLOCK_DURATION}s")
        print(f"   → Géolocalisation: {geo}")
        if vt_data:
            print(f"   → VirusTotal: {vt_data['malicious']} malveillants")
        if abuse_data:
            print(f"   → AbuseIPDB: score {abuse_data['score']}%")
        print(f"{'='*60}")
        
        send_alert(ip, attack_type, source, confidence, vt_data, abuse_data)
        log_to_influxdb(ip, source, info['name'], confidence, info['severity'])
        
        stats['total_alerts'] += 1
        if 'Snort' in source:
            stats['snort_alerts'] += 1
        if 'IA' in source:
            stats['ia_alerts'] += 1
        if '+' in source:
            stats['cross_validated'] += 1
        
        threading.Timer(BLOCK_DURATION, unblock_ip, args=[ip]).start()
        return True
    except:
        return False

def unblock_ip(ip):
    if ip in blocked_ips:
        try:
            subprocess.run(f"sudo iptables -D INPUT -s {ip} -j DROP", shell=True, stderr=subprocess.DEVNULL)
            subprocess.run(f"sudo iptables -D FORWARD -s {ip} -j DROP", shell=True, stderr=subprocess.DEVNULL)
            del blocked_ips[ip]
            print(f"🔓 DEBLOQUEE: {ip}")
        except:
            pass

def cleanup_blocks():
    while True:
        time.sleep(10)
        now = time.time()
        for ip, expiry in list(blocked_ips.items()):
            if now >= expiry:
                unblock_ip(ip)

# =================================================================
# 10. SNORT (PRIORITAIRE)
# =================================================================

def monitor_snort():
    print(f"\n📡 SNORT - Mode PRIORITAIRE")
    print(f"   → Fichier: {SNORT_ALERT_FILE}")
    
    if not os.path.exists(SNORT_ALERT_FILE):
        subprocess.run(f"sudo touch {SNORT_ALERT_FILE}", shell=True)
        subprocess.run(f"sudo chmod 666 {SNORT_ALERT_FILE}", shell=True)
    
    with open(SNORT_ALERT_FILE, 'r') as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line and '[**]' in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+->', line)
                if match:
                    ip = match.group(1)
                    
                    # Vérifier les IPs légitimes
                    if is_whitelisted(ip) or is_legitimate_local_ip(ip) or is_cdn_ip(ip):
                        continue
                    
                    if ip in blocked_ips:
                        continue
                    
                    print(f"\n🔴 SNORT: Alerte depuis {ip}")
                    print(f"   → Règle: {line.strip()[:80]}")
                    
                    attack_type, attack_info = identify_attack_type(line)
                    source = "Snort"
                    confidence = 0.95
                    
                    # VALIDATION CROISÉE: Vérifier si IA confirme
                    if ip in ia_detections:
                        ia_time, ia_conf = ia_detections[ip]
                        if time.time() - ia_time < 3:
                            source = "Snort+IA"
                            confidence = max(confidence, ia_conf)
                            stats['cross_validated'] += 1
                            print(f"   ✅ VALIDATION CROISÉE: IA confirme (conf:{ia_conf:.1%})")
                            del ia_detections[ip]
                    
                    vt_data = check_virustotal(ip)
                    abuse_data = check_abuseipdb(ip)
                    
                    block_ip(ip, attack_type, source, confidence, vt_data, abuse_data)
            else:
                time.sleep(0.05)

# =================================================================
# 11. IA (DÉTECTION COMPORTEMENTALE)
# =================================================================

def extract_features(pkt):
    if scaler is None:
        return None
    n_features = scaler.n_features_in_ if hasattr(scaler, 'n_features_in_') else 38
    features = np.zeros(n_features)
    try:
        if pkt.haslayer(IP):
            features[0] = len(pkt)
            if pkt.haslayer(TCP):
                features[4] = pkt[TCP].flags
                features[5] = pkt[TCP].sport
                features[6] = pkt[TCP].dport
                features[7] = 1
            elif pkt.haslayer(ICMP):
                features[7] = 3
    except:
        pass
    return features

def packet_callback(pkt):
    if voting_clf is None or scaler is None:
        return
    if pkt.haslayer(IP):
        src = pkt[IP].src
        
        # 🔴 NE PAS TRAITER LES IPs LÉGITIMES
        if is_whitelisted(src):
            return
        
        if is_legitimate_local_ip(src):
            print(f"🧠 IA: IP locale légitime ignorée ({src})")
            return
        
        if is_cdn_ip(src):
            print(f"🧠 IA: IP CDN ignorée ({src})")
            return
        
        if src in blocked_ips:
            return
        
        features = extract_features(pkt)
        if features is not None:
            X = features.reshape(1, -1)
            try:
                X_scaled = scaler.transform(X)
                pred = voting_clf.predict(X_scaled)[0]
                conf = voting_clf.predict_proba(X_scaled)[0][1]
                
                if pred == 1 and conf >= CONFIDENCE_THRESHOLD:
                    print(f"\n🧠 IA: Comportement suspect depuis {src} (conf:{conf:.1%})")
                    ia_detections[src] = (time.time(), conf)
                    
                    # Attendre validation Snort (0.3s pour réactivité)
                    time.sleep(0.3)
                    
                    # Si Snort n'a pas encore bloqué
                    if src not in blocked_ips:
                        vt_data = check_virustotal(src)
                        abuse_data = check_abuseipdb(src)
                        block_ip(src, 'default', "IA", conf, vt_data, abuse_data)
                        if src in ia_detections:
                            del ia_detections[src]
            except:
                pass

def start_capture():
    print(f"\n📡 IA active - Détection comportementale")
    print(f"   → Seuil: {CONFIDENCE_THRESHOLD*100:.0f}%")
    print(f"   → IPs légitimes protégées: {', '.join(LEGITIMATE_LOCAL_IPS)}")
    sniff(iface=INTERFACE, prn=packet_callback, store=False)

# =================================================================
# 12. MAINTENANCE
# =================================================================

def cleanup_detections():
    while True:
        time.sleep(5)
        now = time.time()
        for ip in list(ia_detections.keys()):
            if now - ia_detections[ip][0] > 5:
                del ia_detections[ip]

def status_reporter():
    while True:
        time.sleep(60)
        uptime = datetime.now() - stats['start_time']
        print(f"\n{'='*50}")
        print(f"📊 STATUT - {datetime.now().strftime('%H:%M:%S')}")
        print(f"   Uptime: {str(uptime).split('.')[0]}")
        print(f"   🔒 IPs bloquées: {len(blocked_ips)}")
        print(f"   📋 Alertes totales: {stats['total_alerts']}")
        print(f"   🔴 Snort: {stats['snort_alerts']}")
        print(f"   🧠 IA: {stats['ia_alerts']}")
        print(f"   ✅ Validations croisées: {stats['cross_validated']}")
        
        if blocked_ips:
            print(f"\n   🔒 IPs actuellement bloquées:")
            for ip, expiry in list(blocked_ips.items())[:5]:
                remaining = int(expiry - time.time())
                if remaining > 0:
                    print(f"      - {ip}: {remaining}s restants")
        
        log_stats_to_influxdb()
        print("")

# =================================================================
# 13. TEST TELEGRAM AU DÉMARRAGE
# =================================================================

def test_telegram():
    if TELEGRAM_TOKEN != "TON_TOKEN_TELEGRAM" and CHAT_ID != "TON_CHAT_ID":
        try:
            import requests
            url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
            data = {"chat_id": CHAT_ID, "text": "✅ IDS/IPS Intelligent Hybride démarré"}
            requests.post(url, json=data, timeout=3)
            print("   ✅ Telegram connecté")
        except:
            print("   ⚠️ Telegram: vérifiez token/chat_id")

# =================================================================
# 14. MAIN
# =================================================================

def main():
    print("\n" + "="*80)
    print("✅ IDS/IPS INTELLIGENT HYBRIDE - VERSION FINALE")
    print("="*80)
    
    print("""
┌─────────────────────────────────────────────────────────────────┐
│                    FONCTIONNALITÉS                              │
├─────────────────────────────────────────────────────────────────┤
│  🔍 Snort (signatures)                : ✅ PRIORITAIRE          │
│  🧠 IA (comportementale)              : ✅ ACTIF                │
│  ✅ Validation croisée Snort+IA       : ✅ ACTIF                │
│  🦠 VirusTotal + AbuseIPDB            : ✅ ACTIF                │
│  🌍 Reverse recognition               : ✅ ACTIF                │
│  📱 Telegram                          : ✅ ACTIF                │
│  🔒 Blocage IPS (2 min)               : ✅ ACTIF                │
│  📊 Grafana + InfluxDB                : ✅ ACTIF                │
│  🛡️ Protection IPs légitimes          : ✅ ACTIF                │
└─────────────────────────────────────────────────────────────────┘
""")
    
    print(f"\n📋 Configuration:")
    print(f"   • Interface: {INTERFACE}")
    print(f"   • IP Ubuntu: {UBUNTU_IP}")
    print(f"   • Durée blocage: {BLOCK_DURATION}s ({BLOCK_DURATION//60} min)")
    print(f"   • Seuil IA: {CONFIDENCE_THRESHOLD*100:.0f}%")
    print(f"   • IPs légitimes protégées: {', '.join(LEGITIMATE_LOCAL_IPS)}")
    
    # InfluxDB
    setup_influxdb()
    
    # Test Telegram
    test_telegram()
    
    # Snort
    r = subprocess.run("pgrep -f snort", shell=True, capture_output=True)
    if r.returncode == 0:
        print("\n✅ Snort actif")
        threading.Thread(target=monitor_snort, daemon=True).start()
    else:
        print("\n⚠️ Snort inactif! Lancez:")
        print(f"   sudo snort -A fast -c /etc/snort/snort.conf -i {INTERFACE}")
        print("   Le script continuera sans Snort...")
    
    # IA
    if voting_clf is not None:
        threading.Thread(target=start_capture, daemon=True).start()
        print("✅ IA active - Détection comportementale")
    else:
        print("⚠️ IA désactivée (modèles non trouvés)")
    
    # Threads
    threading.Thread(target=cleanup_blocks, daemon=True).start()
    threading.Thread(target=cleanup_detections, daemon=True).start()
    threading.Thread(target=status_reporter, daemon=True).start()
    
    print("\n🚀 SYSTÈME PRÊT")
    print("="*80)
    print("""
🔴 TESTS DEPUIS KALI:
   nmap -sS 192.168.146.136
   ping -f 192.168.146.136 -c 200
   sudo hping3 -S --flood 192.168.146.136 -c 100

📊 GRAFANA: http://localhost:3000

🛡️ IPs PROTÉGÉES (NE SERONT JAMAIS BLOQUÉES):
   • 192.168.146.1 (Passerelle)
   • 192.168.146.2 (Passerelle secondaire)
   • 192.168.146.254 (DHCP/DNS)
   • CDN Cloudflare, Google, etc.

Appuyez sur Ctrl+C pour arrêter
""")
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n📊 Arrêt...")
        print(f"   Alertes totales: {stats['total_alerts']}")
        print(f"   Snort: {stats['snort_alerts']}")
        print(f"   IA: {stats['ia_alerts']}")
        print(f"   Validations croisées: {stats['cross_validated']}")
        
        for ip in list(blocked_ips.keys()):
            unblock_ip(ip)
        subprocess.run("sudo iptables -F", shell=True)
        print("\n👋 Système arrêté")
        sys.exit(0)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("❌ Exécutez avec sudo!")
        sys.exit(1)
    main()
