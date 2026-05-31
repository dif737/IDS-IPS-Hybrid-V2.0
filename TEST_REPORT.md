# Rapport de tests - IDS/IPS Version 2.0

## Environnement de test

| Composant | Version | IP |
|-----------|---------|-----|
| Ubuntu (cible) | 22.04 | 192.168.146.136 |
| Kali (attaquant) | 2024.1 | 192.168.146.129 |
| Snort | 2.9.15.1 | - |
| Python | 3.10.12 | - |

## Résultats des tests

### Test 1: Scan Nmap
```bash
nmap -sS 192.168.146.136

Critère			Résultat
Détection Snort		✅
Détection IA		✅
Blocage iptables	✅
Alerte Telegram		✅
Temps de blocage	< 1s

###Test 2: Ping Flood
```bash
ping -f 192.168.146.136 -c 200

Critère			Résultat
Détection Snort		✅
Détection IA		✅
Blocage iptables	✅
Alerte Telegram		✅

Test 3: SYN Flood (hping3)
```bash
sudo hping3 -S --flood 192.168.146.136 -c 100

Critère			Résultat
Détection Snort		✅
Détection IA		✅
Blocage iptables	✅
Alerte Telegram		✅

Test 4: SSH Brute Force (hydra)
```bash
hydra -l root -p password ssh://192.168.146.136 -t 4 -f

Critère			Résultat
Détection Snort		✅
Détection IA		✅
Blocage iptables	✅
Alerte Telegram		✅

###Conclusion
✅ Tous les tests sont PASSÉS avec succès

Le système IDS/IPS Version 2.0 détecte et bloque correctement :

Les scans de ports (Nmap) ✅

Les attaques ICMP (Ping flood) ✅

Les attaques DoS (SYN flood) ✅

Les attaques par force brute (Hydra) ✅

Date des tests : 31 Mai 2026
Validé par : dif737