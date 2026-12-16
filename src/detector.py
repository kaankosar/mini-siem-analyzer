import re
from collections import defaultdict
from typing import List, Dict

# Saldırı imzaları (Regex kuralları)
SQLI_PATTERN = re.compile(r"(union\s+select|or\s+['\"]?1['\"]?\s*=\s*['\"]?1|drop\s+table|--\s*$)", re.IGNORECASE)
XSS_PATTERN = re.compile(r"(<script>|javascript:|onerror=|onload=|document\.cookie)", re.IGNORECASE)
PRIV_ESC_PATTERN = re.compile(r"(not in sudoers|/etc/shadow|/etc/passwd|chmod\s+777)", re.IGNORECASE)

def detect_threats(parsed_logs: List[Dict], brute_force_threshold: int = 5) -> Dict:
    alerts = []
    failed_logins_by_ip = defaultdict(list)

    # 1. Aşama: Tekil Log Satırı Analizi (İmza Tabanlı)
    for log in parsed_logs:
        ip = log["ip"]
        event = log["event"]
        detail = log["detail"]
        timestamp = log["timestamp"]
        user = log["user"]

        # Başarısız girişleri korelasyon için IP bazlı grupla
        if event == "LOGIN_FAILED":
            failed_logins_by_ip[ip].append(log)

        # SQL Injection Kontrolü
        if SQLI_PATTERN.search(detail):
            alerts.append({
                "timestamp": timestamp,
                "source_ip": ip,
                "user": user,
                "attack_type": "SQL Injection (SQLi)",
                "severity": "Critical",
                "description": f"Zararlı SQL sorgu kalıbı tespit edildi: {detail}"
            })

        # XSS Kontrolü
        if XSS_PATTERN.search(detail):
            alerts.append({
                "timestamp": timestamp,
                "source_ip": ip,
                "user": user,
                "attack_type": "Cross-Site Scripting (XSS)",
                "severity": "High",
                "description": f"Şüpheli script enjeksiyonu tespit edildi: {detail}"
            })

        # Yetki Yükseltme (Privilege Escalation) Kontrolü
        if event == "SUDO_ATTEMPT" or PRIV_ESC_PATTERN.search(detail):
            alerts.append({
                "timestamp": timestamp,
                "source_ip": ip,
                "user": user,
                "attack_type": "Privilege Escalation",
                "severity": "Critical",
                "description": f"Yetkisiz yüksek ayrıcalık/dosya erişim denemesi: {detail}"
            })

    # 2. Aşama: Korelasyon Analizi (Brute-Force Tespiti)
    for ip, attempts in failed_logins_by_ip.items():
        if len(attempts) >= brute_force_threshold:
            targeted_users = list(set(a["user"] for a in attempts))
            alerts.append({
                "timestamp": attempts[-1]["timestamp"],
                "source_ip": ip,
                "user": ", ".join(targeted_users),
                "attack_type": "SSH Brute-Force",
                "severity": "High",
                "description": f"Aynı IP'den {len(attempts)} başarısız giriş denemesi tespit edildi (Hedef kullanıcılar: {', '.join(targeted_users)})"
            })

    # İstatistikleri hesapla
    stats = {
        "total_logs": len(parsed_logs),
        "total_alerts": len(alerts),
        "critical_count": sum(1 for a in alerts if a["severity"] == "Critical"),
        "high_count": sum(1 for a in alerts if a["severity"] == "High"),
        "unique_attacker_ips": len(set(a["source_ip"] for a in alerts))
    }

    return {
        "alerts": alerts,
        "stats": stats
    }