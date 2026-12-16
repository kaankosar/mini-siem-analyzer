# 🛡️ Mini SIEM & Security Log Analyzer

Ham sunucu güvenlik kayıtlarını (log) ayrıştıran, imza ve davranışsal korelasyon kurallarıyla siber saldırıları tespit eden, SQLite üzerinde olay yönetimi sunan Python (Flask) ve JavaScript tabanlı **Blue Team / SOC Dashboard** uygulaması.

## 🎯 Projenin Amacı ve Çözülen Problem
Güvenlik Operasyon Merkezlerinde (SOC) analistler binlerce satırlık sistem ve web sunucusu logu arasından gerçek tehditleri ayıklamak zorundadır. Bu proje, ham log verilerini normalize ederek **SSH Brute-Force**, **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)** ve **Privilege Escalation** saldırılarını otomatik olarak yakalar ve görsel bir olay müdahale (Incident Response) panelinde sunar.

## ✨ Temel Özellikler
- **Log Parsing & Normalization (`src/parser.py`):** Python `re` (Named Capture Groups) ile ham log satırlarını zaman damgası, kaynak IP, olay türü, kullanıcı ve detay bileşenlerine ayırır.
- **Hibrit Tehdit Tespit Motoru (`src/detector.py`):**
  - *İmza Tabanlı Tespit:* SQLi (`UNION SELECT`, `OR 1=1`), XSS (`<script>`, `document.cookie`) ve yetkisiz `sudo` erişim girişimlerini yakalar.
  - *Korelasyon Tabanlı Tespit:* Aynı IP adresinden kısa sürede 5 veya daha fazla başarısız giriş denemesi yapıldığında otomatik **SSH Brute-Force** alarmı üretir.
- **Kalıcı Olay Yönetimi (`src/database.py`):** Tespit edilen alarmları SQLite veritabanında saklar; analistlerin olayları önem derecesine (`Critical`, `High`) göre filtrelemesine ve inceleyip kapatmasına (`Open` → `Resolved`) olanak tanır.
- **Canlı Log Enjeksiyonu ve Görselleştirme:** Chart.js ile saldırı dağılımı grafikleri ve anlık log simülasyon alanı sunar.

## 🏗️ Proje Mimarisi
```text
mini-siem-analyzer/
├── src/
│   ├── parser.py        # Regex tabanlı log ayrıştırma motoru
│   ├── detector.py      # İmza ve korelasyon bazlı tehdit tespit motoru
│   └── database.py      # SQLite olay ve alarm yönetimi katmanı
├── sample_logs/
│   └── server_security.log  # Sentetik saldırı senaryoları içeren örnek log dosyası
├── templates/
│   └── index.html       # SOC Dashboard arayüzü
├── static/
│   ├── style.css        # Koyu temalı SOC panel tasarımı
│   └── script.js        # Fetch API ve Chart.js görselleştirme katmanı
├── app.py               # Flask REST API sunucusu
└── requirements.txt     # Proje bağımlılıkları