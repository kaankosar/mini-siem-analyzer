from flask import Flask, render_template, request, jsonify
from src.parser import parse_log_file, parse_log_content
from src.detector import detect_threats
from src.database import init_db, save_alerts, get_all_alerts, resolve_alert

app = Flask(__name__)

# Uygulama başlarken veritabanını hazırla ve örnek logları yükle
init_db()
if not get_all_alerts():
    initial_logs = parse_log_file("sample_logs/server_security.log")
    initial_result = detect_threats(initial_logs)
    save_alerts(initial_result["alerts"], clear_existing=True)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/alerts", methods=["GET"])
def api_get_alerts():
    alerts = get_all_alerts()
    stats = {
        "total_alerts": len(alerts),
        "open_alerts": sum(1 for a in alerts if a["status"] == "Open"),
        "critical_count": sum(1 for a in alerts if a["severity"] == "Critical"),
        "high_count": sum(1 for a in alerts if a["severity"] == "High"),
        "unique_ips": len(set(a["source_ip"] for a in alerts))
    }
    return jsonify({"alerts": alerts, "stats": stats})

@app.route("/api/analyze-raw", methods=["POST"])
def api_analyze_raw():
    data = request.get_json()
    raw_logs = data.get("logs", "")
    parsed = parse_log_content(raw_logs)
    result = detect_threats(parsed)
    if result["alerts"]:
        save_alerts(result["alerts"], clear_existing=False)
    return jsonify({
        "parsed_count": len(parsed),
        "new_alerts_count": len(result["alerts"])
    })

@app.route("/api/reset-sample", methods=["POST"])
def api_reset_sample():
    logs = parse_log_file("sample_logs/server_security.log")
    result = detect_threats(logs)
    save_alerts(result["alerts"], clear_existing=True)
    return jsonify({"status": "reset_ok"})

@app.route("/api/resolve/<int:alert_id>", methods=["POST"])
def api_resolve_alert(alert_id):
    resolve_alert(alert_id)
    return jsonify({"status": "resolved", "id": alert_id})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)