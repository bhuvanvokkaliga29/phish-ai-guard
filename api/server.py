"""
PhishAI Guard – Python Flask API Server
=======================================
Serves the analysis engine over HTTP.
"""

from contextlib import contextmanager
import json
import sys
import os
import time
from pathlib import Path
import sqlite3
import csv
import io

# Add parent dir to path
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    from flask import Flask, request, jsonify, send_from_directory, Response
    from flask_cors import CORS
except ImportError:
    print("Installing dependencies...")
    os.system("pip install flask flask-cors --break-system-packages -q")
    from flask import Flask, request, jsonify, send_from_directory, Response
    from flask_cors import CORS

from agents.orchestrator import (
    PhishAIOrchestrator, AnalysisRequest, result_to_dict
)

app = Flask(__name__, static_folder="../static", template_folder="../templates")
CORS(app)

orchestrator = PhishAIOrchestrator()

# Initialize SQLite database
if os.environ.get("PHISHAI_DB_PATH"):
    DB_PATH = Path(os.environ["PHISHAI_DB_PATH"])
elif os.environ.get("VERCEL") == "1":
    DB_PATH = Path("/tmp/history.db")
else:
    DB_PATH = Path(__file__).parent / "history.db"
@contextmanager
def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db_connection() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS history
            (id INTEGER PRIMARY KEY AUTOINCREMENT,
             timestamp TEXT,
             score INTEGER,
             risk_level TEXT,
             attack_type TEXT,
             preview TEXT)''')
init_db()


@app.route("/")
def index():
    return send_from_directory("../", "index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    try:
        data = request.get_json(force=True, silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "error": "Request body must be a valid JSON object"}), 400

        transaction = data.get("transaction")
        if transaction is None:
            transaction = {}
        elif not isinstance(transaction, dict):
            return jsonify({"success": False, "error": "'transaction' must be an object"}), 400

        try:
            tx_amount = float(transaction.get("amount", 0) or 0)
            tx_freq = int(transaction.get("frequency", 0) or 0)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Invalid numeric values in 'transaction'"}), 400

        if tx_amount < 0 or tx_freq < 0:
            return jsonify({"success": False, "error": "'transaction' amount and frequency must be non-negative"}), 400

        headers = data.get("headers")
        if headers is None:
            headers = {}
        elif not isinstance(headers, dict):
            return jsonify({"success": False, "error": "'headers' must be an object"}), 400

        req = AnalysisRequest(
            text=str(data.get("text", "") or ""),
            url=str(data.get("url", "") or ""),
            transaction_amount=tx_amount,
            transaction_frequency=tx_freq,
            sender_email=str(data.get("sender_email", "") or ""),
            headers=headers,
            session_id=str(data.get("session_id", "") or "")
        )

        result = orchestrator.analyze(req)
        result_dict = result_to_dict(result)

        # Store in history DB
        preview = (data.get("text", "") or data.get("url", "") or "Transaction")[:60]
        with get_db_connection() as conn:
            conn.execute('''INSERT INTO history (timestamp, score, risk_level, attack_type, preview)
                            VALUES (?, ?, ?, ?, ?)''',
                         (result_dict["timestamp"], result_dict["final_score"], 
                          result_dict["risk_level"], result_dict["attack_type"], preview))

        return jsonify({"success": True, "data": result_dict})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/history", methods=["GET"])
def get_history():
    with get_db_connection() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM history ORDER BY id DESC LIMIT 5")
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify({"success": True, "data": rows})


@app.route("/api/stats", methods=["GET"])
def get_stats():
    with get_db_connection() as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT score, risk_level FROM history")
        rows = cur.fetchall()

    if not rows:
        return jsonify({"success": True, "data": {
            "total": 0, "avg_score": 0,
            "risk_distribution": {"Safe": 0, "Suspicious": 0, "High Risk": 0, "Critical": 0}
        }})

    total = len(rows)
    avg_score = sum(r["score"] for r in rows) / total
    dist = {}
    for r in rows:
        risk = r["risk_level"]
        dist[risk] = dist.get(risk, 0) + 1

    return jsonify({"success": True, "data": {
        "total": total,
        "avg_score": round(avg_score, 1),
        "risk_distribution": dist
    }})

@app.route("/api/export", methods=["GET"])
def export_history():
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT id, timestamp, score, risk_level, attack_type, preview FROM history ORDER BY id DESC")
        rows = cur.fetchall()
        
    si = io.StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Timestamp', 'Score', 'Risk Level', 'Attack Type', 'Preview'])
    cw.writerows(rows)
    
    output = si.getvalue()
    
    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=phishai_history.csv"}
    )


@app.route("/api/test-cases", methods=["GET"])
def get_test_cases():
    cases = [
        {
            "name": "Phishing Email",
            "icon": "📧",
            "description": "Classic PayPal credential harvest",
            "data": {
                "text": "URGENT: Your PayPal account has been suspended! Verify your account immediately or it will be permanently deleted. Click here to verify your password and banking details now! Limited time - act within 24 hours!",
                "url": "http://paypa1-secure-verify.xyz/login?redirect=account",
                "sender_email": "security@paypa1-accounts.xyz",
                "transaction": {"amount": 0, "frequency": 0}
            }
        },
        {
            "name": "AML Fraud Transaction",
            "icon": "💰",
            "description": "Structured financial transaction pattern",
            "data": {
                "text": "Wire transfer confirmation: Please process the attached invoice immediately.",
                "url": "",
                "sender_email": "finance@offshore-holdings.ru",
                "transaction": {"amount": 9500, "frequency": 8}
            }
        },
        {
            "name": "Malware URL",
            "icon": "🦠",
            "description": "Suspicious download link",
            "data": {
                "text": "Your computer is infected! Download our FREE antivirus software immediately to protect your data. Congratulations - you have been selected!",
                "url": "http://192.168.1.1/download/win-update-patch.exe",
                "sender_email": "",
                "transaction": {"amount": 0, "frequency": 0}
            }
        },
        {
            "name": "Legitimate Email",
            "icon": "✅",
            "description": "Normal business communication",
            "data": {
                "text": "Hi John, please find attached the Q3 report for your review. Let me know if you have any questions. Best regards, Sarah",
                "url": "https://docs.google.com/spreadsheets/d/abc123",
                "sender_email": "sarah.jones@company.com",
                "transaction": {"amount": 250, "frequency": 1}
            }
        }
    ]
    return jsonify({"success": True, "data": cases})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "agents": len(orchestrator.agents)})


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    print(f"PhishAI Guard API starting on http://localhost:{port} (debug={debug_mode})")
    app.run(debug=debug_mode, port=port, host="0.0.0.0")
