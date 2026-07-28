import os
import sys
import atexit
import json
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_file
import pandas as pd

# Add project root to sys.path
base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(base_dir)

from client.encryption import E2EEncryption
from analyzer.packet_capture import PacketSniffer
from analyzer.metadata_analyzer import MetadataAnalyzer
from analyzer.security_engine import SecurityEngine
from analyzer.pdf_generator import PDFGenerator

app = Flask(
    __name__,
    template_folder=os.path.join(base_dir, "dashboard", "templates"),
    static_folder=os.path.join(base_dir, "dashboard", "static")
)

# In-Memory Relay Message Database
messages_db = []
message_id_counter = 1

# Initialize Packet Sniffer on Port 5000
sniffer = PacketSniffer(port=5000)
sniffer.start()
atexit.register(lambda: sniffer.stop())

# Initialize Analyzer & PDF Generator
analyzer = MetadataAnalyzer()
pdf_generator = PDFGenerator()

# ----------------- ROUTE HANDLERS -----------------

@app.route("/")
def index():
    """Serves the main SOC Cyber Dashboard UI."""
    analyzer.generate_charts()
    return render_template("index.html")

@app.route("/send", methods=["POST"])
def send_message():
    """
    Relay Server Endpoint: Receives encrypted or plaintext payloads.
    Stores in memory queue and logs packet metadata to sniffer CSV.
    """
    global message_id_counter
    try:
        data = request.get_json()
        if not data:
            return jsonify({"status": "error", "message": "Invalid JSON payload"}), 400

        sender = data.get("sender", "Unknown")
        receiver = data.get("receiver", "Unknown")
        is_encrypted = "encrypted_payload" in data
        payload = data.get("encrypted_payload") if is_encrypted else data.get("message")

        if not payload:
            return jsonify({"status": "error", "message": "Missing message payload"}), 400

        record = {
            "id": message_id_counter,
            "sender": sender,
            "receiver": receiver,
            "payload": payload,
            "is_encrypted": is_encrypted,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        messages_db.append(record)
        message_id_counter += 1

        # Sniffer simulation log
        payload_len = len(json.dumps(payload))
        remote_ip = request.remote_addr or "127.0.0.1"
        sniffer.simulate_http_transaction(client_ip=remote_ip, is_send=True, payload_size=payload_len)

        return jsonify({"status": "success", "message_id": record["id"]})

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/receive", methods=["GET"])
def receive_messages():
    """
    Relay Server Endpoint: Retrieves messages for a recipient.
    Logs GET transaction metadata.
    """
    try:
        receiver = request.args.get("receiver")
        if not receiver:
            return jsonify({"status": "error", "message": "Receiver parameter required"}), 400

        matching = [m for m in messages_db if m["receiver"].lower() == receiver.lower()]
        resp_data = {"messages": matching}

        resp_len = len(json.dumps(resp_data))
        remote_ip = request.remote_addr or "127.0.0.1"
        sniffer.simulate_http_transaction(client_ip=remote_ip, is_send=False, payload_size=resp_len)

        return jsonify(resp_data)

    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/api/simulate", methods=["POST"])
def simulate_flow():
    """
    Executes a complete end-to-end simulation trace:
    1. Client Key Derivation & AES-256-GCM Encryption
    2. Relay Server Transmission & Wire Log
    3. Receiver Authentication Tag Verification & Decryption
    4. Side-Channel Length & Dynamic Security Metrics Evaluation
    """
    global message_id_counter
    try:
        data = request.get_json() or {}
        sender = data.get("sender", "Alice")
        receiver = data.get("receiver", "Bob")
        message = data.get("message", "Confidential intelligence update")
        passphrase = data.get("passphrase", "securepassword123")
        use_e2ee = data.get("use_e2ee", True)
        mode = data.get("mode", "standard_e2ee")
        active_protections = data.get("active_protections", None)

        # Stage 1: Sender Cryptographic Operation
        encrypted_payload = None
        enc_time_ms = 0
        key_preview = ""

        if use_e2ee:
            encrypted_payload = E2EEncryption.encrypt(message, passphrase)
            enc_time_ms = encrypted_payload["enc_time_ms"]
            key_preview = encrypted_payload["key_preview"]
            wire_payload = {
                "sender": sender,
                "receiver": receiver,
                "encrypted_payload": encrypted_payload
            }
        else:
            wire_payload = {
                "sender": sender,
                "receiver": receiver,
                "message": message
            }

        # Stage 2: Store in Relay DB & Log Packets
        record = {
            "id": message_id_counter,
            "sender": sender,
            "receiver": receiver,
            "payload": encrypted_payload if use_e2ee else message,
            "is_encrypted": use_e2ee,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        messages_db.append(record)
        message_id_counter += 1

        payload_bytes = len(json.dumps(wire_payload))
        sniffer.simulate_http_transaction(client_ip="127.0.0.1", is_send=True, payload_size=payload_bytes)
        sniffer.simulate_http_transaction(client_ip="127.0.0.1", is_send=False, payload_size=payload_bytes)

        # Stage 3: Receiver Cryptographic Operation
        decrypted = ""
        dec_time_ms = 0
        decryption_success = True

        if use_e2ee:
            try:
                decrypted, dec_time_ms = E2EEncryption.decrypt(encrypted_payload, passphrase)
            except Exception as err:
                decrypted = f"[Decryption Error] {str(err)}"
                decryption_success = False
        else:
            decrypted = message
            dec_time_ms = 0.05

        # Stage 4: Side-Channel Inference Calculation
        # In fully secure mode or equalized packets, size correlation is masked
        if mode == "fully_secure" or (active_protections and "packet_equalization" in active_protections):
            estimated_plaintext_len = 1024 # Standardized padded block
        else:
            estimated_plaintext_len = max(1, int(payload_bytes / 1.4) - 50) if use_e2ee else len(message)

        # Dynamic Security Engine evaluation
        security_eval = SecurityEngine.assess_security(
            encryption_enabled=use_e2ee,
            algorithm="AES-256-GCM" if use_e2ee else "Plaintext",
            mode=mode,
            active_protections=active_protections
        )

        return jsonify({
            "plaintext": message,
            "use_e2ee": use_e2ee,
            "encrypted_payload": encrypted_payload,
            "wire_payload": wire_payload,
            "decrypted": decrypted,
            "decryption_success": decryption_success,
            "enc_time_ms": enc_time_ms,
            "dec_time_ms": dec_time_ms,
            "key_preview": key_preview,
            "wire_size_bytes": payload_bytes if mode != "fully_secure" else 1024,
            "estimated_plaintext_len": estimated_plaintext_len,
            "actual_plaintext_len": len(message),
            "security": security_eval
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/dashboard-data", methods=["GET"])
def get_dashboard_data():
    """Compiles live traffic logs, analysis stats, security verdict, and packet table for UI."""
    stats = analyzer.analyze_metadata()
    analyzer.generate_charts()

    mode = request.args.get("mode", "standard_e2ee")
    raw_protections = request.args.get("active_protections", "")
    active_protections = [p.strip() for p in raw_protections.split(",") if p.strip()] if raw_protections else None

    has_messages = len(messages_db) > 0
    all_encrypted = all(m["is_encrypted"] for m in messages_db) if has_messages else True
    algorithm = "AES-256-GCM" if all_encrypted else "Plaintext"

    security_eval = SecurityEngine.assess_security(
        encryption_enabled=all_encrypted if has_messages else True,
        algorithm=algorithm,
        mode=mode,
        active_protections=active_protections,
        total_packets=stats["total_packets"]
    )

    # Read last 50 packets from CSV for real-time table display
    packets_list = []
    if os.path.exists(analyzer.csv_path) and os.path.getsize(analyzer.csv_path) > 0:
        try:
            df = pd.read_csv(analyzer.csv_path)
            packets_list = df.tail(50).iloc[::-1].to_dict(orient="records")
        except Exception as e:
            print(f"[app.py] Error reading packets for UI table: {str(e)}")

    return jsonify({
        "stats": stats,
        "security": security_eval,
        "messages": messages_db,
        "packets": packets_list,
        "sniffer_mode": sniffer.mode
    })

@app.route("/api/clear", methods=["POST"])
def clear_db():
    """Purges in-memory queue, wipes CSV log, and resets charts."""
    global messages_db
    messages_db = []
    sniffer.clear_logs()
    analyzer.generate_charts()
    return jsonify({"status": "success"})

@app.route("/api/report", methods=["GET"])
def download_report():
    """Generates ReportLab PDF audit report and sends download file."""
    stats = analyzer.analyze_metadata()
    analyzer.generate_charts()

    mode = request.args.get("mode", "standard_e2ee")
    raw_protections = request.args.get("active_protections", "")
    active_protections = [p.strip() for p in raw_protections.split(",") if p.strip()] if raw_protections else None

    has_messages = len(messages_db) > 0
    all_encrypted = all(m["is_encrypted"] for m in messages_db) if has_messages else True
    algorithm = "AES-256-GCM" if all_encrypted else "Plaintext"

    security_eval = SecurityEngine.assess_security(
        encryption_enabled=all_encrypted if has_messages else True,
        algorithm=algorithm,
        mode=mode,
        active_protections=active_protections,
        total_packets=stats["total_packets"]
    )

    pdf_path = pdf_generator.generate_report(
        csv_path=analyzer.csv_path,
        charts_dir=analyzer.charts_dir,
        stats=stats,
        security_data=security_eval
    )

    return send_file(
        pdf_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"E2EE_{mode.upper()}_Audit_Report.pdf"
    )

if __name__ == "__main__":
    print("[Server] Starting E2EE Auditor server on http://127.0.0.1:5000...")
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)
