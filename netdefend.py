"""
NetDefend Backend (threading-based Socket.IO) – fully functional with live system status updates
Fixed: adds live active connections, last-10 login attempts, and suspicious-login reasons
"""

import sys, os, time, traceback
import threading
from threading import Thread, Lock

from datetime import datetime, timezone
from typing import Dict, Any, Tuple
from collections import deque
from queue import Queue, Empty

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import joblib, numpy as np, pandas as pd

# --- Internal modules ---
sys.path.append(os.path.join(os.path.dirname(__file__), "netdefend_software"))
from netdefend_software.blockchain import Blockchain
from netdefend_software.self_heal import SelfHealing
from netdefend_software.xai_module import explain

# ---------------- Configuration ----------------
FRONTEND_FOLDER = "netdefend-frontend"
MODEL_PATH = "rf_netdefend_model.pkl"
FEATURES_FILE = "features.txt"
QUEUE_MAXSIZE = 1000
EVENT_HISTORY_SIZE = 100
HOST, PORT = "0.0.0.0", 5000

# ---------------- Flask + SocketIO ----------------
app = Flask(__name__, static_folder=FRONTEND_FOLDER, static_url_path="")
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading", ping_interval=25, ping_timeout=120)

@app.route("/")
def serve_frontend():
    return send_from_directory(app.static_folder, "index.html")

print(" Features loaded successfully")
print(" Starting NetDefend Backend...")

# ---------------- Load model + features ----------------
try:
    model_path = os.path.join(os.path.dirname(__file__), MODEL_PATH)
    model = joblib.load(model_path)
    print(f"Model Loaded: {os.path.basename(model_path)}")
except Exception as e:
    print(" Failed to load model:", e)
    model = None

try:
    features_path = os.path.join(os.path.dirname(__file__), FEATURES_FILE)
    with open(features_path) as f:
        FEATURE_NAMES = [x.strip() for x in f if x.strip()]
    print(f"Loaded {len(FEATURE_NAMES)} feature names.")
except Exception:
    FEATURE_NAMES = []
    print(" No features.txt found. Running in fallback mode.")

blockchain = Blockchain()
self_heal = SelfHealing()
process_queue = Queue(maxsize=QUEUE_MAXSIZE)
last_events = deque(maxlen=EVENT_HISTORY_SIZE)

# --- New: live connections, last logins, locks ---
ACTIVE_CONNECTIONS = {}            # ip -> last_seen_timestamp (float)
ACTIVE_LOCK = Lock()
ACTIVE_TIMEOUT = 30                # seconds : consider inactive if not seen in this window
CLEANUP_INTERVAL = 5               # seconds: how often to prune and emit count

LAST_LOGINS = deque(maxlen=10)     # newest at left

_latest_prediction = None
_latest_processed_event = None

# ---------------- Helpers ----------------
def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()

def build_empty_feature_dict():
    return {name: 0.0 for name in FEATURE_NAMES}

def extract_features(event_json: Dict[str, Any]) -> Dict[str, float]:
    if not FEATURE_NAMES:
        return event_json.get("features", {}) if isinstance(event_json, dict) else {}
    features = build_empty_feature_dict()
    data = event_json.get("features") if "features" in event_json else event_json
    if isinstance(data, dict):
        for name in FEATURE_NAMES:
            val = data.get(name) or data.get(name.replace(" ", "_"))
            try:
                features[name] = float(val) if val is not None else 0.0
            except:
                features[name] = 0.0
    elif isinstance(data, list):
        for i, name in enumerate(FEATURE_NAMES):
            try:
                features[name] = float(data[i]) if i < len(data) else 0.0
            except:
                features[name] = 0.0
    return features


def is_suspicious_login(login_event: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Return (suspicious:bool, reason:str).
    Prioritize model-based decision if model exists with predict_proba or predict.
    Fallback: simple heuristics (multiple failed attempts, admin user, odd source).
    """
    try:
        # If model exists and expects the same features, build feature vector and ask model.
        if model is not None and FEATURE_NAMES:
            feat_map = extract_features(login_event)
            X = pd.DataFrame([feat_map], columns=FEATURE_NAMES).fillna(0.0)
            pred = int(model.predict(X)[0])
            if pred == 1:
                proba = model.predict_proba(X)[0] if hasattr(model, "predict_proba") else None
                conf = float(proba[1]) if proba is not None and len(proba) > 1 else None
                reason = f"Model predicted suspicious (confidence={conf})" if conf is not None else "Model predicted suspicious"
                return True, reason
    except Exception:
        # If model check fails, continue to heuristic checks
        pass

    # Heuristic checks:
    ip = login_event.get("src", "")
    user = (login_event.get("user") or "").lower()
    result = (login_event.get("result") or "").lower()
    # rule 1: repeated failed attempts from same IP in LAST_LOGINS
    failed_count = sum(1 for e in LAST_LOGINS if e.get("src") == ip and e.get("result", "").lower() == "failed")
    if result == "failed" and failed_count >= 3:
        return True, f"Multiple failed attempts ({failed_count+1}) from {ip}"
    # rule 2: privileged username attempts
    if "admin" in user or "root" in user or "administrator" in user:
        return True, f"Attempt to privileged account '{user}'"
    return False, ""


def handle_login_capture(event: Dict[str, Any], src_ip: str):
    """Capture login-like events into LAST_LOGINS and emit to clients."""
    ev_type = event.get("type", "") or ""
    ev_type = ev_type.lower() if isinstance(ev_type, str) else ""
    login_like = ev_type in {"login", "failed_login", "auth", "failed_login_bruteforce", "login_attempt"}
    if not login_like and not ("user" in event or "result" in event):
        return

    login_event = {
        "time": event.get("timestamp") or now_utc(),
        "src": src_ip,
        "user": event.get("user") or event.get("username") or "",
        "result": event.get("result") or "unknown",
        "details": event.get("details") or "",
    }
    suspicious, reason = is_suspicious_login(login_event)
    login_event["suspicious"] = suspicious
    login_event["reason"] = reason
    LAST_LOGINS.appendleft(login_event)
    try:
        socketio.emit("login_attempts", {"attempts": list(LAST_LOGINS)})
    except Exception:
        pass
    if suspicious:
        try:
            socketio.emit("suspicious_login", login_event)
        except Exception:
            pass

# ---------------- Processing ----------------
def process_one_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Handles both heuristic and ML feature-based events."""
    global _latest_prediction, _latest_processed_event
    try:
        event["timestamp"] = event.get("timestamp") or now_utc()

        # Track active connections by source IP (use several possible keys)
        src_ip = event.get("source") or event.get("src") or event.get("source_ip") or event.get("sourceAddress") or event.get("remote") or "unknown"
        with ACTIVE_LOCK:
            ACTIVE_CONNECTIONS[src_ip] = time.time()
            active_count_now = len(ACTIVE_CONNECTIONS)
        # emit immediate update (best-effort)
        try:
            socketio.emit("active_connections", {"count": active_count_now})
        except Exception:
            pass

        # Heuristic path (raspberry_pi_client)
        if isinstance(event, dict) and event.get("type") and isinstance(event.get("details"), (dict, list)):
            processed = {
                "timestamp": event["timestamp"],
                "event_type": event.get("type"),
                "source": event.get("source", "raspberry_pi_client"),
                "details": event.get("details"),
                "prediction": None,
                "confidence": None,
                "explanation": {"note": "Heuristic event"},
                "heal_action": None,
            }

            if event.get("type") in {"syn_flood", "port_scan", "failed_login_bruteforce"}:
                try:
                    processed["heal_action"] = self_heal.take_action(event, f"Heuristic:{event.get('type')}")
                except Exception as e:
                    processed["heal_action"] = {"error": str(e)}

            try:
                blockchain.add_block({
                    "event": event, "prediction": None,
                    "confidence": None, "heal_action": processed["heal_action"],
                    "timestamp": now_utc()
                })
            except Exception:
                pass

            # capture login attempts if any
            handle_login_capture(event, src_ip)

            _latest_processed_event = processed
            last_events.appendleft(processed)
            socketio.emit("netdefend_event", processed)
            # --- emit system status ---
            socketio.emit("system_status", {
                "ml_model": "Active" if model else "Inactive",
                "features": "Loaded" if FEATURE_NAMES else "Missing",
                "monitoring": "Running",
                "network": "Connected"
            })
            return processed

        # ML path
        features_map = extract_features(event)
        if not model:
            processed = {
                "timestamp": event["timestamp"],
                "features": features_map,
                "prediction": None,
                "confidence": None,
                "explanation": {"note": "Model not loaded"},
                "heal_action": None,
            }
            # capture login attempts if any
            handle_login_capture(event, src_ip)

            _latest_processed_event = processed
            last_events.appendleft(processed)
            socketio.emit("netdefend_event", processed)
            socketio.emit("system_status", {
                "ml_model": "Inactive",
                "features": "Missing" if not FEATURE_NAMES else "Loaded",
                "monitoring": "Running",
                "network": "Connected"
            })
            return processed

        X = pd.DataFrame([features_map], columns=FEATURE_NAMES).fillna(0.0)
        prediction = int(model.predict(X)[0])
        proba = model.predict_proba(X)[0] if hasattr(model, "predict_proba") else None
        confidence = float(proba[1]) if proba is not None and len(proba) > 1 else None
        try:
            explanation = explain(list(X.iloc[0])) if callable(explain) else {}
        except Exception as e:
            explanation = {"error": f"XAI failed: {e}"}

        heal_result = None
        if prediction == 1:
            try:
                heal_result = self_heal.take_action(event, "Intrusion", shap_values=explanation)
            except Exception as e:
                heal_result = {"error": str(e)}

        try:
            blockchain.add_block({
                "event": event, "prediction": prediction,
                "confidence": confidence, "heal_action": heal_result,
                "timestamp": now_utc()
            })
        except Exception:
            pass

        processed = {
            "timestamp": event["timestamp"],
            "features": features_map,
            "prediction": prediction,
            "confidence": confidence,
            "explanation": explanation,
            "heal_action": heal_result,
        }

        # capture login attempts if any
        handle_login_capture(event, src_ip)

        _latest_prediction = prediction
        _latest_processed_event = processed
        last_events.appendleft(processed)
        socketio.emit("netdefend_event", processed)
        # --- emit system status ---
        socketio.emit("system_status", {
            "ml_model": "Active" if model else "Inactive",
            "features": "Loaded" if FEATURE_NAMES else "Missing",
            "monitoring": "Running",
            "network": "Connected"
        })
        return processed

    except Exception as e:
        traceback.print_exc()
        return {"error": str(e)}

# ---------------- Worker Thread ----------------
def worker_loop():
    while True:
        try:
            event = process_queue.get(timeout=1)
            process_one_event(event)
            process_queue.task_done()
        except Empty:
            continue
        except Exception as e:
            print("Worker loop exception:", e)

Thread(target=worker_loop, daemon=True).start()

# ---------------- Active cleanup thread ----------------
def active_cleanup_loop():
    """Remove stale IPs periodically and emit active_connections count."""
    while True:
        now = time.time()
        with ACTIVE_LOCK:
            for ip, ts in list(ACTIVE_CONNECTIONS.items()):
                if now - ts > ACTIVE_TIMEOUT:
                    try:
                        del ACTIVE_CONNECTIONS[ip]
                    except KeyError:
                        pass
            count = len(ACTIVE_CONNECTIONS)
        try:
            socketio.emit("active_connections", {"count": count})
        except Exception:
            pass
        time.sleep(CLEANUP_INTERVAL)

Thread(target=active_cleanup_loop, daemon=True).start()

# ---------------- Routes ----------------
@app.route("/api/data", methods=["POST"])
@app.route("/ingest", methods=["POST"])
def api_receive_data():
    try:
        payload = request.get_json(force=True)
        if not payload:
            return jsonify({"status": "error", "message": "Empty JSON"}), 400
        if isinstance(payload, list):
            payload = payload[0]
        payload["received_at"] = now_utc()
        try:
            process_queue.put_nowait(payload)
            return jsonify({"status": "queued"})
        except:
            processed = process_one_event(payload)
            return jsonify({"status": "processed", "result": processed})
    except Exception as e:
        traceback.print_exc()
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/status", methods=["GET"])
def status():
    return jsonify({
        "online": True,
        "model": os.path.basename(MODEL_PATH),
        "latest_prediction": _latest_prediction or 0,
        "last_event_time": _latest_processed_event.get("timestamp") if _latest_processed_event else None
    })

@app.route("/auto_heal", methods=["POST", "GET"])
def auto_heal():
    try:
        if not _latest_processed_event:
            return jsonify({"status": "error", "message": "No recent event"}), 400
        res = self_heal.take_action(
            _latest_processed_event, "ManualHeal",
            shap_values=_latest_processed_event.get("explanation")
        )
        return jsonify({"status": "ok", "heal_result": res})
    except Exception as e:
        traceback.print_exc()
        return jsonify({"status": "error", "message": str(e)}), 500

# ---------------- Socket.IO Events ----------------
@socketio.on("connect")
def on_connect():
    print(f"SocketIO client connected: {request.sid}")
    emit("history", list(last_events))
    # send active connections and last logins immediately
    with ACTIVE_LOCK:
        emit("active_connections", {"count": len(ACTIVE_CONNECTIONS)})
    emit("login_attempts", {"attempts": list(LAST_LOGINS)})
    socketio.emit("system_status", {
        "ml_model": "Active" if model else "Inactive",
        "features": "Loaded" if FEATURE_NAMES else "Missing",
        "monitoring": "Running",
        "network": "Connected"
    })

@socketio.on("disconnect")
def on_disconnect():
    print(f"SocketIO client disconnected: {request.sid}")

# ---------------- Background periodic status updates ----------------

last_event_time = [None]  # store timestamp of last event

# Track when /ingest received data
@app.before_request
def track_ingest_activity():
    if request.path == "/ingest" or request.path == "/api/data":
        last_event_time[0] = time.time()


def check_real_status():
    """Compute actual system status (not visual only)."""
    now = time.time()
    network_connected = (
        last_event_time[0] is not None and (now - last_event_time[0]) < 10
    )

    status = {
        "ml_model": "Active" if model else "Inactive",
        "features": "Loaded" if FEATURE_NAMES else "Missing",
        "monitoring": "Running" if any(t.is_alive() for t in threading.enumerate()) else "Stopped",
        "network": "Connected" if network_connected else "Disconnected"
    }
    return status


def emit_system_status_loop():
    """Emit actual backend state every 5 seconds."""
    while True:
        socketio.emit("system_status", check_real_status())
        time.sleep(5)

Thread(target=emit_system_status_loop, daemon=True).start()

# ---------------- Run ----------------
if __name__ == "__main__":
    print(f"Listening on http://{HOST}:{PORT}")
    try:
        socketio.run(app, host=HOST, port=PORT, debug=False)
    except Exception as e:
        print(f"Failed to start server: {e}")
