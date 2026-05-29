from flask import Flask, jsonify, request, render_template
from iota_evm_client import Blockchain
from functools import wraps
import logging
import sys
import os
import sqlite3
import yaml
import time
import subprocess
import threading
import requests as http_requests
from collections import deque

RYU_API = "http://127.0.0.1:8080"

os.makedirs('logs', exist_ok=True)

logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('logs/iota_evm_service.log', mode='w'),
    ]
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def _load_config():
    with open('config.yml', 'r') as f:
        return yaml.safe_load(f)

def _get_api_key(cfg):
    return os.getenv('API_KEY', cfg.get('api_key', ''))

# ---------------------------------------------------------------------------
# SQLite event store
# ---------------------------------------------------------------------------

DB_PATH = 'security_events.db'

def _init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp        INTEGER,
            source_mac       TEXT,
            source_ip        TEXT,
            datapath_id      TEXT,
            in_port          INTEGER,
            reason           TEXT,
            packet_count     INTEGER,
            window_seconds   INTEGER,
            block_seconds    INTEGER,
            block_until      INTEGER,
            bc_recorded      INTEGER DEFAULT 0,
            bc_tx_hash       TEXT
        )
    ''')
    conn.commit()
    conn.close()

def _persist_event(event, blockchain_result):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        '''INSERT INTO events
           (timestamp, source_mac, source_ip, datapath_id, in_port, reason,
            packet_count, window_seconds, block_seconds, block_until,
            bc_recorded, bc_tx_hash)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
        (
            event.get('timestamp'),
            event.get('source_mac'),
            event.get('source_ip'),
            str(event.get('datapath_id', '')),
            event.get('in_port'),
            event.get('reason'),
            event.get('packet_count'),
            event.get('window_seconds'),
            event.get('block_seconds'),
            event.get('block_until'),
            1 if blockchain_result.get('recorded') else 0,
            blockchain_result.get('tx_hash'),
        )
    )
    conn.commit()
    conn.close()

def _load_recent_events(limit):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        'SELECT * FROM events ORDER BY timestamp DESC LIMIT ?', (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def _count_events():
    conn = sqlite3.connect(DB_PATH)
    count = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    conn.close()
    return count

# ---------------------------------------------------------------------------
# Service manager  — launches Ryu and Mininet as child processes
# ---------------------------------------------------------------------------

class ServiceManager:
    """Manages Ryu and Mininet as background subprocesses."""

    # Resolve ryu-manager from the same venv as this Python process
    _venv_bin = os.path.dirname(sys.executable)
    _ryu_bin  = os.path.join(_venv_bin, 'ryu-manager')
    if not os.path.isfile(_ryu_bin):
        _ryu_bin = 'ryu-manager'   # fall back to PATH

    SERVICES = {
        'ryu': {
            'label': 'Contrôleur Ryu',
            'cmd': [_ryu_bin, 'controller.py', 'ryu.app.ofctl_rest'],
        },
        'mininet': {
            'label': 'Mininet',
            'cmd': [
                'sudo', 'mn',
                '--custom', 'network.py',
                '--topo',   'twoSwitchTopo',
                '--controller', 'remote,ip=127.0.0.1,port=6633',
            ],
        },
    }

    def __init__(self):
        self._procs: dict[str, subprocess.Popen] = {}
        self._logs:  dict[str, deque]            = {n: deque(maxlen=200) for n in self.SERVICES}
        self._lock   = threading.Lock()

    # ── Public API ────────────────────────────────────────────────────────

    def start(self, name: str):
        with self._lock:
            if name not in self.SERVICES:
                return False, f'Unknown service: {name}'
            if self._is_alive(name):
                return False, 'Already running'

            svc = self.SERVICES[name]
            env = os.environ.copy()
            try:
                proc = subprocess.Popen(
                    svc['cmd'],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    env=env,
                    cwd=os.path.dirname(os.path.abspath(__file__)),
                )
                self._procs[name] = proc
                self._logs[name].clear()
                threading.Thread(target=self._tail, args=(name, proc), daemon=True).start()
                logger.info(f"Service '{name}' started (PID {proc.pid})")
                return True, f'Started (PID {proc.pid})'
            except FileNotFoundError:
                msg = f"Command not found: {svc['cmd'][0]}"
                logger.error(msg)
                return False, msg
            except Exception as exc:
                logger.error(f"Failed to start '{name}': {exc}")
                return False, str(exc)

    def stop(self, name: str):
        with self._lock:
            proc = self._procs.get(name)
            if not proc or not self._is_alive(name):
                return False, 'Not running'
            try:
                proc.terminate()
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
            self._procs.pop(name, None)
            logger.info(f"Service '{name}' stopped")
            return True, 'Stopped'

    def status(self):
        result = {}
        for name, svc in self.SERVICES.items():
            proc  = self._procs.get(name)
            alive = self._is_alive(name)
            if proc and not alive:
                self._procs.pop(name, None)
            result[name] = {
                'label':  svc['label'],
                'state':  'running' if alive else ('crashed' if proc else 'stopped'),
                'pid':    proc.pid if alive else None,
            }
        return result

    def get_logs(self, name: str, n: int = 60):
        return list(self._logs.get(name, []))[-n:]

    # ── Private ───────────────────────────────────────────────────────────

    def _is_alive(self, name: str) -> bool:
        proc = self._procs.get(name)
        return proc is not None and proc.poll() is None

    def _tail(self, name: str, proc: subprocess.Popen):
        try:
            for line in proc.stdout:
                self._logs[name].append(line.rstrip())
        except Exception:
            pass


_svc_mgr = ServiceManager()

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

_init_db()

print("\n=== Blockchain Server Starting ===")
print(f"Event store: {DB_PATH}")
print("Logs: logs/iota_evm_service.log")
print("===================================\n")

app = Flask(__name__)
SECURITY_EVENTS = deque(maxlen=500)

try:
    blockchain = Blockchain()
    logger.info("Blockchain utility initialized successfully.")
except Exception as e:
    logger.error(f"Failed to initialize Blockchain utility: {str(e)}")
    blockchain = None

# ---------------------------------------------------------------------------
# Auth decorator
# ---------------------------------------------------------------------------

def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg      = _load_config()
        expected = _get_api_key(cfg)
        if expected and request.headers.get('X-API-Key') != expected:
            logger.warning(f"Unauthorized request to {request.path} from {request.remote_addr}")
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated

# ---------------------------------------------------------------------------
# Request / response logging
# ---------------------------------------------------------------------------

@app.before_request
def log_request_info():
    logger.debug('Headers: %s', request.headers)
    logger.debug('Body: %s', request.get_data())

@app.after_request
def log_response_info(response):
    logger.debug('Response: %s', response.get_data())
    return response

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.route('/')
@app.route('/dashboard')
def dashboard():
    cfg = _load_config()
    return render_template('dashboard.html', api_key=_get_api_key(cfg))

# ---------------------------------------------------------------------------
# Service control routes
# ---------------------------------------------------------------------------

@app.route('/services/status')
def services_status():
    return jsonify(_svc_mgr.status())


@app.route('/services/start/<name>', methods=['POST'])
def start_service(name):
    ok, msg = _svc_mgr.start(name)
    return jsonify({'ok': ok, 'message': msg}), (200 if ok else 400)


@app.route('/services/stop/<name>', methods=['POST'])
def stop_service(name):
    ok, msg = _svc_mgr.stop(name)
    return jsonify({'ok': ok, 'message': msg}), (200 if ok else 400)


@app.route('/services/logs/<name>')
def service_logs(name):
    n = request.args.get('n', default=60, type=int)
    return jsonify({'logs': _svc_mgr.get_logs(name, n)})

# ---------------------------------------------------------------------------
# Blockchain routes
# ---------------------------------------------------------------------------

@app.route('/health')
def health_check():
    if blockchain and blockchain.is_connected():
        return jsonify({"status": "running", "web3_connected": True})
    return jsonify({
        "status": "degraded",
        "web3_connected": False,
        "message": "Blockchain connection not established or failed during initialization.",
    }), 503


@app.route('/check_certificate/<address>')
def check_certificate(address):
    if not blockchain:
        return jsonify({"error": "Blockchain not initialized"}), 503
    try:
        valid = blockchain.check_certificate_validity(address)
        return jsonify({"certificate_valid": valid, "address": address})
    except Exception as e:
        logger.error(f"Error in check_certificate: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/check_access/<source>/<target>')
def check_access(source, target):
    if not blockchain:
        return jsonify({"error": "Blockchain not initialized"}), 503
    try:
        access = blockchain.check_access(source, target)
        return jsonify({"access_granted": access, "source": source, "target": target})
    except Exception as e:
        logger.error(f"Error in check_access: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/check_all')
def check_all():
    if not blockchain:
        return jsonify({"error": "Blockchain not initialized"}), 503
    try:
        addresses = blockchain.get_addresses()
        if not addresses:
            return jsonify({"error": "No network addresses configured"}), 500
        cert_valid         = blockchain.check_certificate_validity()
        controller_to_sw1  = blockchain.check_access(addresses['controller'], addresses['switch1'])
        sw1_to_sw2         = blockchain.check_access(addresses['switch1'],    addresses['switch2'])
        return jsonify({
            "certificate_valid":    cert_valid,
            "controller_to_switch1": controller_to_sw1,
            "switch1_to_switch2":   sw1_to_sw2,
            "addresses":            addresses,
        })
    except Exception as e:
        logger.error(f"Error in check_all: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/security/report_attack', methods=['POST'])
@require_api_key
def report_attack():
    payload = request.get_json(silent=True) or {}
    now = int(time.time())
    event = {
        "timestamp":      now,
        "source_mac":     payload.get("source_mac"),
        "source_ip":      payload.get("source_ip"),
        "datapath_id":    payload.get("datapath_id"),
        "in_port":        payload.get("in_port"),
        "reason":         payload.get("reason", "rate_limit_exceeded"),
        "packet_count":   payload.get("packet_count"),
        "window_seconds": payload.get("window_seconds"),
        "block_seconds":  payload.get("block_seconds"),
        "block_until":    payload.get("block_until"),
    }
    blockchain_result = {"recorded": False, "reason": "No blockchain device address provided"}
    device_address = payload.get("device_address")
    if blockchain and device_address:
        blockchain_result = blockchain.record_security_action(
            device_address, payload.get("nonce", now)
        )
    _persist_event(event, blockchain_result)
    event["blockchain"] = blockchain_result
    SECURITY_EVENTS.appendleft(event)
    logger.warning(f"Security event reported: {event}")
    return jsonify({"recorded": True, "event": event})


@app.route('/security/events')
def security_events():
    limit = request.args.get('limit', default=50, type=int)
    limit = max(1, min(limit, 500))
    return jsonify({"events": _load_recent_events(limit), "count": _count_events()})

# ---------------------------------------------------------------------------
# Ryu REST proxy
# ---------------------------------------------------------------------------

def _ryu_get(path):
    try:
        r = http_requests.get(f"{RYU_API}{path}", timeout=2)
        return jsonify(r.json())
    except Exception as e:
        return jsonify({"error": f"Ryu API unavailable: {e}"}), 503


@app.route('/ryu/switches')
def ryu_switches():
    return _ryu_get('/stats/switches')


@app.route('/ryu/port/<int:dpid>')
def ryu_port_stats(dpid):
    return _ryu_get(f'/stats/port/{dpid}')


@app.route('/ryu/flow/<int:dpid>')
def ryu_flow_stats(dpid):
    return _ryu_get(f'/stats/flow/{dpid}')

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    cfg        = _load_config()
    server_cfg = cfg.get('blockchain_server', {})
    host       = server_cfg.get('host', '127.0.0.1')
    port       = int(server_cfg.get('port', 5000))
    print(f"\nStarting blockchain server on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
