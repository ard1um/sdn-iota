from flask import Flask, jsonify, request
from iota_evm_client import Blockchain
import logging
import sys
import os
import yaml
import time
from collections import deque

# Create logs directory if it doesn't exist
os.makedirs('logs', exist_ok=True)

# Set up logging for the Flask app
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('logs/iota_evm_service.log', mode='w')   ]
)
logger = logging.getLogger(__name__)

# Print startup message
print("\n=== Blockchain Server Starting ===")
print("Logs will be written to logs/iota_evm_service.log")
print("===================================\n")

app = Flask(__name__)
SECURITY_EVENTS = deque(maxlen=500)

# Initialize blockchain outside of the health check to ensure it's ready
try:
    blockchain = Blockchain()
    logger.info("Blockchain utility initialized successfully.")
    print("Blockchain utility initialized successfully.")
except Exception as e:
    logger.error(f"Failed to initialize Blockchain utility: {str(e)}")
    print(f"Failed to initialize Blockchain utility: {str(e)}")
    blockchain = None  # Set to None to indicate failure

@app.before_request
def log_request_info():
    logger.debug('Headers: %s', request.headers)
    logger.debug('Body: %s', request.get_data())
    print(f"\nIncoming request: {request.method} {request.path}")

@app.after_request
def log_response_info(response):
    logger.debug('Response: %s', response.get_data())
    print(f"Response status: {response.status_code}")
    return response

@app.route('/health') #GET /health
def health_check():
    logger.info("Health check request received")
    print("\n=== Health Check ===")
    if blockchain and blockchain.is_connected():
        logger.info("Health check: Blockchain is connected")
        print("Blockchain is connected")
        return jsonify({
            "status": "running",
            "web3_connected": True
        })
    else:
        logger.warning("Health check: Blockchain is not connected")
        print("Blockchain is not connected")
        return jsonify({
            "status": "degraded",
            "web3_connected": False,
            "message": "Blockchain connection not established or failed during initialization."
        }), 503

@app.route('/check_certificate/<address>')
def check_certificate(address):
    logger.info(f"Certificate check request received for address: {address}")
    print(f"\n=== Certificate Check ===")
    print(f"Checking certificate for address: {address}")
    try:
        if not blockchain:
            logger.error("Blockchain not initialized")
            print("Error: Blockchain not initialized")
            return jsonify({"error": "Blockchain not initialized"}), 503
        valid = blockchain.check_certificate_validity(address)
        logger.info(f"Certificate check result for {address}: {valid}")
        print(f"Certificate valid: {valid}")
        return jsonify({
            "certificate_valid": valid,
            "address": address
        })
    except Exception as e:
        logger.error(f"Error in check_certificate: {str(e)}")
        print(f"Error: {str(e)}")
        return jsonify({
            "error": str(e)
        }), 500

@app.route('/check_access/<source>/<target>')
def check_access(source, target):
    logger.info(f"Access check request received: {source} -> {target}")
    print(f"\n=== Access Check ===")
    print(f"Checking access: {source} -> {target}")
    try:
        if not blockchain:
            logger.error("Blockchain not initialized")
            print("Error: Blockchain not initialized")
            return jsonify({"error": "Blockchain not initialized"}), 503
        access = blockchain.check_access(source, target)
        logger.info(f"Access check result: {source} -> {target} = {access}")
        print(f"Access granted: {access}")
        return jsonify({
            "access_granted": access,
            "source": source,
            "target": target
        })
    except Exception as e:
        logger.error(f"Error in check_access: {str(e)}")
        print(f"Error: {str(e)}")
        return jsonify({
            "error": str(e)
        }), 500

@app.route('/check_all')
def check_all():
    logger.info("Check all request received")
    print("\n=== Check All ===")
    try:
        if not blockchain:
            logger.error("Blockchain not initialized")
            print("Error: Blockchain not initialized")
            return jsonify({"error": "Blockchain not initialized"}), 503
            
        addresses = blockchain.get_addresses()
        if not addresses:
            logger.error("No network addresses configured")
            print("Error: No network addresses configured")
            return jsonify({"error": "No network addresses configured"}), 500

        cert_valid = blockchain.check_certificate_validity()
        controller_to_switch = blockchain.check_access(addresses['controller'], addresses['switch1'])
        switch_to_switch = blockchain.check_access(addresses['switch1'], addresses['switch2'])

        logger.info(f"Check all results: cert_valid={cert_valid}, controller_to_switch={controller_to_switch}, switch_to_switch={switch_to_switch}")
        print(f"Certificate valid: {cert_valid}")
        print(f"Controller to Switch1 access: {controller_to_switch}")
        print(f"Switch1 to Switch2 access: {switch_to_switch}")
        return jsonify({
            "certificate_valid": cert_valid,
            "controller_to_switch1": controller_to_switch,
            "switch1_to_switch2": switch_to_switch,
            "addresses": addresses
        })
    except Exception as e:
        logger.error(f"Error in check_all: {str(e)}")
        print(f"Error: {str(e)}")
        return jsonify({
            "error": str(e)
        }), 500

@app.route('/security/report_attack', methods=['POST'])
def report_attack():
    payload = request.get_json(silent=True) or {}
    now = int(time.time())
    event = {
        "timestamp": now,
        "source_mac": payload.get("source_mac"),
        "source_ip": payload.get("source_ip"),
        "datapath_id": payload.get("datapath_id"),
        "in_port": payload.get("in_port"),
        "reason": payload.get("reason", "rate_limit_exceeded"),
        "packet_count": payload.get("packet_count"),
        "window_seconds": payload.get("window_seconds"),
        "block_seconds": payload.get("block_seconds"),
        "block_until": payload.get("block_until"),
    }

    blockchain_result = {
        "recorded": False,
        "reason": "No blockchain device address provided"
    }
    device_address = payload.get("device_address")
    if blockchain and device_address:
        blockchain_result = blockchain.record_security_action(
            device_address,
            payload.get("nonce", now)
        )

    event["blockchain"] = blockchain_result
    SECURITY_EVENTS.appendleft(event)
    logger.warning(f"Security event reported: {event}")
    return jsonify({
        "recorded": True,
        "event": event
    })

@app.route('/security/events')
def security_events():
    limit = request.args.get('limit', default=50, type=int)
    limit = max(1, min(limit, len(SECURITY_EVENTS), 500))
    return jsonify({
        "events": list(SECURITY_EVENTS)[:limit],
        "count": len(SECURITY_EVENTS)
    })

if __name__ == '__main__':
    with open('config.yml', 'r') as f:
        config = yaml.safe_load(f)
    server_config = config.get('blockchain_server', {})
    host = server_config.get('host', '127.0.0.1')
    port = int(server_config.get('port', 5000))

    print(f"\nStarting blockchain server on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
 
