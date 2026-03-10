from flask import Flask, render_template, request, jsonify
import subprocess
import time
import os
import threading
import json
from kddcp import KDDCP

app = Flask(__name__)

# Research shared key (must match Bob's in kddcp.py for this dashboard demo)
SHARED_KEY = "research_secret_2026"
engine = KDDCP(SHARED_KEY)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/simulate', methods=['POST'])
def simulate():
    data = request.json
    message = data.get('message', 'Default Secret Message')
    tamper = data.get('tamper', False)
    
    # --- Tracing the Research Flow ---
    trace = []
    
    # 1. Alice Encryption
    trace.append({"node": "Alice", "action": "Encrypting Message", "data": message})
    encrypted_packet = engine.encrypt(message)
    nonce = encrypted_packet[:16]
    payload = encrypted_packet[16:-32]
    signature = encrypted_packet[-32:]
    
    # Derive pipeline for the UI to show
    pipeline_obj = engine._derive_pipeline(nonce)
    pipeline_names = [p[0] for p in pipeline_obj]
    
    trace.append({
        "node": "Alice", 
        "action": "Pipeline Derived", 
        "data": f"{' -> '.join(pipeline_names)} (Nonce: {nonce.hex()[:8]}...)",
        "pipeline": pipeline_names
    })
    
    # 2. Interception by Mallory
    trace.append({"node": "Mallory", "action": "Packet Intercepted", "data": encrypted_packet.hex()[:64] + "..."})
    
    if tamper:
        trace.append({"node": "Mallory", "action": "TAMPERING: Modifying bit at index 20", "data": "MALICIOUS MODIFICATION"})
        # Flip a bit in the payload
        mut = bytearray(encrypted_packet)
        mut[20] = mut[20] ^ 0xFF
        encrypted_packet = bytes(mut)
    else:
        trace.append({"node": "Mallory", "action": "Inference Attempted", "data": "Testing 256 permutations... FAILED."})

    # 3. Bob Decryption
    trace.append({"node": "Bob", "action": "Packet Received", "data": f"Length: {len(encrypted_packet)} bytes"})
    
    try:
        decrypted = engine.decrypt(encrypted_packet)
        trace.append({"node": "Bob", "action": "Decryption Successful", "data": decrypted})
    except PermissionError as e:
        trace.append({"node": "Bob", "action": "INTEGRITY BREACH", "data": str(e), "error": True})
    except Exception as e:
        trace.append({"node": "Bob", "action": "CRITICAL FAILURE", "data": str(e), "error": True})

    return jsonify({
        "trace": trace,
        "packet": {
            "nonce": nonce.hex(),
            "payload": payload.hex(),
            "signature": signature.hex()
        }
    })

if __name__ == '__main__':
    # Ensure templates directory exists
    os.makedirs('templates', exist_ok=True)
    app.run(port=8080, debug=True)
