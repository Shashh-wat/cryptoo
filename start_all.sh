#!/bin/bash
echo "Starting KD-DCP Full Simulation & Dashboard..."

# Kill any existing processes on ports 5001, 5002, 8080
echo "Cleaning up ports..."
lsof -ti:5001 | xargs kill -9 2>/dev/null
lsof -ti:5002 | xargs kill -9 2>/dev/null
lsof -ti:8080 | xargs kill -9 2>/dev/null

# Start Bob (Receiver) in background
echo "Starting Bob (Receiver) on :5001..."
python3 bob.py > bob.log 2>&1 &

# Start Mallory (MITM) in background
echo "Starting Mallory (MITM Proxy) on :5002..."
python3 mallory.py > mallory.log 2>&1 &

# Start Web Dashboard
echo "Starting Web Dashboard on :8080..."
echo "Visit: http://localhost:8080"
python3 web_dashboard.py
