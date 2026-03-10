import urllib.request
from kddcp import KDDCP
import time

SHARED_KEY = "secret_password_123"
engine = KDDCP(SHARED_KEY)

# Alice sends to Mallory (the proxy)
MALLORY_URL = "http://localhost:5002"

def send_message(msg):
    print(f"\n[Alice] Original Message: {msg}")
    encrypted = engine.encrypt(msg)
    print(f"[Alice] Encrypted Message: {encrypted.hex()[:50]}...")
    
    print(f"[Alice] Sending to receiver via MITM node...")
    req = urllib.request.Request(MALLORY_URL, data=encrypted, method='POST')
    try:
        with urllib.request.urlopen(req) as response:
            print(f"[Alice] Receiver Response: {response.read().decode()}")
    except Exception as e:
        print(f"[Alice] Error: {e}")

if __name__ == "__main__":
    messages = [
        "First secret message!",
        "The project is going well.",
        "Final code is ready for deployment."
    ]
    
    for m in messages:
        send_message(m)
        time.sleep(1)
