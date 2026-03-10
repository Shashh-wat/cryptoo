from http.server import HTTPServer, BaseHTTPRequestHandler
from kddcp import KDDCP
import json

SHARED_KEY = "secret_password_123"
engine = KDDCP(SHARED_KEY)

class BobHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length)
        
        print(f"\n[Bob] Received encrypted data: {post_data.hex()[:50]}...")
        
        try:
            decrypted = engine.decrypt(post_data)
            print(f"[Bob] Decrypted message: {decrypted}")
            
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f"Bob received: {decrypted}".encode())
        except PermissionError as e:
            print(f"\n[Bob] ALERT: {e}")
            self.send_response(403)
            self.end_headers()
            self.wfile.write(str(e).encode())
        except Exception as e:
            print(f"[Bob] Failed to decrypt: {e}")
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b"Decryption failed")

def run(port=5001):
    server_address = ('', port)
    httpd = HTTPServer(server_address, BobHandler)
    print(f"--- Bob (Receiver) starting on port {port} ---")
    httpd.serve_forever()

if __name__ == "__main__":
    run()
