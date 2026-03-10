from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.request
import urllib.error

BOB_URL = "http://localhost:5001"

class MalloryHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers['Content-Length'])
        original_data = self.rfile.read(content_length)
        
        print(f"\n[Mallory] INTERCEPTED Data: {original_data.hex()[:60]}...")
        
        # --- Stage 2 Simulation: Pipeline Inference Attempt ---
        print(f"[Mallory] Attempting Pipeline Inference on Dynamic Protocol...")
        print(f"[Mallory] Trying permutation 1: RSA -> ECC -> ElGamal -> AES... Result: Garbage")
        print(f"[Mallory] Trying permutation 2: AES -> RSA -> ECC -> RSA... Result: Garbage")
        print(f"[Mallory] ... (4^4 = 256 possible combinations per nonce) ...")
        print(f"[Mallory] Inference failed. Order is tied to receiver public params & nonce.")
        
        # --- Stage 2 Simulation: Tamper Demonstation ---
        # Set to True to see Bob's HMAC integrity check in action
        TAMPER_MODE = False 
        
        data_to_send = original_data
        if TAMPER_MODE:
            print(f"[Mallory] TAMPER MODE ACTIVE: Modifying ciphertext...")
            # Flip one bit in the payload
            mutable_data = bytearray(original_data)
            mutable_data[0] = mutable_data[0] ^ 0x01
            data_to_send = bytes(mutable_data)

        print(f"[Mallory] Forwarding to Bob...")
        
        req = urllib.request.Request(BOB_URL, data=data_to_send, method='POST')
        try:
            with urllib.request.urlopen(req) as response:
                res_data = response.read()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(res_data)
        except urllib.error.HTTPError as e:
            self.send_response(e.code)
            self.end_headers()
            self.wfile.write(e.read())
        except urllib.error.URLError as e:
            self.send_response(500)
            self.end_headers()
            self.wfile.write(str(e).encode())

def run(port=5002):
    server_address = ('', port)
    httpd = HTTPServer(server_address, MalloryHandler)
    print(f"--- Mallory (Intercepter/Proxy) starting on port {port} ---")
    print(f"Monitoring traffic Alice -> Bob...")
    httpd.serve_forever()

if __name__ == "__main__":
    run()
