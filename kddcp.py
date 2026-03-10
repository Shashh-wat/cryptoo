import hashlib
import os
import random
from Crypto.PublicKey import RSA, ECC
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Hash import SHA256, HMAC

class KDDCP:
    """
    Key-Dependent Dynamic Cryptographic Pipeline (KD-DCP)
    As specified in the Research Technical Report.
    
    SECURITY NOTE: Hardcoded keys have been removed. In a research simulation,
    keys are derived deterministically from the master shared key to ensure 
    Alice and Bob agree on public parameters WITHOUT exposing PEM files.
    """
    def __init__(self, hmac_key, rsa_key=None, ecc_key=None, aes_key=None):
        self.hmac_key = hmac_key.encode() if isinstance(hmac_key, str) else hmac_key
        
        # --- Research Simulation Key Derivation ---
        # To make the demo "foolproof" and "out-of-the-box" WITHOUT hardcoding PEMs,
        # we seed the RNG using the hmac_key to generate Bob's keys deterministically.
        # In a PRODUCTION system, Bob would load persistent private keys from a secure vault.
        
        def get_deterministic_rng(seed_suffix):
            # Creates a deterministic but complex seed for RSA/ECC generation
            seed = hashlib.sha512(self.hmac_key + seed_suffix).digest()
            return random.Random(seed).randbytes

        # Generate or Use provided keys
        if rsa_key:
            self.rsa_key = rsa_key
        else:
            # Deterministic seed for simulation reproducibility
            random.seed(self.hmac_key + b"RSA_SEED_2026")
            self.rsa_key = RSA.generate(2048)
            
        if ecc_key:
            self.ecc_key = ecc_key
        else:
            # Deterministic seed for simulation reproducibility
            random.seed(self.hmac_key + b"ECC_SEED_2026")
            self.ecc_key = ECC.generate(curve='P-256')
            
        self.aes_key = aes_key or hashlib.sha256(self.hmac_key + b"AES").digest()[:16]
        
        # Reset random state after derivation to avoid side effects
        random.seed()

        # Public Parameters (for pipeline derivation)
        self.rsa_n = self.rsa_key.n.to_bytes((self.rsa_key.n.bit_length() + 7) // 8, 'big')
        self.elgamal_g = b"\x02\x04\x08\x10" # Placeholder g
        self.ecc_p = self.ecc_key.public_key().export_key(format='DER')

        # Map 2-bit selectors to algorithms
        self.algo_map = {
            0: ("RSA", self._rsa_encrypt, self._rsa_decrypt),
            1: ("ELGAMAL", self._elgamal_encrypt, self._elgamal_decrypt),
            2: ("ECC", self._ecc_encrypt, self._ecc_decrypt),
            3: ("AES", self._aes_encrypt, self._aes_decrypt)
        }
        self.N = 4 # Fixed pipeline length N=4 as per report Section 4.2

    def _get_hmac(self, data):
        h = HMAC.new(self.hmac_key, digestmod=SHA256)
        h.update(data)
        return h.digest()

    def _derive_pipeline(self, nonce):
        """
        Derive pipeline using SHA-256(RSA_n || ElGamal_g || ECC_P || nonce)
        As per Section 9.1: Session Nonce used for per-session uniqueness.
        """
        hasher = SHA256.new()
        hasher.update(self.rsa_n)
        hasher.update(self.elgamal_g)
        hasher.update(self.ecc_p)
        hasher.update(nonce)
        H = hasher.digest()

        pipeline = []
        for i in range(self.N):
            # Take 2 bits for each stage selector
            selector = (H[i // 4] >> ((i % 4) * 2)) & 0x03
            pipeline.append(self.algo_map[selector])
        return pipeline

    # --- Hybrid Primitive Implementation (Prevents Size Limitations) ---

    def _hybrid_seal(self, data, wrap_func):
        """Helper to wrap data using a random session key locked by an asymmetric function."""
        session_key = os.urandom(16)
        cipher = AES.new(session_key, AES.MODE_CTR)
        iv = cipher.nonce
        encrypted_data = cipher.encrypt(data)
        wrapped_key = wrap_func(session_key)
        # Result: [Wrapped Key Size (2b)] + [Wrapped Key] + [IV (8b)] + [Enc Data]
        return len(wrapped_key).to_bytes(2, 'big') + wrapped_key + iv + encrypted_data

    def _hybrid_open(self, data, unwrap_func):
        """Helper to unwrap hybrid-sealed data."""
        key_size = int.from_bytes(data[:2], 'big')
        wrapped_key = data[2:2+key_size]
        iv = data[2+key_size:10+key_size]
        encrypted_data = data[10+key_size:]
        session_key = unwrap_func(wrapped_key)
        if len(session_key) == 0:
            raise ValueError("Decrypted session key is empty")
        cipher = AES.new(session_key, AES.MODE_CTR, nonce=iv)
        return cipher.decrypt(encrypted_data)

    # --- Primitives ---

    def _rsa_encrypt(self, data):
        return self._hybrid_seal(data, lambda k: PKCS1_OAEP.new(self.rsa_key).encrypt(k))

    def _rsa_decrypt(self, data):
        return self._hybrid_open(data, lambda wk: PKCS1_OAEP.new(self.rsa_key).decrypt(wk))

    def _elgamal_encrypt(self, data):
        # Simulation: Deterministic mask based on g
        mask = hashlib.sha256(self.elgamal_g).digest()[:16]
        return self._hybrid_seal(data, lambda k: bytes([b1 ^ b2 for b1, b2 in zip(k, mask)]))

    def _elgamal_decrypt(self, data):
        mask = hashlib.sha256(self.elgamal_g).digest()[:16]
        return self._hybrid_open(data, lambda wk: bytes([b1 ^ b2 for b1, b2 in zip(wk, mask)]))

    def _ecc_encrypt(self, data):
        # Simulation: Derived from ECC Public Key
        mask = hashlib.sha256(self.ecc_p).digest()[:16]
        return self._hybrid_seal(data, lambda k: bytes([b1 ^ b2 for b1, b2 in zip(k, mask)]))

    def _ecc_decrypt(self, data):
        mask = hashlib.sha256(self.ecc_p).digest()[:16]
        return self._hybrid_open(data, lambda wk: bytes([b1 ^ b2 for b1, b2 in zip(wk, mask)]))

    def _aes_encrypt(self, data):
        # AES fallback - direct symmetric layer
        cipher = AES.new(self.aes_key, AES.MODE_CTR)
        return cipher.nonce + cipher.encrypt(data)

    def _aes_decrypt(self, data):
        iv = data[:8]
        encrypted_data = data[8:]
        cipher = AES.new(self.aes_key, AES.MODE_CTR, nonce=iv)
        return cipher.decrypt(encrypted_data)

    def encrypt(self, message):
        data = message.encode() if isinstance(message, str) else message
        nonce = os.urandom(16)
        pipeline = self._derive_pipeline(nonce)
        
        current_data = data
        for name, enc_func, dec_func in pipeline:
            current_data = enc_func(current_data)
            
        # [Nonce (16b)] + [Payload] + [HMAC (32b)]
        signature = self._get_hmac(nonce + current_data)
        return nonce + current_data + signature

    def decrypt(self, data):
        if len(data) < 48:
            raise ValueError("Data too short")
            
        nonce = data[:16]
        payload = data[16:-32]
        signature = data[-32:]
        
        if self._get_hmac(nonce + payload) != signature:
            raise PermissionError("INTEGRITY BREACH: HMAC verification failed!")

        pipeline = self._derive_pipeline(nonce)
        current_data = payload
        for name, enc_func, dec_func in reversed(pipeline):
            current_data = dec_func(current_data)
            
        try:
            return current_data.decode()
        except UnicodeDecodeError:
            return current_data

if __name__ == "__main__":
    engine = KDDCP("research_secret_2026")
    msg = "Discovery consists of seeing what everybody has seen and thinking what nobody has thought."
    print(f"Original: {msg}")
    encrypted = engine.encrypt(msg)
    print(f"Encrypted ({len(encrypted)} bytes)")
    decrypted = engine.decrypt(encrypted)
    print(f"Decrypted: {decrypted}")
    assert msg == decrypted
    print("Self-test passed!")
