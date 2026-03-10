# KD-DCP Framework Documentation (Research Grade)

## Overview
**Key-Dependent Dynamic Cryptographic Pipeline (KD-DCP)** is a protocol-level security framework designed to harden communications via "Moving Target Defense".

It randomizes the sequence of cryptographic transformations applied to a message, ensuring that the algorithmic trace is unique to the receiver's public parameters and an per-session nonce.

## How it Works
1.  **Primitives**: The framework uses RSA, ElGamal, ECC, and AES as the core primitives in the pipeline.
2.  **Public Parameters**: Pipeline derivation depends on:
    -   `RSA_n`: RSA Modulus
    -   `ElGamal_g`: ElGamal Generator
    -   `ECC_P`: ECC Public Key Point
3.  **Session Nonce (Section 9.1)**: Each session includes a 16-byte random **Nonce** to ensure per-message pipeline uniqueness.
4.  **Pipeline Derivation (Section 4.1)**:
    -   `H = SHA256(RSA_n || ElGamal_g || ECC_P || Nonce)`
    -   The first 8 bits of `H` determine the sequence of $N=4$ algorithms using 2-bit selectors (00: RSA, 01: ElGamal, 10: ECC, 11: AES).
5.  **Hybrid Pipeline Execution**:
    -   To support any sequence (including layered asymmetric primitives), each stage uses a **Hybrid Seal**: the data is encrypted via AES-CTR with a random session key, and that session key is "wrapped" by the chosen asymmetric primitive.
6.  **Integrity Layer**: A keyed HMAC (SHA-256) is calculated over the Nonce and final encrypted payload to detect tampering.

## MITM Defense
In a standard MITM scenario, an attacker (Mallory) might know the encryption algorithm. In KD-DCP, Mallory intercepts the data but:
-   **Structure-from-Parameters**: The specific order of the 4 algorithms is derived from public keys, shifting the attack surface from cryptanalysis to structural inference.
-   **No Fixed Signature**: Because of the 16-byte Nonce, the same message encrypted twice generates a completely different algorithmic trace.
-   **Integrity Enforcement**: Any modification by Mallory triggers an HMAC failure, and the receiver (Bob) will immediately reject the packet.
-   **Complexity Barrier**: The search space for the pipeline sequence ($4^4 = 256$ possible protocols for $N=4$) adds a defense-in-depth layer against automated analysis tools.

## Network Architecture
The simulation uses three distinct roles:
1.  **Alice (Client)**: The sender. Encrypts messages and sends them to the MITM node.
2.  **Mallory (MITM/Proxy)**: Intercepts traffic at port `5002`. She logs the ciphertext (demonstrating access) and forwards it to Bob.
3.  **Bob (Server)**: The receiver at port `5001`. Decrypts the message using the shared key and verifies integrity.

## Running the Simulation

You will need 3 terminal windows:

### 1. Start Bob (Receiver)
```bash
python3 /Users/shashwatsingh/Downloads/cryptoproject/bob.py
```

### 2. Start Mallory (MITM Node)
```bash
python3 /Users/shashwatsingh/Downloads/cryptoproject/mallory.py
```

### 3. Run Alice (Sender)
```bash
python3 /Users/shashwatsingh/Downloads/cryptoproject/alice.py
```

## Abstract Concept
The implementation abstracts the cryptographic operations into a `Pipeline` class. Adding new algorithms to the framework is as simple as adding a function to the `KDDCP` class and updating the `self.algorithms` list.
