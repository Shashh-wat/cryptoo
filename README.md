# Key-Dependent Dynamic Cryptographic Pipeline (KD-DCP)

## 🌌 Overview
This project implements the **KD-DCP (Key-Dependent Dynamic Cryptographic Pipeline)** framework, a protocol-level security mechanism designed to harden communication against Man-in-the-Middle (MITM) attacks and protocol analysis.

Unlike traditional static security protocols (like TLS or PGP), KD-DCP introduces **Moving Target Defense** at the algorithmic level. The sequence of cryptographic transformations (RSA, ECC, ElGamal, AES) applied to each message is derived dynamically from the receiver's persistent public keys and a unique per-session nonce.

### 🛡️ Why KD-DCP?
- **Protocol-Level Entropy**: Moving from a fixed algorithm to a dynamic pipeline of permutations (up to $N! = 362,880$ possible configurations per packet in certain models).
- **Structure-from-Parameters**: The specific protocol configuration is a "hidden property" of the receiver's public key material, shifted away from the protocol specification itself.
- **Thwarts Side-Channel Attacks**: The randomized algorithmic trace makes it difficult for adversaries to build stable timing or power signatures.

---

## 🏗️ Architecture & Simulation
The project simulates a 3-agent network environment using localized HTTP ports:

| Agent | Role | Simulation Detail |
| :--- | :--- | :--- |
| **Alice** (Client) | Sender | Encrypts messages with KD-DCP and sends them to the MITM node (Mallory). |
| **Mallory** (MITM) | Interceptor | Listens on port `5002` (Proxy). Intercepts data, attempts protocol inference, and forwards to Bob. |
| **Bob** (Server) | Receiver | Listens on port `5001`. Re-derives the pipeline from public parameters and decrypts securely. |

### 🛠️ Technology Stack
- **Language**: Python 3.10+
- **Crypto Engine**: [PyCryptodome](https://www.pycryptodome.org/) (RSA-2048, ECC-P256, HMAC-SHA256, AES-CTR)
- **Protocol Simulation**: Python `HTTPServer` & `urllib`

---

## 🚀 Getting Started

### 1. Requirements
Ensure you have the required cryptographic libraries:
```bash
pip install pycryptodome requests
```

### 3. Start the Web Dashboard (New!)
For a high-aesthetic real-time visualization of the KD-DCP pipeline:
```bash
python3 web_dashboard.py
```
Then visit **`http://localhost:8080`** in your browser.

---

## 🎨 Web Dashboard Demo
The interactive dashboard features:
- **Dynamic Pipeline Visualization**: See the actual sequence of RSA, ECC, and AES derived for each packet.
- **Glassmorphism UI**: High-end dark mode interface with neon glowing nodes.
- **Real-Time Log Streaming**: Follow the byte-level trace from Alice through Mallory to Bob.
- **Tamper Simulation**: Test the HMAC integrity layer by injecting malicious modifications via Mallory.

---

## 📊 Demo Account: Research Simulation
During a standard test run, Alice's message "First secret message!" underwent the following transformation:

1. **Pipeline Selection**: Based on Bob's public keys and Alice's 16-byte nonce, the `KDDCP` engine built a 4-stage pipeline (e.g., `AES -> RSA -> ECC -> AES`).
2. **Multi-Layer Encryption**: The message was encapsulated via **Hybrid Seal** layers. Each layer's session key was specifically "locked" by the corresponding primitive in the pipeline.
3. **MITM Interception**: Mallory captured the hex payload: `edea595230e6507ae07...`. She attempted inference using standard permutations but received only `Garbage` because the correct permutation is derived from non-public parameters.
4. **Bob's Success**: Bob used the shared HMAC key to verify integrity and re-derived the identical pipeline. Decryption succeeded, recovering the original message.

---

## ⚖️ Security Analysis
*For a detailed theoretical analysis, refer to the [KD-DCP_Research_Report.docx](KD-DCP_Research_Report.docx) or the technical [DOCUMENTATION.md](DOCUMENTATION.md).*

- **Inference Complexity**: Adversaries must solve a "Protocol Identification" problem before cryptanalysis can even begin.
- **Hybrid Security**: Even if one primitive (e.g., RSA) is compromised, the remaining layers of the pipeline (ECC/AES) maintain security.
- **HMAC Enforcement**: Any tampering by Mallory results in a `PermissionError: INTEGRITY BREACH`, causing Bob to reject the packet immediately.
