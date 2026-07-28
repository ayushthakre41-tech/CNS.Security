# E2EE Security Evaluator & Metadata Leakage Analysis System

An academic cybersecurity simulation framework and live auditing dashboard designed to evaluate **End-to-End Encryption (E2EE)** implementations, intercept network traffic to detect **Exposed Metadata**, simulate **Side-Channel Traffic Reconstruction Attacks**, and compute mathematical **Confidentiality Audit Scores**.

---

## 1. Project Synopsis & Aim

> *"A secure messaging application claims to provide End-to-End Encryption (E2EE), but users suspect that messages may still be intercepted or reconstructed by unauthorized entities. As a cybersecurity analyst, evaluate the encryption workflow, analyze network traffic for exposed metadata, and determine whether true End-to-End Confidentiality is achieved."*

Traditional secure messaging applications successfully protect the *content* of messages using authenticated encryption (such as AES-256-GCM). However, standard transport layers (TCP/IP) still require unencrypted packet headers (IP addresses, port numbers, packet sizes, timestamps) to route data over the internet. This project demonstrates how passive eavesdroppers can reconstruct user identities, estimate plaintext message lengths, and infer conversation patterns without ever breaking the underlying ciphertext.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph ClientSide ["Client Cryptographic Layer"]
        Sender["sender.py (Sender Client)"]
        Receiver["receiver.py (Receiver Client)"]
        Crypto["encryption.py (AES-256-GCM + PBKDF2)"]
        
        Sender -->|"1. Derive Key & Encrypt"| Crypto
        Crypto -->|"2. Return Salt, Nonce, Tag, Ciphertext"| Sender
        Receiver -->|"5. Decrypt & Verify Tag"| Crypto
        Crypto -->|"6. Output Plaintext"| Receiver
    end

    subgraph ServerSide ["Untrusted Relay Layer (Flask)"]
        Queue[("In-Memory Message Store")]
        API_Send["POST /send"]
        API_Recv["GET /receive"]
        
        Sender -->|"3. Transmit Wire Payload"| API_Send
        API_Send --> Queue
        Queue --> API_Recv
        API_Recv -->|"4. Retrieve Encrypted Payload"| Receiver
    end

    subgraph AuditSide ["Auditor & Security Engine"]
        Sniffer["packet_capture.py (Scapy / Simulated Dual Mode)"]
        CSV[("reports/captured_packets.csv")]
        Analyzer["metadata_analyzer.py (Pandas & Side-Channel Engine)"]
        SecEngine["security_engine.py (Confidentiality Scoring)"]
        PDFGen["pdf_generator.py (ReportLab Auditor)"]
        Dashboard["dashboard/templates/index.html (SOC UI + Chart.js)"]
        
        API_Send & API_Recv -.->|"Passive Sniff TCP Port 5000"| Sniffer
        Sniffer -->|"Log Headers & Packet Sizes"| CSV
        CSV -->|"Compute Statistical Distributions"| Analyzer
        Analyzer & CSV -->|"Assess Risk & Scores"| SecEngine
        SecEngine & Analyzer -->|"Render Live Dashboard & Charts"| Dashboard
        SecEngine & Analyzer -->|"Compile PDF Report"| PDFGen
    end
```

---

## 3. Installation Guide

### Prerequisites
- Python 3.9 or higher
- Optional: **Npcap** / **WinPcap** for raw socket sniffing on Windows (If absent, system automatically falls back to **Simulated Transaction Mode** without interrupting execution).

### Installation Steps
1. Navigate to project root:
   ```powershell
   cd d:\SecurityApp
   ```
2. Create and activate virtual environment (optional):
   ```powershell
   python -m venv venv
   .\venv\Scripts\activate
   ```
3. Install required packages:
   ```powershell
   pip install -r requirements.txt
   ```

---

## 4. Execution Steps

### Running the Web Dashboard & Flask Server
To launch the backend server and open the SOC Cyber Dashboard:
```powershell
python server/app.py
```
Output:
```
[Server] Starting E2EE Auditor server on http://127.0.0.1:5000...
 * Running on http://127.0.0.1:5000/
```
Open browser to: **`http://127.0.0.1:5000/`**

### Running Standalone CLI Client Tools
You can also run command-line sender and receiver scripts while watching the dashboard update in real time:

1. **Sender Client (`client/sender.py`)**:
   ```powershell
   python client/sender.py --message "Confidential corporate report" --password "mysecretkey" --sender Alice --receiver Bob
   ```
2. **Receiver Client (`client/receiver.py`)**:
   ```powershell
   python client/receiver.py --password "mysecretkey" --receiver Bob
   ```
3. **Testing Invalid Passphrase / Tampered Payload**:
   ```powershell
   python client/receiver.py --password "wrongpassphrase" --receiver Bob
   ```
   *Output:* `[Receiver FAILED] Decryption failed: Integrity check failed or invalid passphrase.`

---

## 5. Viva Q&A Guide

### Q1: What is End-to-End Encryption (E2EE), and how does it differ from Point-to-Point Encryption (P2PE)?
**A:** E2EE encrypts data on the sender's device and decrypts it ONLY on the recipient's device. No intermediary node (including relay servers, ISPs, or cellular towers) holds the decryption keys. P2PE encrypts traffic between individual network hops (e.g. Client -> Server over HTTPS); the server decrypts the payload in memory, making plaintext accessible on the server.

### Q2: Why does E2EE fail to provide 100% Confidentiality on network wires?
**A:** Encryption only scrambles the message *payload*. The underlying transport protocols (TCP/IP) require unencrypted headers containing Source IP, Destination IP, Source/Destination Ports, and Frame Sizes to route packets. Furthermore, ciphertext byte count scales proportionally with plaintext length, enabling attackers to estimate message length.

### Q3: What AES mode is used in this project, and why?
**A:** We use **AES-256 in Galois/Counter Mode (GCM)**. GCM is an Authenticated Encryption with Associated Data (AEAD) mode providing both **Confidentiality** (encryption) and **Integrity/Authenticity** (via a 128-bit authentication tag). If any byte of ciphertext is modified in transit, tag validation fails and the payload is rejected.

### Q4: How does the Side-Channel Traffic Reconstruction attack work?
**A:** Without decrypting the payload, an attacker analyzes metadata parameters:
1. **Packet Size Correlation:** $L_{\text{plain}} \propto L_{\text{cipher}}$. Short packets indicate quick replies ("OK", "Yes"), while large packets indicate long text or attachments.
2. **Burst Timing:** Packet arrival timestamps disclose active typing sessions and working hours.
3. **Traffic Matrix:** Counting packet flows between specific IP addresses maps out social/organizational relationship networks.

### Q5: How can a messaging app prevent Metadata Leakage?
**A:**
1. **Cryptographic Padding (ISO/IEC 7816-4):** Pad all ciphertext packets to fixed uniform sizes (e.g. 1024 B).
2. **Anonymized Multi-Hop Routing (Tor / Mixnets):** Route packets through onion routers to strip IP header relationships.
3. **Dummy Cover Traffic:** Send fake periodic packets to obscure timing and frequency patterns.
