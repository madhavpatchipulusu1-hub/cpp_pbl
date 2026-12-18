# CryptPulse

CryptPulse is a standalone, offline local security utility combining a C++17 CLI engine, a Python Flask bridge, and a self-contained web interface.

## Features

- **Password Strength Analyzer (NIST SP 800-63B-4):**
  - Evaluates entropy ($E = L \cdot \log_2 R$), character pool size, and estimated offline GPU brute-force crack time ($10^{10}$ guesses/sec).
  - Performs $O(1)$ case-insensitive whole-password blocklist lookups against `data/common_passwords.txt`.
  - Detects repeated characters, sequential runs, and keyboard walks.
  - Supports spaces and 64+ character passphrases without truncation, with no forced composition or expiry rules.
- **Password Generator:**
  - Uses `std::random_device` and `std::mt19937` with `std::shuffle`.
  - Configurable length (8–64), character classes, and ambiguous character exclusion (`0, O, l, 1, I`).
- **Classical Cipher Suite:**
  - **Caesar Cipher:** Encryption, decryption, and automated frequency-based shift cracking.
  - **Vigenère Cipher:** Repeating alphabetic keyword encryption/decryption preserving non-alphabetic characters.
  - **Rail Fence Cipher:** Configurable zigzag rail transposition (`rails >= 2`).
  - **A–Z Frequency Analysis:** Live letter-distribution chart for transformed output.

## Project Structure

```text
cryptpulse/
├── backend/
│   └── cryptpulse.cpp
├── data/
│   └── common_passwords.txt
├── templates/
│   └── index.html
├── server.py
└── README.md
```

## Build & Run

### 1. Compile the C++17 Backend

**Windows (MinGW / g++):**
```bash
g++ -std=c++17 -O2 -Wall backend/cryptpulse.cpp -o backend/cryptpulse.exe
```

**Linux / macOS:**
```bash
g++ -std=c++17 -O2 -Wall backend/cryptpulse.cpp -o backend/cryptpulse
```

### 2. Install Python Dependency & Launch

```bash
pip install flask
python server.py
```

Open `http://127.0.0.1:5000` in your browser. All processing runs locally with zero external network calls.

