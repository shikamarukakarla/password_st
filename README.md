# Password Strength & Breach Analyzer

A lightweight Python security and data-analysis utility that evaluates password resilience using information entropy and checks exposure against the Have I Been Pwned (HIBP) k-Anonymity API without transmitting raw passwords.

## Features
- **Shannon Entropy Scoring:** Computes bit-level randomness across character sets.
- **Privacy-Preserving Breach Check:** Uses SHA-1 prefix (`k-Anonymity`) lookups so full passwords never leave the local machine.
- **Zero External Dependencies:** Built purely with Python's standard library (`math`, `re`, `hashlib`, `urllib`).

## Usage
```bash
python analyzer.py
```

## Run Tests
```bash
python test_analyzer.py
```
