import math
import re
import hashlib
import urllib.request

def calculate_entropy(password: str) -> float:
    """Calculates password entropy in bits based on character pool size."""
    pool_size = 0
    if re.search(r"[a-z]", password):
        pool_size += 26
    if re.search(r"[A-Z]", password):
        pool_size += 26
    if re.search(r"\d", password):
        pool_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool_size += 32

    if pool_size == 0 or len(password) == 0:
        return 0.0
    return round(len(password) * math.log2(pool_size), 2)

def check_pwned_api(password: str) -> int:
    """Checks password against Have I Been Pwned k-Anonymity API safely."""
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Password-Audit-Tool"})
        with urllib.request.urlopen(req, timeout=5) as response:
            hashes = response.read().decode("utf-8").splitlines()
            for line in hashes:
                hash_suffix, count = line.split(":")
                if hash_suffix == suffix:
                    return int(count)
    except Exception:
        return -1  # API unreachable
    return 0

def evaluate_password(password: str) -> dict:
    entropy = calculate_entropy(password)
    breach_count = check_pwned_api(password)

    if breach_count > 0:
        rating = "CRITICAL (Found in Data Breaches)"
    elif entropy < 40:
        rating = "WEAK"
    elif entropy < 60:
        rating = "MODERATE"
    elif entropy < 80:
        rating = "STRONG"
    else:
        rating = "VERY STRONG"

    return {
        "length": len(password),
        "entropy_bits": entropy,
        "breach_count": breach_count,
        "rating": rating
    }

if __name__ == "__main__":
    print("=== Password Strength & Breach Analyzer ===")
    sample_pwd = input("Enter a test password to evaluate: ")
    result = evaluate_password(sample_pwd)
    print(f"\nLength       : {result['length']} characters")
    print(f"Entropy      : {result['entropy_bits']} bits")
    print(f"Breach Hits  : {result['breach_count'] if result['breach_count'] >= 0 else 'Offline'}")
    print(f"Final Rating : {result['rating']}")
