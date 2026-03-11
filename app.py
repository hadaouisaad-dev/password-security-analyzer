import re
import math
import hashlib
import urllib.request

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

BREACHED_FILE = "br_pwd.txt"

ENTROPY_VERY_WEAK = 28
ENTROPY_WEAK      = 36
ENTROPY_MEDIUM    = 60
ENTROPY_STRONG    = 80

COMMON_WORDS = [
    "password", "passwd", "pass", "admin", "user", "login",
    "welcome", "letmein", "monkey", "dragon", "master", "hello",
    "sunshine", "shadow", "superman", "batman", "trustno1",
    "qwerty", "azerty", "baseball", "football", "soccer", "iloveyou",
]

KEYBOARD_SEQUENCES = [
    "qwerty", "qwertz", "azerty", "asdfgh", "zxcvbn",
    "123456", "234567", "345678", "456789", "567890",
    "abcdef", "abcdefg", "fedcba",
]

LEET_MAP = str.maketrans("@310$5!|4", "aeiossilA")


# ──────────────────────────────────────────────
# Core Analysis Functions
# ──────────────────────────────────────────────

def check_rules(password):
    rules = {
        "length"   : len(password) >= 8,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digit"    : bool(re.search(r"[0-9]", password)),
        "special"  : bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", password)),
    }
    score = sum(rules.values())
    return rules, score


def calculate_entropy(password):
    charset = 0
    if any(c.islower() for c in password): charset += 26
    if any(c.isupper() for c in password): charset += 26
    if any(c.isdigit() for c in password): charset += 10
    if any(not c.isalnum() for c in password): charset += 32
    if charset == 0:
        return 0
    return round(len(password) * math.log2(charset), 2)


def detect_patterns(password):
    """
    Detects weak patterns that rule-based attacks (hashcat, john) exploit.
    """
    findings = []
    pwd_lower      = password.lower()
    pwd_normalized = pwd_lower.translate(LEET_MAP)

    # 1. Common dictionary words + leet normalization
    for word in COMMON_WORDS:
        if word in pwd_lower or word in pwd_normalized:
            findings.append(f"Contains common word or leet variant: '{word}'")
            break

    # 2. Keyboard walk sequences
    for seq in KEYBOARD_SEQUENCES:
        if seq in pwd_lower or seq[::-1] in pwd_lower:
            findings.append(f"Contains keyboard sequence: '{seq}'")
            break

    # 3. Repeated characters
    if re.search(r"(.)\1{2,}", password):
        findings.append("Contains repeated characters (e.g. 'aaa', '111')")

    # 4. Year / date patterns
    if re.search(r"(19|20)\d{2}", password):
        findings.append("Contains a year (date-based patterns are easily guessed)")
    if re.search(r"\b\d{2}[/\-]\d{2}[/\-]\d{2,4}\b", password):
        findings.append("Contains a date pattern (DD/MM/YYYY or similar)")

    # 5. Predictable Word+Numbers+Symbol padding
    if re.match(r"^[A-Za-z]+\d+[!@#$%^&*]?$", password):
        findings.append("Follows the predictable 'Word + Numbers + Symbol' pattern")

    return findings


def check_hibp(password):
    """
    k-anonymity check: only the first 5 chars of SHA-1 are sent.
    The full password never leaves the server.
    Returns (is_breached: bool | None, count: int)
    """
    sha1   = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    url    = f"https://api.pwnedpasswords.com/range/{prefix}"

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "PasswordAnalyzer/2.0"})
        with urllib.request.urlopen(req, timeout=5) as response:
            body = response.read().decode("utf-8")

        for line in body.splitlines():
            h, c = line.split(":")
            if h == suffix:
                return True, int(c)
        return False, 0

    except Exception:
        return None, 0


def check_breached_local(password):
    try:
        with open(BREACHED_FILE, "r") as f:
            for line in f:
                if password == line.strip():
                    return True
    except FileNotFoundError:
        pass
    return False


def evaluate_strength(score, entropy, breached, patterns):
    if breached:
        return "CRITICAL"
    penalized = entropy - len(patterns) * 10
    if penalized < ENTROPY_VERY_WEAK: return "VERY WEAK"
    if penalized < ENTROPY_WEAK:      return "WEAK"
    if penalized < ENTROPY_MEDIUM:    return "MEDIUM"
    if penalized < ENTROPY_STRONG:    return "STRONG"
    return "VERY STRONG"


def estimate_crack_time(entropy):
    """Estimates brute-force time at 10^10 attempts/sec (GPU cluster)."""
    seconds = (2 ** entropy) / 1e10
    if seconds < 1:          return "less than a second"
    if seconds < 60:         return f"{seconds:.1f} seconds"
    if seconds < 3600:       return f"{seconds/60:.1f} minutes"
    if seconds < 86400:      return f"{seconds/3600:.1f} hours"
    if seconds < 31536000:   return f"{seconds/86400:.1f} days"
    if seconds < 3.154e9:    return f"{seconds/31536000:.1f} years"
    return f"{seconds/3.154e9:.2e} millennia"


def build_advice(rules, breached, patterns):
    advice = []
    if breached:
        advice.append("This password was found in breach databases — change it immediately.")
    for p in patterns:
        advice.append(p)
    if not rules["length"]:    advice.append("Use at least 8 characters (12+ recommended).")
    if not rules["uppercase"]: advice.append("Add uppercase letters.")
    if not rules["lowercase"]: advice.append("Add lowercase letters.")
    if not rules["digit"]:     advice.append("Add numbers.")
    if not rules["special"]:   advice.append("Add special characters (!@#$%...).")
    return advice


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main HTML page."""
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    REST API endpoint.
    Expects JSON: { "password": "..." }
    Returns full analysis as JSON.
    """
    data     = request.get_json(silent=True)
    password = (data or {}).get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    # Run all checks
    rules, score   = check_rules(password)
    entropy        = calculate_entropy(password)
    patterns       = detect_patterns(password)
    crack_time     = estimate_crack_time(entropy)
    hibp_breached, hibp_count = check_hibp(password)

    if hibp_breached is None:
        # HIBP unreachable — fallback to local file
        breached   = check_breached_local(password)
        hibp_status = "api_error"
        hibp_count  = None
    else:
        breached    = hibp_breached
        hibp_status = "breached" if hibp_breached else "safe"

    strength = evaluate_strength(score, entropy, breached, patterns)
    advice   = build_advice(rules, breached, patterns)

    return jsonify({
        "length"     : len(password),
        "score"      : score,
        "entropy"    : entropy,
        "crack_time" : crack_time,
        "strength"   : strength,
        "rules"      : rules,
        "patterns"   : patterns,
        "hibp": {
            "status" : hibp_status,
            "count"  : hibp_count,
        },
        "advice"     : advice,
    })


# ──────────────────────────────────────────────

if __name__ == "__main__":
    print("\n  Starting Password Analyzer server...")
    print("  Open http://127.0.0.1:5000 in your browser\n")
    app.run(debug=True)
