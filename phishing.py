#!/usr/bin/env python3
"""
Phishing Detection System
Kali Linux / Python 3
Author: Security Research Tool
"""

import re
import sys
import ssl
import json
import socket
import urllib.parse
import urllib.request
import ipaddress
from datetime import datetime
from collections import Counter

# ─── Optional imports (install via pip) ───────────────────────────────────────
try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import tldextract
    TLD_AVAILABLE = True
except ImportError:
    TLD_AVAILABLE = False

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    import numpy as np
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

# ─── ANSI Colors ──────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"


# ─── Phishing Indicator Weights ───────────────────────────────────────────────
WEIGHTS = {
    "ip_address_url":          10,
    "long_url":                 5,
    "shortening_service":       8,
    "at_symbol":               10,
    "double_slash_redirect":    7,
    "prefix_suffix_dash":       6,
    "subdomain_count":          5,
    "https_missing":            8,
    "domain_age_new":           7,
    "suspicious_tld":           9,
    "brand_name_in_subdomain":  8,
    "excessive_dots":           5,
    "hex_encoding":             9,
    "port_in_url":              7,
    "suspicious_keywords":      8,
    "typosquatting":            9,
    "free_hosting":             6,
    "multiple_redirects":       7,
}

# ─── Known Datasets ───────────────────────────────────────────────────────────
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "buff.ly",
    "adf.ly", "short.link", "cutt.ly", "rb.gy", "is.gd", "v.gd",
    "shorturl.at", "tiny.cc", "snipurl.com", "tr.im", "cli.gs",
}

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".pw", ".cc",
    ".top", ".click", ".link", ".online", ".site", ".info",
    ".biz", ".ws", ".su", ".icu", ".buzz",
}

FREE_HOSTING = {
    "weebly.com", "wix.com", "000webhost.com", "freehostia.com",
    "x10hosting.com", "byethost.com", "hostinger.com",
    "netlify.app", "github.io", "glitch.me", "repl.co",
    "vercel.app", "web.app", "firebaseapp.com",
}

LEGITIMATE_BRANDS = [
    "paypal", "apple", "amazon", "google", "facebook", "microsoft",
    "netflix", "instagram", "twitter", "linkedin", "ebay", "chase",
    "wellsfargo", "bankofamerica", "citibank", "usbank", "irs",
    "fedex", "ups", "dhl", "whatsapp", "dropbox", "adobe",
]

PHISHING_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "password", "credential", "authenticate",
    "wallet", "recovery", "suspended", "urgent", "alert", "notice",
    "unusual", "activity", "validate", "submit", "access",
]


# ─────────────────────────────────────────────────────────────────────────────
class FeatureExtractor:
    """Extracts numeric features from a URL for ML or rule-based scoring."""

    def __init__(self, url: str):
        self.url = url.strip()
        self.parsed = urllib.parse.urlparse(self.url)
        self.domain = self.parsed.netloc.lower()
        self.path = self.parsed.path.lower()
        self.features: dict[str, int] = {}

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _is_ip(self) -> bool:
        host = self.domain.split(":")[0]
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _get_tld(self) -> str:
        if TLD_AVAILABLE:
            ext = tldextract.extract(self.url)
            return f".{ext.suffix}" if ext.suffix else ""
        parts = self.domain.split(".")
        return f".{parts[-1]}" if parts else ""

    def _subdomain_count(self) -> int:
        if TLD_AVAILABLE:
            ext = tldextract.extract(self.url)
            return len(ext.subdomain.split(".")) if ext.subdomain else 0
        parts = self.domain.split(".")
        return max(0, len(parts) - 2)

    def _brand_in_subdomain(self) -> bool:
        if TLD_AVAILABLE:
            ext = tldextract.extract(self.url)
            sub = ext.subdomain.lower()
            registered = ext.registered_domain.lower().split(".")[0]
        else:
            parts = self.domain.split(".")
            sub = ".".join(parts[:-2]) if len(parts) > 2 else ""
            registered = parts[-2] if len(parts) >= 2 else ""
        return any(brand in sub and brand not in registered
                   for brand in LEGITIMATE_BRANDS)

    def _domain_age_days(self) -> int | None:
        if not WHOIS_AVAILABLE:
            return None
        try:
            w = whois.whois(self.domain)
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                return (datetime.now() - creation).days
        except Exception:
            pass
        return None

    def _check_https_cert(self) -> bool:
        host = self.domain.split(":")[0]
        port = int(self.domain.split(":")[1]) if ":" in self.domain else 443
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(socket.create_connection((host, port), timeout=4),
                                 server_hostname=host):
                return True
        except Exception:
            return False

    # ── Feature Checks ───────────────────────────────────────────────────────

    def extract(self) -> dict[str, int]:
        f = self.features

        f["ip_address_url"]         = int(self._is_ip())
        f["long_url"]               = int(len(self.url) > 75)
        f["shortening_service"]     = int(any(s in self.domain for s in SHORTENERS))
        f["at_symbol"]              = int("@" in self.url)
        f["double_slash_redirect"]  = int(self.url.rfind("//") > 7)
        f["prefix_suffix_dash"]     = int("-" in self.domain)
        f["subdomain_count"]        = int(self._subdomain_count() > 2)
        f["https_missing"]          = int(self.parsed.scheme != "https")
        f["suspicious_tld"]         = int(self._get_tld() in SUSPICIOUS_TLDS)
        f["brand_name_in_subdomain"]= int(self._brand_in_subdomain())
        f["excessive_dots"]         = int(self.url.count(".") > 5)
        f["hex_encoding"]           = int(bool(re.search(r"%[0-9a-fA-F]{2}", self.url)))
        f["port_in_url"]            = int(bool(re.search(r":\d{2,5}(/|$)", self.domain)))
        f["suspicious_keywords"]    = int(sum(kw in self.url.lower()
                                              for kw in PHISHING_KEYWORDS) >= 2)
        f["typosquatting"]          = int(self._check_typosquatting())
        f["free_hosting"]           = int(any(fh in self.domain for fh in FREE_HOSTING))

        age = self._domain_age_days()
        f["domain_age_new"]         = int(age is not None and age < 180)

        return f

    def _check_typosquatting(self) -> bool:
        domain_core = self.domain.split(".")[0] if "." in self.domain else self.domain
        for brand in LEGITIMATE_BRANDS:
            if brand == domain_core:
                continue
            # Simple Levenshtein distance
            if _levenshtein(domain_core, brand) <= 2 and len(domain_core) > 4:
                return True
        return False


# ─── Utilities ────────────────────────────────────────────────────────────────

def _levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, n + 1):
            temp = dp[j]
            if a[i-1] == b[j-1]:
                dp[j] = prev
            else:
                dp[j] = 1 + min(prev, dp[j], dp[j-1])
            prev = temp
    return dp[n]


# ─── Scorer ───────────────────────────────────────────────────────────────────

class PhishingScorer:
    MAX_SCORE = sum(WEIGHTS.values())

    def score(self, features: dict[str, int]) -> tuple[int, float]:
        raw = sum(WEIGHTS.get(k, 0) * v for k, v in features.items())
        pct = round((raw / self.MAX_SCORE) * 100, 1)
        return raw, pct

    @staticmethod
    def verdict(pct: float) -> tuple[str, str]:
        if pct >= 60:
            return "PHISHING", C.RED
        elif pct >= 35:
            return "SUSPICIOUS", C.YELLOW
        else:
            return "LIKELY SAFE", C.GREEN


# ─── Reporter ─────────────────────────────────────────────────────────────────

class Reporter:
    def __init__(self, url: str, features: dict[str, int], raw: int, pct: float):
        self.url = url
        self.features = features
        self.raw = raw
        self.pct = pct
        self.verdict, self.color = PhishingScorer.verdict(pct)

    def print_report(self):
        w = 60
        bar_filled = int(self.pct / 100 * 40)
        bar = "█" * bar_filled + "░" * (40 - bar_filled)

        print(f"\n{C.BOLD}{'─'*w}{C.RESET}")
        print(f"{C.BOLD}  PHISHING DETECTION REPORT{C.RESET}")
        print(f"{'─'*w}")
        print(f"  URL     : {C.CYAN}{self.url[:70]}{C.RESET}")
        print(f"  Score   : {self.raw}/{PhishingScorer.MAX_SCORE}  ({self.pct}%)")
        print(f"  Risk    : {bar}  {self.pct}%")
        print(f"  Verdict : {self.color}{C.BOLD}{self.verdict}{C.RESET}")
        print(f"{'─'*w}")

        triggered = {k: v for k, v in self.features.items() if v}
        if triggered:
            print(f"\n  {C.BOLD}Triggered Indicators:{C.RESET}")
            for k, _ in triggered.items():
                label = k.replace("_", " ").title()
                weight = WEIGHTS.get(k, 0)
                print(f"    {C.RED}▶{C.RESET} {label:<35} (+{weight})")
        else:
            print(f"\n  {C.GREEN}No suspicious indicators found.{C.RESET}")

        print(f"{'─'*w}\n")

    def to_json(self) -> str:
        return json.dumps({
            "url": self.url,
            "score": self.raw,
            "max_score": PhishingScorer.MAX_SCORE,
            "risk_percent": self.pct,
            "verdict": self.verdict,
            "indicators": self.features,
        }, indent=2)


# ─── Batch Scanner ────────────────────────────────────────────────────────────

def scan_url(url: str, json_out: bool = False) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    extractor = FeatureExtractor(url)
    features  = extractor.extract()
    scorer    = PhishingScorer()
    raw, pct  = scorer.score(features)
    reporter  = Reporter(url, features, raw, pct)
    if json_out:
        print(reporter.to_json())
    else:
        reporter.print_report()
    return {"url": url, "pct": pct, "verdict": reporter.verdict}


def scan_file(filepath: str, json_out: bool = False):
    try:
        with open(filepath) as f:
            urls = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"{C.RED}File not found: {filepath}{C.RESET}")
        return

    results = []
    print(f"\n{C.BOLD}Scanning {len(urls)} URLs...{C.RESET}\n")
    for url in urls:
        r = scan_url(url, json_out)
        results.append(r)

    # Summary
    counts = Counter(r["verdict"] for r in results)
    print(f"\n{C.BOLD}{'─'*40}")
    print("BATCH SUMMARY")
    print(f"{'─'*40}{C.RESET}")
    print(f"  Total     : {len(results)}")
    print(f"  {C.RED}Phishing  : {counts.get('PHISHING', 0)}{C.RESET}")
    print(f"  {C.YELLOW}Suspicious: {counts.get('SUSPICIOUS', 0)}{C.RESET}")
    print(f"  {C.GREEN}Safe      : {counts.get('LIKELY SAFE', 0)}{C.RESET}\n")


# ─── Interactive Mode ─────────────────────────────────────────────────────────

def interactive_mode():
    banner = f"""
{C.CYAN}{C.BOLD}
  ██████╗ ██╗  ██╗██╗███████╗██╗  ██╗
  ██╔══██╗██║  ██║██║██╔════╝██║  ██║
  ██████╔╝███████║██║███████╗███████║
  ██╔═══╝ ██╔══██║██║╚════██║██╔══██║
  ██║     ██║  ██║██║███████║██║  ██║
  ╚═╝     ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝
  Phishing Detection System v1.0
  ─────────────────────────────────────
  Type a URL to scan, or 'quit' to exit
{C.RESET}"""
    print(banner)
    while True:
        try:
            url = input(f"{C.BOLD}Enter URL > {C.RESET}").strip()
            if url.lower() in ("quit", "exit", "q"):
                print("Exiting.")
                break
            if url:
                scan_url(url)
        except KeyboardInterrupt:
            print("\nExiting.")
            break


# ─── CLI Entry Point ──────────────────────────────────────────────────────────

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="Phishing Detection System",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  python3 phishing_detector.py -u https://paypa1-secure.tk/login
  python3 phishing_detector.py -f urls.txt
  python3 phishing_detector.py -u http://bit.ly/abc123 --json
  python3 phishing_detector.py --interactive
        """
    )
    parser.add_argument("-u", "--url",   help="Single URL to scan")
    parser.add_argument("-f", "--file",  help="File containing URLs (one per line)")
    parser.add_argument("--json",        action="store_true", help="Output as JSON")
    parser.add_argument("--interactive", action="store_true", help="Interactive mode")

    args = parser.parse_args()

    if args.interactive or (not args.url and not args.file):
        interactive_mode()
    elif args.url:
        scan_url(args.url, args.json)
    elif args.file:
        scan_file(args.file, args.json)


if __name__ == "__main__":
    main()
