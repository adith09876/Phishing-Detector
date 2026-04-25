cat > README.md << 'EOF'
# Phishing Detection System

A Python-based phishing URL detection tool built for Kali Linux.

## Features
- 17 phishing indicators with weighted scoring
- Single URL and batch file scanning
- Interactive terminal mode
- JSON output for automation
- WHOIS domain age checking
- Typosquatting detection

## Installation
```bash
pip3 install python-whois tldextract scikit-learn numpy --break-system-packages
```

## Usage
```bash
# Interactive mode
python3 phishing_detector.py --interactive

# Scan single URL
python3 phishing_detector.py -u https://suspicious-site.tk

# Scan file of URLs
python3 phishing_detector.py -f urls.txt

# JSON output
python3 phishing_detector.py -u https://site.com --json
```

## Legal Notice
For educational and authorized security research only.
EOF

