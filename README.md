# 🔍 OSINT Reconnaissance Framework

A modular, CLI-based Open Source Intelligence (OSINT) tool for passive reconnaissance and attack surface discovery.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

## 🎯 Features

- **Passive Reconnaissance**: no direct target interaction (ghost mode)
- **Google Dorking** (Serper.dev): exposed documents, configs, backups, admin panels
- **Subdomain Enumeration**: certificate transparency logs (crt.sh) + optional DNS brute-force
- **Wayback Machine harvesting**: archived URLs with attack-surface filtering
- **Risk Scoring Engine**: keyword/pattern-based severity (low → critical) with explanations
- **SQLite storage**: ACID transactions, built-in deduplication
- **Markdown reports**: per-domain intelligence reports with correlation
- **Rich CLI**: colored tables, panels, and clean logging
- **Packaged & tested**: `pip install`, pytest suite

---

## 🚀 Quick Start

```bash
git clone https://github.com/UNKNOWN0410/osint-recon.git
cd osint-recon
python3 -m venv venv && source venv/bin/activate
pip install -e .
cp config.yaml.example config.yaml   # add your Serper.dev API key (https://serper.dev)
```

## 💻 Usage

```bash
# Scan a domain (subdomains + wayback + dorks)
osint-recon scan example.com

# Targeted scans
osint-recon scan example.com --type subdomains
osint-recon scan example.com --type wayback
osint-recon scan example.com --type files       # docs (pdf, docx, xls…)
osint-recon scan example.com --type configs     # .env, config files
osint-recon scan example.com --type backups     # SQL dumps, .bak, archives
osint-recon scan example.com --type admin       # admin/login panels

# Intelligence
osint-recon list                      # findings (add --domain, --risk, --limit)
osint-recon show 12                   # full details of finding #12
osint-recon stats --domain example.com
osint-recon subdomains example.com
osint-recon urls example.com --interesting
osint-recon report example.com        # markdown report → reports/
```

Also works directly: `python3 cli.py scan example.com`

## 📁 Project Structure

```
osint-recon/
├── core/
│   ├── google_dorks.py      # Serper.dev dork engine
│   ├── subdomain_enum.py    # crt.sh + DNS resolution
│   ├── wayback.py           # Wayback CDX harvester
│   └── risk.py              # risk scoring engine
├── database/
│   ├── schema.sql           # findings / subdomains / archived_urls
│   ├── handler.py           # data access layer (dedupe, transactions)
│   └── models.py            # typed data models
├── intelligence/
│   └── report.py            # correlation + markdown reports
├── utils/
│   ├── config.py            # config loading with defaults
│   └── logging_setup.py     # console + file logging
├── tests/                   # pytest suite (15 tests)
├── cli.py                   # CLI entry point
├── config.yaml.example
└── pyproject.toml           # packaging
```

## ⚙️ Configuration

```yaml
modules:
  subdomain_enum:
    crt_sh_timeout: 40     # crt.sh can be slow — hard timeout
    wordlist: ""           # optional brute-force wordlist path
  wayback:
    max_urls: 5000
```

## 🔒 Legal & Ethical Use

- **Permitted**: bug bounty programs (in scope), authorized pentests, audits of owned assets, education, red-team with permission
- **Discovery ≠ Access**: finding an exposed file does not authorize accessing it
- **Respect scope & rate limits**: only scan what you own or are authorized to test

**For authorized security research only. Misuse may violate laws including CFAA (US), Computer Misuse Act (UK), and similar legislation worldwide.**

## 📝 License

MIT — see [LICENSE](LICENSE).
