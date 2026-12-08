# 🔍 OSINT Reconnaissance Framework

A modular, CLI-based Open Source Intelligence (OSINT) tool for passive reconnaissance and attack surface discovery.

![demo: scan --diff, --txt export, findings](docs/demo.gif)

[![tests](https://github.com/UNKNOWN0410/osint-recon/actions/workflows/tests.yml/badge.svg)](https://github.com/UNKNOWN0410/osint-recon/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

## 🎯 Features

- **Passive Reconnaissance**: no direct target interaction (ghost mode)
- **Google Dorking** (Serper.dev): exposed documents, configs, backups, admin panels
- **Subdomain Enumeration from 5 passive sources**: crt.sh, certspotter, HackerTarget, AlienVault OTX and VirusTotal (last two need a key), merged and deduplicated, **with the source of every result recorded**
- **Wayback Machine harvesting**: archived URLs with attack-surface filtering
- **Evidence-based risk findings**: each one names the concrete thing it saw:
  - archived URLs whose path ends in `.env`, `.bak`, `.sql` or `.git`
  - `?url=`, `?redirect=`, `?next=`… (SSRF / open redirect) and `?file=`, `?path=`… (LFI) parameters, matched by exact name
  - admin / staging / dev / internal hostnames, matched by whole label (`device.x.com` is not `dev`)
  - **subdomain takeover candidates**: a CNAME to a claimable service (S3, GitHub Pages, Heroku, Azure…) whose target is NXDOMAIN, checked over DNS-over-HTTPS so it stays passive
- **Change tracking**: `scan --diff` shows subdomains and URLs that are new since the last scan
- **Pipeline-friendly output**: `--txt` (one host per line) and `--json`, ready for `httpx` / `nuclei`
- **SQLite storage**: ACID transactions, built-in deduplication, scan history
- **Markdown reports**: per-domain intelligence reports with correlation ([sample](docs/sample-report.md))
- **Packaged & tested**: `pipx install`, pytest suite on Python 3.10–3.13 in CI

---

## 🚀 Quick Start

```bash
pipx install git+https://github.com/UNKNOWN0410/osint-recon.git
osint-recon scan example.com
```

A config file is optional. API keys can come from environment variables, which override `config.yaml`:

| Variable | Used for | Needed? |
|----------|----------|---------|
| `SERPER_API_KEY` | Google dorking via [Serper.dev](https://serper.dev) | optional, dorking is skipped without it |
| `VT_API_KEY` | VirusTotal subdomains | optional |
| `OTX_API_KEY` | AlienVault OTX passive DNS | optional |

For development:

```bash
git clone https://github.com/UNKNOWN0410/osint-recon.git
cd osint-recon
python3 -m venv venv && source venv/bin/activate
pip install -e ".[dev]" && pytest
cp config.yaml.example config.yaml   # optional
```

## 💻 Usage

```bash
# Scan a domain (subdomains + wayback + dorks)
osint-recon scan example.com

# What changed since the last scan? (new subdomains / URLs)
osint-recon scan example.com --diff
osint-recon scan example.com --diff --json    # for cron / monitoring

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

# Feed other tools
osint-recon subdomains example.com --txt | httpx -silent
osint-recon urls example.com --txt | nuclei -tags exposure
osint-recon list --domain example.com --risk high --json
```

Also works directly: `python3 cli.py scan example.com`

## 📁 Project Structure

```
osint-recon/
├── core/
│   ├── google_dorks.py      # Serper.dev dork engine
│   ├── subdomain_enum.py    # crt.sh, certspotter, HackerTarget, OTX, VirusTotal + DNS
│   ├── wayback.py           # Wayback CDX harvester
│   ├── evidence.py          # evidence rules: sensitive files, params, hosts, takeover
│   └── risk.py              # score → level, keyword scoring for dork results
├── database/
│   ├── schema.sql           # findings / subdomains / archived_urls / scans
│   ├── handler.py           # data access layer (dedupe, transactions)
│   └── models.py            # typed data models
├── intelligence/
│   └── report.py            # correlation + markdown reports
├── utils/
│   ├── config.py            # config loading with defaults
│   └── logging_setup.py     # console + file logging
├── tests/                   # pytest suite (35 tests)
├── docs/sample-report.md    # real report output
├── .github/workflows/       # CI: pytest on Python 3.10–3.13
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
    takeover_check: true   # DoH check of unresolved hosts for dangling CNAMEs
  wayback:
    max_urls: 5000
api_keys:
  virustotal: ""           # or VT_API_KEY
  otx: ""                  # or OTX_API_KEY
```

## 🔒 Legal & Ethical Use

- **Permitted**: bug bounty programs (in scope), authorized pentests, audits of owned assets, education, red-team with permission
- **Discovery ≠ Access**: finding an exposed file does not authorize accessing it
- **Respect scope & rate limits**: only scan what you own or are authorized to test

**For authorized security research only. Misuse may violate laws including CFAA (US), Computer Misuse Act (UK), and similar legislation worldwide.**

## 📝 License

MIT — see [LICENSE](LICENSE).
