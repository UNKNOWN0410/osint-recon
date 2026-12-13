# 🔍 OSINT Reconnaissance Framework

A modular, CLI-based Open Source Intelligence (OSINT) tool for passive reconnaissance and attack surface discovery.

![demo: scan --diff, --txt export, findings](docs/demo.gif)

[![tests](https://github.com/UNKNOWN0410/osint-recon/actions/workflows/tests.yml/badge.svg)](https://github.com/UNKNOWN0410/osint-recon/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

## 🎯 Features

- **Passive by default**: `scan` never touches the target. Active steps (`probe`, `fuzz`, `js`, `nuclei`) are separate commands that refuse to run without `--authorized`
- **Google Dorking** (Serper.dev): exposed documents, configs, backups, admin panels
- **Subdomain Enumeration from 5 passive sources**: crt.sh, certspotter, HackerTarget, AlienVault OTX and VirusTotal (last two need a key), merged and deduplicated, **with the source of every result recorded**
- **Wayback Machine harvesting**: archived URLs with attack-surface filtering
- **Evidence-based risk findings**: each one names the concrete thing it saw:
  - archived URLs whose path ends in `.env`, `.bak`, `.sql` or `.git`
  - `?url=`, `?redirect=`, `?next=`… (SSRF / open redirect) and `?file=`, `?path=`… (LFI) parameters, matched by exact name
  - admin / staging / dev / internal hostnames, matched by whole label (`device.x.com` is not `dev`)
  - **subdomain takeover candidates**: a CNAME to a claimable service (S3, GitHub Pages, Heroku, Azure…) whose target is NXDOMAIN, checked over DNS-over-HTTPS so it stays passive
- **Ports + CVEs (passive)**: open ports and software per IP from Shodan InternetDB (no key), candidate CVEs ranked by **CISA KEV** (exploited in the wild) and **FIRST EPSS** (exploit likelihood). One finding per CVE across IPs, top 15 only, so an old Apache does not bury you in 147 version guesses. Exposed RDP/SMB/databases/Docker API flagged
- **DNS + email security (passive)**: records over DNS-over-HTTPS, RDAP registration (registrar, dates, DNSSEC), and spoofing checks: missing/weak SPF, missing DMARC or `p=none`, plus no-CAA and soon-expiring domains. A failed lookup is never reported as a missing record
- **Lookalike domains**: `scan --type lookalike` generates typo, keyboard, homoglyph (incl. IDN), hyphen, keyword and TLD-swap variants and checks which are registered (passive DNS); ones with mail servers or registered recently rank higher, ones on the target's own nameservers are marked as defensive
- **Change tracking**: `scan --diff` shows subdomains and URLs that are new since the last scan
- **Active stage (opt-in)**: `probe` finds live web hosts with httpx (status, title, tech, optional `--screenshots` embedded in the report); `fuzz` finds hidden paths with ffuf (rate-limited, auto-calibrated, time-capped; `.git`, `.env`, backups, admin panels scored higher); `nuclei` runs templates on them (no dos/fuzz/intrusive, rate-limited). Hosts resolving to private/internal IPs are dropped, and per-program out-of-scope patterns are honoured. [Real run against a local OWASP Juice Shop](docs/lab-demo/juice-shop-report.md): exposed `/ftp` listing and Prometheus `/metrics` found
- **JS recon (active)**: `js` downloads the same-site JavaScript of live hosts and extracts API endpoints (template-literal aware) and leaked secrets (AWS, GitHub, Slack, Stripe, private keys, JWTs, high-entropy assignments). Secrets are stored masked. 83 endpoints from Juice Shop's bundle, `/rest/admin` flagged
- **Web dashboard**: `osint-recon web` serves domains, findings, scans (live logs), screenshots and every tool from a browser; built to run on a Raspberry Pi behind Tailscale ([deploy/](deploy/osint-recon-web.service)). Password + CSRF + lockout, active tools need an "authorized" tick checked server-side
- **Recon monitor**: `monitor` re-scans a watch list from cron, sends Telegram alerts on new subdomains / exposed files, and probes + nuclei-scans only the *new* hosts of domains you mark `active`
- **Pipeline-friendly output**: `--txt` (one host per line) and `--json`, ready for `httpx` / `nuclei`
- **SQLite storage**: ACID transactions, built-in deduplication, scan history
- **Markdown reports**: per-domain intelligence reports with correlation ([sample](docs/sample-report.md))
- **Packaged & tested**: `pipx install`, pytest suite on Python 3.10–3.14 in CI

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
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | `monitor` alerts | optional, alerts go to the log without them |

`probe` / `nuclei` need ProjectDiscovery's [httpx](https://github.com/projectdiscovery/httpx) and [nuclei](https://github.com/projectdiscovery/nuclei) (Kali: `apt install httpx-toolkit nuclei`, then `nuclei -update-templates`). `fuzz` needs [ffuf](https://github.com/ffuf/ffuf) + a wordlist (Kali: `apt install ffuf seclists`); `--screenshots` needs Chromium (`apt install chromium`).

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

# Active stage: ONLY on assets you own or that are in scope of a program you're on
osint-recon probe example.com --authorized        # httpx-toolkit on stored subdomains
osint-recon probe example.com --authorized --screenshots   # + a PNG of each live host
osint-recon fuzz example.com --authorized         # ffuf: hidden paths on the live hosts
osint-recon js example.com --authorized           # endpoints + leaked secrets in their JavaScript
osint-recon nuclei example.com --authorized       # nuclei on the live hosts found
osint-recon report example.com                    # report now includes live hosts

# Passive extras (part of "full" except lookalike)
osint-recon scan example.com --type dns           # SPF/DMARC/DKIM/CAA, RDAP registration
osint-recon scan example.com --type ports         # InternetDB ports + KEV/EPSS-ranked CVEs
osint-recon scan example.com --type lookalike     # registered typosquats

# Dashboard (pip install "osint-recon[web]")
osint-recon web --hash-password                   # put the output in OSINT_WEB_PASSWORD_HASH
osint-recon web --listen "127.0.0.1:8088 100.x.y.z:8088"   # localhost + your Tailscale IP only

# Monitoring (cron): watchlist.txt has one domain per line, "domain active" to probe new hosts
osint-recon monitor --telegram-test               # check TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID
osint-recon monitor --watchlist watchlist.txt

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
│   ├── active.py            # httpx / ffuf / nuclei wrappers + scope guard rails
│   ├── monitor.py           # watch list re-scan, Telegram alerts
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
├── tests/                   # pytest suite (90 tests; fixtures are real tool/API output: Juice Shop, InternetDB, EPSS, KEV, DoH, RDAP)
├── docs/sample-report.md    # real report output
├── docs/lab-demo/           # probe + fuzz + nuclei report from a Juice Shop lab, with screenshot
├── web/                     # Flask dashboard (templates, background scan jobs)
├── deploy/                  # systemd user service for the Pi
├── .github/workflows/       # CI: pytest on Python 3.10–3.14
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
active:
  rate_limit: 10           # requests/second for httpx, ffuf and nuclei
  headers: ["X-Bug-Bounty: yourhandle"]   # many programs require an identifying header
  exclude:                 # out-of-scope hosts per domain (fnmatch patterns)
    example.com: ["legacy.*", "*.corp.example.com"]
```

## 🔒 Legal & Ethical Use

- **Permitted**: bug bounty programs (in scope), authorized pentests, audits of owned assets, education, red-team with permission
- **Discovery ≠ Access**: finding an exposed file does not authorize accessing it
- **Respect scope & rate limits**: only scan what you own or are authorized to test

**For authorized security research only. Misuse may violate laws including CFAA (US), Computer Misuse Act (UK), and similar legislation worldwide.**

## 📝 License

MIT — see [LICENSE](LICENSE).
