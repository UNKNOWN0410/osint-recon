# 🔍 OSINT Reconnaissance Framework

A modular, CLI-based Open Source Intelligence (OSINT) tool for passive reconnaissance and attack surface discovery.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

## 🎯 Features

- **Passive Reconnaissance**: No direct target interaction (ghost mode)
- **Google Dorking**: Advanced search operators for exposed assets
- **Multiple Search Types**:
  - 📄 Document discovery (PDFs, Office files, spreadsheets)
  - ⚙️ Configuration file exposure (.env, config files)
  - 💾 Backup file detection (SQL dumps, .bak files)
  - 🔐 Admin panel enumeration
- **SQLite Database**: Persistent storage with ACID transactions
- **Risk Classification**: Automatic severity scoring (Low/Medium/High/Critical)
- **Rich CLI**: Beautiful terminal interface with colored output
- **Modular Architecture**: Easy to extend with new modules

---

## 📋 Prerequisites

- **Python 3.8+**
- **Serper.dev API Key** (free tier: 2,500 searches/month)
- Linux/macOS/Windows with WSL

---

## 🚀 Quick Start

### 1. Clone Repository
```bash
git clone https://github.com/YOUR_USERNAME/osint-recon.git
cd osint-recon
```

### 2. Set Up Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure API Key
```bash
cp config.yaml.example config.yaml
nano config.yaml  # Add your Serper.dev API key
```

Get your free API key: [https://serper.dev](https://serper.dev)

### 5. Initialize Database

The database is created automatically on first run.

---

## 💻 Usage

### Scan a Domain
```bash
# Full scan (all modules)
python3 cli.py scan example.com

# Specific scan types
python3 cli.py scan example.com --type files      # Just documents
python3 cli.py scan example.com --type configs    # Just config files
python3 cli.py scan example.com --type backups    # Just backups
python3 cli.py scan example.com --type admin      # Just admin panels
```

### View Findings
```bash
# List all findings
python3 cli.py list

# Filter by domain
python3 cli.py list --domain example.com

# Limit results
python3 cli.py list --limit 20
```

### View Detailed Information
```bash
# Show specific finding details
python3 cli.py show 1

# View statistics
python3 cli.py stats
python3 cli.py stats --domain example.com
```

---

## 📁 Project Structure
```
osint-recon/
├── core/                    # Reconnaissance modules
│   ├── __init__.py
│   └── google_dorks.py      # Main OSINT engine
│
├── database/                # Data persistence layer
│   ├── __init__.py
│   ├── schema.sql           # Database schema
│   ├── handler.py           # Data access layer
│   └── models.py            # Data models
│
├── intelligence/            # Analysis layer (Phase 2)
│   └── __init__.py
│
├── utils/                   # Utility functions
│   └── __init__.py
│
├── cli.py                   # Main CLI interface
├── config.yaml.example      # Configuration template
├── requirements.txt         # Python dependencies
└── README.md               # This file
```

---

## 🔒 Legal & Ethical Use

### ✅ Permitted Use Cases

- Bug bounty programs (within scope)
- Authorized penetration testing
- Security audits on owned/authorized assets
- Educational purposes
- Red team exercises (with permission)

### ⚠️ Important Warnings

- **Discovery ≠ Access**: Finding exposed files doesn't authorize accessing them
- **Respect scope**: Only scan domains you own or have explicit permission to test
- **Rate limiting**: Be respectful to APIs and target infrastructure
- **Legal compliance**: Follow all applicable laws in your jurisdiction

**This tool is for legal security research only. Misuse may violate laws including CFAA (US), Computer Misuse Act (UK), and similar legislation worldwide.**

---

## 🛠️ Configuration

### API Rate Limiting
```yaml
search_api:
  rate_limit_delay: 1.5  # Increase for slower, more polite scanning
  max_results_per_query: 5  # Reduce to conserve API quota
```

### Module Configuration
```yaml
modules:
  google_dorks:
    enabled: true
    file_types: ["pdf", "doc", "xls"]  # Customize file types
    search_configs: false  # Disable config search
```

---

## 📊 Example Output
```
╔═══════════════════════════════════════════════════════╗
║                                                       ║
║         OSINT Reconnaissance Framework v1.0          ║
║              Passive Intelligence Gathering          ║
║                                                       ║
╚═══════════════════════════════════════════════════════╝

[*] Searching for PDF files on example.com...
  [+] Found: Financial Report 2024...
  [+] Found: User Manual v3.2...
[✓] Found 10 PDF file(s)

[*] Searching for exposed config files on example.com...
  [!] HIGH RISK: .env file detected...
[✓] Found 2 exposed config(s)
```

---

## 🚧 Roadmap

### Phase 2: Intelligence Layer
- [ ] Advanced risk scoring engine
- [ ] Finding correlation analysis
- [ ] Automated deduplication
- [ ] PDF report generation

### Phase 3: Additional Modules
- [ ] Subdomain enumeration
- [ ] WHOIS intelligence
- [ ] GitHub credential search
- [ ] Certificate transparency logs
- [ ] Wayback Machine integration

### Phase 4: Automation
- [ ] Scheduled scanning (cron)
- [ ] Email/Slack alerting
- [ ] RESTful API
- [ ] Web dashboard

---

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

- **Serper.dev**: Search API provider
- **Rich**: Terminal formatting library
- Built as a learning project for ethical hacking and OSINT techniques

---

## 📧 Contact

Project Maintainer: [Your Name]
- GitHub: [@yourusername](https://github.com/yourusername)
- Email: your.email@example.com

---

## ⚠️ Disclaimer

This tool is provided for educational and authorized security testing purposes only. Users are responsible for ensuring their use complies with all applicable laws and regulations. The authors assume no liability for misuse or damage caused by this software.

**USE AT YOUR OWN RISK**
