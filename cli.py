#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool - Command Line Interface
Main entry point for the tool
"""

from __future__ import annotations

import argparse
import logging
import sys

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from core.google_dorks import GoogleDorks
from core.subdomain_enum import SubdomainEnumerator
from core.wayback import WaybackHarvester
from database.handler import DatabaseHandler
from intelligence.report import generate_markdown_report
from utils.config import load_config
from utils.logging_setup import setup_logging

console = Console()
log = logging.getLogger("osint_recon")


def display_banner() -> None:
    banner = """
    ╔═══════════════════════════════════════════════════════╗
    ║                                                       ║
    ║         OSINT Reconnaissance Framework v2.1          ║
    ║              Passive Intelligence Gathering          ║
    ║                                                       ║
    ╚═══════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def scan_domain(cfg, db, domain: str, scan_type: str = "full") -> None:
    """Run one or all scan modules against a domain."""
    modules = cfg.get("modules", {})

    if scan_type in ("full", "subdomains") and modules.get("subdomain_enum", {}).get("enabled", True):
        log.info("Phase: subdomain enumeration")
        SubdomainEnumerator(modules.get("subdomain_enum", {}), db).enumerate(domain)

    if scan_type in ("full", "wayback") and modules.get("wayback", {}).get("enabled", True):
        log.info("Phase: wayback harvesting")
        WaybackHarvester(modules.get("wayback", {}), db).harvest(domain)

    if scan_type in ("full", "files", "configs", "backups", "admin") \
            and modules.get("google_dorks", {}).get("enabled", True):
        log.info("Phase: google dorking")
        dorks = GoogleDorks(cfg, db)
        if scan_type == "files":
            for ft in modules["google_dorks"].get("file_types", []):
                dorks.search_files(domain, ft)
        elif scan_type == "configs":
            dorks.search_exposed_configs(domain)
        elif scan_type == "backups":
            dorks.search_backups(domain)
        elif scan_type == "admin":
            dorks.search_admin_panels(domain)
        elif scan_type == "full":
            dorks.full_scan(domain)

    console.print(f"\n[green]✓ Scan completed for {domain}[/green]")


def cmd_list(db, domain, limit, risk) -> None:
    findings = db.get_findings(target_domain=domain, risk_level=risk, limit=limit)
    if not findings:
        console.print("[yellow]No findings in database yet.[/yellow]")
        return

    table = Table(title=f"OSINT Findings{f' for {domain}' if domain else ''}", box=box.ROUNDED)
    table.add_column("ID", style="cyan", width=6)
    table.add_column("Domain", style="magenta", width=18)
    table.add_column("Type", style="green", width=16)
    table.add_column("Risk", style="yellow", width=10)
    table.add_column("Score", width=6)
    table.add_column("Summary", style="white", width=38)

    risk_style = {"low": "green", "medium": "yellow", "high": "red", "critical": "bold red"}
    for f in findings:
        table.add_row(
            str(f["id"]),
            f["target_domain"][:18],
            f["finding_type"][:16],
            f"[{risk_style.get(f['risk_level'], 'white')}]{f['risk_level']}[/]",
            str(f["risk_score"]),
            f["summary"][:38],
        )
    console.print(table)


def cmd_show(db, finding_id: int) -> None:
    finding = db.get_finding_with_details(finding_id)
    if not finding:
        console.print(f"[red]Finding #{finding_id} not found[/red]")
        return
    lines = [
        f"[bold]Domain:[/bold] {finding['target_domain']}",
        f"[bold]Type:[/bold] {finding['finding_type']}",
        f"[bold]Risk:[/bold] {finding['risk_level']} (score {finding['risk_score']})",
        f"[bold]Source:[/bold] {finding['source_module']}",
        f"[bold]Discovered:[/bold] {finding['timestamp']}",
        f"[bold]Summary:[/bold] {finding['summary']}",
        "",
        "[bold cyan]Details:[/bold cyan]",
    ]
    for key, value in finding["details"].items():
        lines.append(f"  [green]{key}:[/green] {value}")
    console.print(Panel("\n".join(lines), title=f"Finding #{finding_id}", border_style="cyan"))


def cmd_stats(db, domain) -> None:
    stats = db.get_stats(target_domain=domain)
    console.print(f"\n[bold cyan]Statistics{f' for {domain}' if domain else ''}[/bold cyan]")
    console.print(f"Total findings: [green]{stats['total']}[/green]")
    console.print(f"Subdomains: [green]{stats['subdomains']}[/green]")
    console.print(f"Archived URLs: [green]{stats['archived_urls']}[/green]")
    if stats["by_type"]:
        console.print("\n[bold]By Type:[/bold]")
        for ftype, count in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            console.print(f"  {ftype}: {count}")
    if stats["by_risk"]:
        console.print("\n[bold]By Risk Level:[/bold]")
        risk_style = {"low": "green", "medium": "yellow", "high": "red", "critical": "bold red"}
        for risk, count in sorted(stats["by_risk"].items(), key=lambda x: -x[1]):
            console.print(f"  [{risk_style.get(risk, 'white')}]{risk}[/]: {count}")


def cmd_subdomains(db, domain, limit) -> None:
    subs = db.get_subdomains(domain, limit=limit)
    if not subs:
        console.print(f"[yellow]No subdomains stored for {domain}. Run: osint-recon scan {domain} --type subdomains[/yellow]")
        return
    table = Table(title=f"Subdomains for {domain}", box=box.ROUNDED)
    table.add_column("Subdomain", style="cyan")
    table.add_column("Resolved IPs", style="green")
    for s in subs:
        table.add_row(s["subdomain"], s.get("resolved_ips", ""))
    console.print(table)


def cmd_urls(db, domain, interesting_only, limit) -> None:
    urls = db.get_archived_urls(domain, interesting_only=interesting_only, limit=limit)
    if not urls:
        console.print(f"[yellow]No archived URLs stored for {domain}.[/yellow]")
        return
    label = "Interesting archived URLs" if interesting_only else "Archived URLs"
    table = Table(title=f"{label} for {domain}", box=box.ROUNDED)
    table.add_column("URL", style="cyan")
    for u in urls:
        marker = "[yellow]★[/yellow] " if u.get("interesting") else ""
        table.add_row(f"{marker}{u['url']}")
    console.print(table)


def cmd_report(db, cfg, domain, output_dir) -> None:
    findings = db.get_findings(target_domain=domain, limit=5000)
    subdomains = db.get_subdomains(domain, limit=5000)
    urls = db.get_archived_urls(domain, limit=5000)
    if not (findings or subdomains or urls):
        console.print(f"[yellow]Nothing stored for {domain} — scan it first.[/yellow]")
        return
    path = generate_markdown_report(domain, findings, subdomains, urls,
                                    output_dir or cfg.get("reporting", {}).get("output_dir", "reports"))
    console.print(f"[green]✓ Report written: {path}[/green]")


def main() -> None:
    # Windows pipes default to cp1252, which cannot encode the banner box characters
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="OSINT Reconnaissance Tool - Passive intelligence gathering",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config file")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan = subparsers.add_parser("scan", help="Scan a domain")
    scan.add_argument("domain", help="Target domain (e.g., example.com)")
    scan.add_argument("--type", choices=["full", "files", "configs", "backups", "admin",
                                         "subdomains", "wayback"], default="full",
                      help="Type of scan to perform")

    lst = subparsers.add_parser("list", help="List findings")
    lst.add_argument("--domain", help="Filter by domain")
    lst.add_argument("--limit", type=int, default=50)
    lst.add_argument("--risk", choices=["low", "medium", "high", "critical"], help="Filter by risk level")

    show = subparsers.add_parser("show", help="Show finding details")
    show.add_argument("id", type=int)

    stats = subparsers.add_parser("stats", help="Show statistics")
    stats.add_argument("--domain", help="Filter by domain")

    subs = subparsers.add_parser("subdomains", help="List stored subdomains")
    subs.add_argument("domain")
    subs.add_argument("--limit", type=int, default=500)

    urls = subparsers.add_parser("urls", help="List archived URLs")
    urls.add_argument("domain")
    urls.add_argument("--interesting", action="store_true", help="Only interesting URLs")
    urls.add_argument("--limit", type=int, default=200)

    rep = subparsers.add_parser("report", help="Generate markdown report for a domain")
    rep.add_argument("domain")
    rep.add_argument("--output-dir", help="Report output directory")

    args = parser.parse_args()

    cfg = load_config(args.config)
    setup_logging(cfg)
    db = DatabaseHandler(cfg.get("database", {}).get("path", "osint_recon.db"))

    display_banner()

    if args.command == "scan":
        scan_domain(cfg, db, args.domain, args.type)
    elif args.command == "list":
        cmd_list(db, args.domain, args.limit, args.risk)
    elif args.command == "show":
        cmd_show(db, args.id)
    elif args.command == "stats":
        cmd_stats(db, args.domain)
    elif args.command == "subdomains":
        cmd_subdomains(db, args.domain, args.limit)
    elif args.command == "urls":
        cmd_urls(db, args.domain, args.interesting, args.limit)
    elif args.command == "report":
        cmd_report(db, cfg, args.domain, args.output_dir)
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
