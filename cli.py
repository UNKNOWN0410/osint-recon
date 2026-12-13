#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool - Command Line Interface
Main entry point for the tool
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from core import active, dnsintel, evidence, jsrecon, lookalike, monitor, ports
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
    ║         OSINT Reconnaissance Framework v2.3           ║
    ║              Passive Intelligence Gathering           ║
    ║                                                       ║
    ╚═══════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def scan_domain(cfg, db, domain: str, scan_type: str = "full", diff: bool = False,
                as_json: bool = False):
    """Run one or all scan modules against a domain."""
    modules = cfg.get("modules", {})
    scan_id, had_previous = db.start_scan(domain, scan_type)

    if scan_type in ("full", "subdomains") and modules.get("subdomain_enum", {}).get("enabled", True):
        log.info("Phase: subdomain enumeration")
        sub_cfg = {**modules.get("subdomain_enum", {}), "api_keys": cfg.get("api_keys", {})}
        res = SubdomainEnumerator(sub_cfg, db).enumerate(domain, scan_id=scan_id)
        # unresolved hosts are where dangling CNAMEs show up; without DNS resolution check them all
        takeover = (res["unresolved"] if sub_cfg.get("resolve_dns", True) else res["subdomains"]) \
            if sub_cfg.get("takeover_check", True) else []
        evidence.analyze_hosts(db, domain, res["subdomains"], takeover, int(sub_cfg.get("dns_workers", 20)))

    if scan_type in ("full", "dns") and modules.get("dnsintel", {}).get("enabled", True):
        log.info("Phase: DNS / email security / RDAP (passive)")
        dnsintel.analyze(db, domain, modules.get("dnsintel", {}))

    if scan_type == "lookalike":  # ~1000 DNS queries, so only on request, not in "full"
        log.info("Phase: lookalike / typosquat domains (passive DNS)")
        lookalike.analyze(db, domain, modules.get("lookalike", {}))

    if scan_type in ("full", "ports") and modules.get("ports", {}).get("enabled", True):
        log.info("Phase: ports + CVEs (Shodan InternetDB, EPSS, CISA KEV; passive)")
        ports.analyze(db, domain, modules.get("ports", {}))

    if scan_type in ("full", "wayback") and modules.get("wayback", {}).get("enabled", True):
        log.info("Phase: wayback harvesting")
        res = WaybackHarvester(modules.get("wayback", {}), db).harvest(domain, scan_id=scan_id)
        evidence.analyze_urls(db, domain, res["urls"])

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

    if diff:
        show_diff(db, domain, scan_id, had_previous, as_json)
    if not as_json:
        console.print(f"\n[green]✓ Scan completed for {domain}[/green]")
    return scan_id, had_previous


AUTH_HELP = ("I am authorized to actively test this target (own asset, or in scope of a "
             "bug bounty program); httpx/nuclei send traffic to it")


def require_authorized(args) -> None:
    if not args.authorized:
        console.print("[red]This command sends traffic to the target. Re-run with --authorized "
                      "only if you own it or it is in scope of a program you are on.[/red]")
        sys.exit(2)


def cmd_probe(cfg, db, domain, hosts, allow_private, screenshots=False) -> None:
    hosts = hosts.split(",") if hosts else [domain] + [s["subdomain"] for s in db.get_subdomains(domain, limit=-1)]
    try:
        live = active.probe(db, domain, hosts, cfg.get("active", {}), allow_private=allow_private,
                            screenshots=screenshots)
    except active.ActiveError as e:
        console.print(f"[red]{e}[/red]")
        sys.exit(1)
    table = Table(title=f"Live hosts for {domain} ({len(live)})", box=box.ROUNDED)
    for col in ("URL", "Status", "Title", "Tech / server"):
        table.add_column(col)
    for h in live:
        table.add_row(h["url"], str(h["status_code"]), (h["title"] or "")[:40],
                      ", ".join(filter(None, [h["tech"], h["webserver"]]))[:40])
    console.print(table)
    shots = sum(1 for h in live if h.get("screenshot"))
    if screenshots:
        console.print(f"[green]{shots} screenshot(s) saved; `report {domain}` embeds them[/green]")


def cmd_fuzz(cfg, db, domain, wordlist=None) -> None:
    urls = [h["url"] for h in db.get_live_hosts(domain)]
    if not urls:
        console.print(f"[yellow]No live hosts stored for {domain}. Run: osint-recon probe {domain} --authorized[/yellow]")
        return
    acfg = {**cfg.get("active", {}), **({"ffuf_wordlist": wordlist} if wordlist else {})}
    try:
        found = active.run_ffuf(urls, acfg)
    except active.ActiveError as e:
        console.print(f"[red]{e}[/red]")
        sys.exit(1)
    active.save_findings(db, domain, found)
    console.print(f"[green]ffuf: {len(found)} path(s) on {len(urls)} URL(s)[/green]")
    for f in sorted(found, key=lambda f: -f["score"]):
        console.print(escape(f"  [{f['risk_level']}] {f['summary']}  {f['details']['url']}"))


def cmd_js(cfg, db, domain) -> None:
    if not db.get_live_hosts(domain):
        console.print(f"[yellow]No live hosts stored for {domain}. Run: osint-recon probe {domain} --authorized[/yellow]")
        return
    found = jsrecon.run(db, domain, cfg.get("active", {}))
    eps = sum(f["details"].get("endpoints", "").count("\n") + 1 for f in found if f["finding_type"] == "js_endpoints")
    leaks = [f for f in found if f["finding_type"] == "js_secret"]
    console.print(f"[green]js: {eps} endpoint(s), {len(leaks)} possible secret(s)[/green]")
    for f in sorted(found, key=lambda f: -f["score"]):
        console.print(escape(f"  [{f['risk_level']}] {f['summary']}"))
        if f["details"].get("interesting"):
            console.print(escape("      " + f["details"]["interesting"].replace("\n", "\n      ")))


def cmd_nuclei(cfg, db, domain) -> None:
    urls = [h["url"] for h in db.get_live_hosts(domain)]
    if not urls:
        console.print(f"[yellow]No live hosts stored for {domain}. Run: osint-recon probe {domain} --authorized[/yellow]")
        return
    try:
        found = active.run_nuclei(urls, cfg.get("active", {}))
    except active.ActiveError as e:
        console.print(f"[red]{e}[/red]")
        sys.exit(1)
    active.save_nuclei(db, domain, found)
    console.print(f"[green]nuclei: {len(found)} finding(s) on {len(urls)} URL(s)[/green]")
    for f in sorted(found, key=lambda f: -f["score"]):
        console.print(escape(f"  [{f['risk_level']}] {f['summary']}  {f['details']['url']}"))


def cmd_monitor(cfg, db, watchlist_path, telegram_test) -> None:
    if telegram_test:
        ok = monitor.telegram_send(cfg, "osint-recon: Telegram alerts are working.")
        console.print("[green]sent[/green]" if ok else "[red]not sent (check TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)[/red]")
        return
    try:
        with open(watchlist_path, encoding="utf-8") as f:
            watch = monitor.parse_watchlist(f.read())
    except OSError as e:
        console.print(f"[red]Cannot read watch list: {e}[/red]")
        sys.exit(1)
    if not watch:
        console.print("[yellow]Watch list is empty, nothing to do.[/yellow]")
        return
    sent = monitor.run(cfg, db, watch, lambda d: scan_domain(cfg, db, d, "full"))
    console.print(f"[green]monitor: {len(watch)} domain(s) checked, {len(sent)} alert(s)[/green]")


def show_diff(db, domain: str, scan_id: int, had_previous: bool, as_json: bool) -> None:
    new = db.get_new_items(domain, scan_id)
    if as_json:
        print(json.dumps({"domain": domain, "scan_id": scan_id, "baseline": not had_previous,
                          "new_subdomains": [r["subdomain"] for r in new["subdomains"]],
                          "new_urls": [r["url"] for r in new["urls"]]}, indent=2))
        return
    if not had_previous:
        console.print(f"\n[cyan]First scan of {domain}: baseline recorded "
                      f"({len(new['subdomains'])} subdomains, {len(new['urls'])} URLs). "
                      f"Run again with --diff to see what changed.[/cyan]")
        return
    console.print(f"\n[bold cyan]Changes since last scan of {domain}[/bold cyan]")
    console.print(f"New subdomains: [green]{len(new['subdomains'])}[/green]")
    for r in new["subdomains"]:
        console.print(f"  [green]+[/green] {r['subdomain']}  [dim]{r.get('sources', '')}[/dim]")
    console.print(f"New archived URLs: [green]{len(new['urls'])}[/green]")
    for r in new["urls"][:100]:
        console.print(f"  [green]+[/green] {r['url']}")
    if len(new["urls"]) > 100:
        console.print(f"  ... and {len(new['urls']) - 100} more (use --json for all)")


def emit(rows, fmt: str, field: str) -> None:
    """Machine output: --txt is one value per line (for httpx/nuclei), --json the full rows."""
    if fmt == "txt":
        for r in rows:
            print(r[field])
    else:
        print(json.dumps(rows, indent=2, default=str))


def cmd_list(db, domain, limit, risk, fmt=None) -> None:
    findings = db.get_findings(target_domain=domain, risk_level=risk, limit=limit)
    if fmt:
        emit([{**f, "details": db.get_finding_details(f["id"])} for f in findings], fmt, "summary")
        return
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


def cmd_subdomains(db, domain, limit, fmt=None) -> None:
    subs = db.get_subdomains(domain, limit=limit)
    if fmt:
        emit(subs, fmt, "subdomain")
        return
    if not subs:
        console.print(f"[yellow]No subdomains stored for {domain}. Run: osint-recon scan {domain} --type subdomains[/yellow]")
        return
    table = Table(title=f"Subdomains for {domain}", box=box.ROUNDED)
    table.add_column("Subdomain", style="cyan")
    table.add_column("Resolved IPs", style="green")
    table.add_column("Sources", style="dim")
    for s in subs:
        table.add_row(s["subdomain"], s.get("resolved_ips") or "", s.get("sources") or "")
    console.print(table)


def cmd_urls(db, domain, interesting_only, limit, fmt=None) -> None:
    urls = db.get_archived_urls(domain, interesting_only=interesting_only, limit=limit)
    if fmt:
        emit(urls, fmt, "url")
        return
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
    findings = [{**f, "details": db.get_finding_details(f["id"])}
                for f in db.get_findings(target_domain=domain, limit=5000)]
    subdomains = db.get_subdomains(domain, limit=5000)
    urls = db.get_archived_urls(domain, limit=5000)
    live = db.get_live_hosts(domain)
    if not (findings or subdomains or urls or live):
        console.print(f"[yellow]Nothing stored for {domain} — scan it first.[/yellow]")
        return
    path = generate_markdown_report(domain, findings, subdomains, urls,
                                    output_dir or cfg.get("reporting", {}).get("output_dir", "reports"),
                                    live=live)
    console.print(f"[green]✓ Report written: {path}[/green]")


def add_machine_output(p) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument("--json", dest="fmt", action="store_const", const="json", help="Output JSON")
    g.add_argument("--txt", dest="fmt", action="store_const", const="txt",
                   help="One value per line (pipe into httpx / nuclei)")


def main() -> None:
    # Windows pipes default to cp1252, which cannot encode the banner box characters
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="OSINT Reconnaissance Tool - Passive intelligence gathering",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", help="Path to config file (default: ./config.yaml if present)")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan = subparsers.add_parser("scan", help="Scan a domain")
    scan.add_argument("domain", help="Target domain (e.g., example.com)")
    scan.add_argument("--type", choices=["full", "files", "configs", "backups", "admin",
                                         "subdomains", "wayback", "ports", "dns", "lookalike"], default="full",
                      help="Type of scan to perform")
    scan.add_argument("--diff", action="store_true", help="Print subdomains/URLs new since the last scan")
    scan.add_argument("--json", action="store_true", help="With --diff: print the diff as JSON only")

    lst = subparsers.add_parser("list", help="List findings")
    lst.add_argument("--domain", help="Filter by domain")
    lst.add_argument("--limit", type=int, default=50)
    lst.add_argument("--risk", choices=["low", "medium", "high", "critical"], help="Filter by risk level")
    lst.add_argument("--json", dest="fmt", action="store_const", const="json", help="Output JSON")

    show = subparsers.add_parser("show", help="Show finding details")
    show.add_argument("id", type=int)

    stats = subparsers.add_parser("stats", help="Show statistics")
    stats.add_argument("--domain", help="Filter by domain")

    subs = subparsers.add_parser("subdomains", help="List stored subdomains")
    subs.add_argument("domain")
    subs.add_argument("--limit", type=int, help="Max rows (default 500, unlimited with --json/--txt)")
    add_machine_output(subs)

    urls = subparsers.add_parser("urls", help="List archived URLs")
    urls.add_argument("domain")
    urls.add_argument("--interesting", action="store_true", help="Only interesting URLs")
    urls.add_argument("--limit", type=int, help="Max rows (default 200, unlimited with --json/--txt)")
    add_machine_output(urls)

    rep = subparsers.add_parser("report", help="Generate markdown report for a domain")
    rep.add_argument("domain")
    rep.add_argument("--output-dir", help="Report output directory")

    prb = subparsers.add_parser("probe", help="ACTIVE: find live web hosts with httpx (needs --authorized)")
    prb.add_argument("domain")
    prb.add_argument("--authorized", action="store_true", help=AUTH_HELP)
    prb.add_argument("--hosts", help="Comma-separated hosts instead of the stored subdomains")
    prb.add_argument("--allow-private", action="store_true",
                     help="Also probe private/loopback addresses (your own lab only)")
    prb.add_argument("--screenshots", action="store_true",
                     help="Screenshot each live host with headless Chrome (httpx -screenshot)")

    fz = subparsers.add_parser("fuzz", help="ACTIVE: find hidden paths with ffuf on stored live hosts (needs --authorized)")
    fz.add_argument("domain")
    fz.add_argument("--authorized", action="store_true", help=AUTH_HELP)
    fz.add_argument("--wordlist", help="Wordlist path (default: seclists Web-Content/common.txt)")

    jsp = subparsers.add_parser("js", help="ACTIVE: mine live hosts' JavaScript for endpoints and leaked secrets (needs --authorized)")
    jsp.add_argument("domain")
    jsp.add_argument("--authorized", action="store_true", help=AUTH_HELP)

    nuc = subparsers.add_parser("nuclei", help="ACTIVE: run nuclei on stored live hosts (needs --authorized)")
    nuc.add_argument("domain")
    nuc.add_argument("--authorized", action="store_true", help=AUTH_HELP)

    mon = subparsers.add_parser("monitor", help="Re-scan a watch list and alert on changes (for cron)")
    mon.add_argument("--watchlist", default="watchlist.txt", help="One domain per line; add 'active' to probe")
    mon.add_argument("--telegram-test", action="store_true", help="Send one test message and exit")

    web = subparsers.add_parser("web", help="Run the dashboard (needs: pip install 'osint-recon[web]')")
    web.add_argument("--listen", default="127.0.0.1:8088",
                     help="Space-separated host:port list (default 127.0.0.1:8088; on the Pi add the Tailscale IP)")
    web.add_argument("--hash-password", action="store_true",
                     help="Prompt for a password and print the hash for OSINT_WEB_PASSWORD_HASH")

    args = parser.parse_args()
    machine = bool(getattr(args, "fmt", None) or getattr(args, "json", False))
    if args.command in ("subdomains", "urls") and args.limit is None:
        # SQLite: LIMIT -1 means no limit, so piped output is never silently truncated
        args.limit = -1 if args.fmt else (500 if args.command == "subdomains" else 200)

    if args.command == "web" and args.hash_password:
        from getpass import getpass
        from werkzeug.security import generate_password_hash
        pw = getpass("Dashboard password: ")
        if len(pw) < 10 or pw != getpass("Again: "):
            sys.exit("Passwords must match and be at least 10 characters.")
        print(generate_password_hash(pw))
        return

    cfg = load_config(args.config)
    setup_logging(cfg)
    db = DatabaseHandler(cfg.get("database", {}).get("path", "osint_recon.db"))

    if not machine:  # stdout must stay clean for pipes and JSON parsers
        display_banner()

    if args.command == "scan":
        scan_domain(cfg, db, args.domain.lower(), args.type, args.diff, args.json)
    elif args.command == "list":
        cmd_list(db, args.domain, args.limit, args.risk, args.fmt)
    elif args.command == "show":
        cmd_show(db, args.id)
    elif args.command == "stats":
        cmd_stats(db, args.domain)
    elif args.command == "subdomains":
        cmd_subdomains(db, args.domain, args.limit, args.fmt)
    elif args.command == "urls":
        cmd_urls(db, args.domain, args.interesting, args.limit, args.fmt)
    elif args.command == "report":
        cmd_report(db, cfg, args.domain, args.output_dir)
    elif args.command == "probe":
        require_authorized(args)
        cmd_probe(cfg, db, args.domain.lower(), args.hosts, args.allow_private, args.screenshots)
    elif args.command == "fuzz":
        require_authorized(args)
        cmd_fuzz(cfg, db, args.domain.lower(), args.wordlist)
    elif args.command == "js":
        require_authorized(args)
        cmd_js(cfg, db, args.domain.lower())
    elif args.command == "nuclei":
        require_authorized(args)
        cmd_nuclei(cfg, db, args.domain.lower())
    elif args.command == "monitor":
        cmd_monitor(cfg, db, args.watchlist, args.telegram_test)
    elif args.command == "web":
        from web.app import serve
        serve(cfg, args.listen)
    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)
