#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool - Command Line Interface
Main entry point for the tool
"""

import argparse
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from core.google_dorks import GoogleDorks
from database.handler import DatabaseHandler


console = Console()


def display_banner():
    """Display tool banner"""
    banner = """
    ╔═══════════════════════════════════════════════════════╗
    ║                                                       ║
    ║         OSINT Reconnaissance Framework v1.0          ║
    ║              Passive Intelligence Gathering          ║
    ║                                                       ║
    ╚═══════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def scan_domain(domain: str, scan_type: str = 'full'):
    """
    Perform OSINT scan on a domain
    
    Args:
        domain: Target domain to scan
        scan_type: Type of scan (full, files, configs, backups, admin)
    """
    dorks = GoogleDorks()
    
    if scan_type == 'full':
        results = dorks.full_scan(domain)
    elif scan_type == 'files':
        results = {}
        file_types = ['pdf', 'doc', 'docx', 'xls', 'xlsx']
        for ft in file_types:
            results[ft] = dorks.search_files(domain, ft)
    elif scan_type == 'configs':
        results = dorks.search_exposed_configs(domain)
    elif scan_type == 'backups':
        results = dorks.search_backups(domain)
    elif scan_type == 'admin':
        results = dorks.search_admin_panels(domain)
    
    console.print(f"\n[green]✓ Scan completed for {domain}[/green]")


def list_findings(domain: str = None, limit: int = 50):
    """
    List findings from database
    
    Args:
        domain: Filter by domain (optional)
        limit: Maximum number of results
    """
    db = DatabaseHandler()
    findings = db.get_findings(target_domain=domain, limit=limit)
    
    if not findings:
        console.print("[yellow]No findings in database yet.[/yellow]")
        return
    
    # Create table
    table = Table(title=f"OSINT Findings{f' for {domain}' if domain else ''}", box=box.ROUNDED)
    table.add_column("ID", style="cyan", width=6)
    table.add_column("Domain", style="magenta", width=20)
    table.add_column("Type", style="green", width=15)
    table.add_column("Risk", style="yellow", width=10)
    table.add_column("Summary", style="white", width=40)
    
    for f in findings:
        # Color code risk levels
        risk_style = {
            'low': 'green',
            'medium': 'yellow',
            'high': 'red',
            'critical': 'bold red'
        }.get(f['risk_level'], 'white')
        
        table.add_row(
            str(f['id']),
            f['target_domain'][:20],
            f['finding_type'][:15],
            f"[{risk_style}]{f['risk_level']}[/{risk_style}]",
            f['summary'][:40] + '...' if len(f['summary']) > 40 else f['summary']
        )
    
    console.print(table)


def show_details(finding_id: int):
    """
    Show detailed information about a specific finding
    
    Args:
        finding_id: ID of the finding to display
    """
    db = DatabaseHandler()
    finding = db.get_finding_with_details(finding_id)
    
    if not finding:
        console.print(f"[red]Finding #{finding_id} not found[/red]")
        return
    
    # Create panel with finding details
    details_text = f"""
[bold]Domain:[/bold] {finding['target_domain']}
[bold]Type:[/bold] {finding['finding_type']}
[bold]Risk Level:[/bold] {finding['risk_level']}
[bold]Source:[/bold] {finding['source_module']}
[bold]Discovered:[/bold] {finding['timestamp']}
[bold]Summary:[/bold] {finding['summary']}

[bold cyan]Details:[/bold cyan]
"""
    
    for key, value in finding['details'].items():
        details_text += f"  [green]{key}:[/green] {value}\n"
    
    panel = Panel(
        details_text,
        title=f"Finding #{finding_id}",
        border_style="cyan"
    )
    
    console.print(panel)


def show_stats(domain: str = None):
    """
    Show statistics about findings
    
    Args:
        domain: Filter by domain (optional)
    """
    db = DatabaseHandler()
    stats = db.get_stats(target_domain=domain)
    
    console.print(f"\n[bold cyan]Statistics{f' for {domain}' if domain else ''}[/bold cyan]")
    console.print(f"Total findings: [green]{stats['total']}[/green]")
    
    if stats['by_type']:
        console.print("\n[bold]By Type:[/bold]")
        for ftype, count in stats['by_type'].items():
            console.print(f"  {ftype}: {count}")
    
    if stats['by_risk']:
        console.print("\n[bold]By Risk Level:[/bold]")
        for risk, count in stats['by_risk'].items():
            risk_style = {
                'low': 'green',
                'medium': 'yellow',
                'high': 'red',
                'critical': 'bold red'
            }.get(risk, 'white')
            console.print(f"  [{risk_style}]{risk}[/{risk_style}]: {count}")


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description='OSINT Reconnaissance Tool - Passive intelligence gathering',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Scan command
    scan_parser = subparsers.add_parser('scan', help='Scan a domain')
    scan_parser.add_argument('domain', help='Target domain (e.g., example.com)')
    scan_parser.add_argument(
        '--type', 
        choices=['full', 'files', 'configs', 'backups', 'admin'],
        default='full',
        help='Type of scan to perform'
    )
    
    # List command
    list_parser = subparsers.add_parser('list', help='List findings')
    list_parser.add_argument('--domain', help='Filter by domain')
    list_parser.add_argument('--limit', type=int, default=50, help='Maximum results')
    
    # Show command
    show_parser = subparsers.add_parser('show', help='Show finding details')
    show_parser.add_argument('id', type=int, help='Finding ID')
    
    # Stats command
    stats_parser = subparsers.add_parser('stats', help='Show statistics')
    stats_parser.add_argument('--domain', help='Filter by domain')
    
    args = parser.parse_args()
    
    display_banner()
    
    if args.command == 'scan':
        scan_domain(args.domain, args.type)
    elif args.command == 'list':
        list_findings(args.domain, args.limit)
    elif args.command == 'show':
        show_details(args.id)
    elif args.command == 'stats':
        show_stats(args.domain)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
