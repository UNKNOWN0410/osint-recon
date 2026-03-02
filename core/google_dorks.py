"""
Google Dorks Module - Uses Serper.dev to perform OSINT reconnaissance
Searches for exposed files, configurations, backups, and admin panels
"""

import time
import requests
import yaml
from typing import List, Dict, Optional
from database.handler import DatabaseHandler


class GoogleDorks:
    """
    Performs Google dorking using Serper.dev API
    Finds exposed sensitive files and information
    """
    
    def __init__(self, config_path: str = "config.yaml"):
        """
        Initialize Google Dorks module
        
        Args:
            config_path: Path to configuration file
        """
        # Load configuration
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        self.api_key = self.config['search_api']['api_key']
        self.rate_limit_delay = self.config['search_api']['rate_limit_delay']
        self.max_results = self.config['search_api']['max_results_per_query']
        
        # Initialize database handler
        self.db = DatabaseHandler()
        
        # Serper.dev API endpoint
        self.api_url = "https://google.serper.dev/search"
    
    def _execute_search(self, query: str) -> List[Dict]:
        """
        Execute a search query using Serper.dev API
        
        Args:
            query: The Google dork query to execute
        
        Returns:
            List of search results
        """
        headers = {
            'X-API-KEY': self.api_key,
            'Content-Type': 'application/json'
        }
        
        payload = {
            'q': query,
            'num': self.max_results
        }
        
        try:
            response = requests.post(
                self.api_url, 
                json=payload, 
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                return data.get('organic', [])
            else:
                print(f"[WARNING] Search failed: {response.status_code}")
                return []
                
        except requests.RequestException as e:
            print(f"[ERROR] Request failed: {e}")
            return []
        
        finally:
            # Rate limiting - be nice to the API
            time.sleep(self.rate_limit_delay)
    
    def search_files(
        self, 
        domain: str, 
        file_type: str,
        save_to_db: bool = True
    ) -> List[Dict]:
        """
        Search for exposed files of a specific type
        
        Args:
            domain: Target domain (e.g., "example.com")
            file_type: File extension to search for (pdf, doc, xls, etc.)
            save_to_db: Whether to save results to database
        
        Returns:
            List of findings
        """
        query = f"site:{domain} filetype:{file_type}"
        print(f"[*] Searching for {file_type.upper()} files on {domain}...")
        
        results = self._execute_search(query)
        findings = []
        
        for result in results:
            finding_data = {
                'url': result.get('link'),
                'title': result.get('title'),
                'snippet': result.get('snippet', ''),
                'file_type': file_type
            }
            
            findings.append(finding_data)
            
            if save_to_db:
                # Save to database
                finding_id = self.db.save_finding(
                    target_domain=domain,
                    finding_type='exposed_file',
                    source_module='core.google_dorks',
                    summary=f'Found exposed {file_type.upper()} file',
                    details=finding_data,
                    risk_level='medium'  # Files are generally medium risk
                )
                
                if finding_id:
                    print(f"  [+] Found: {result.get('title')[:60]}...")
        
        print(f"[✓] Found {len(findings)} {file_type.upper()} file(s)\n")
        return findings
    
    def search_exposed_configs(
        self, 
        domain: str,
        save_to_db: bool = True
    ) -> List[Dict]:
        """
        Search for exposed configuration files (.env, config.php, etc.)
        
        Args:
            domain: Target domain
            save_to_db: Whether to save results to database
        
        Returns:
            List of findings
        """
        config_patterns = [
            'ext:env',
            'ext:config',
            'intitle:"index of" "config"',
            'ext:ini',
            'ext:yaml OR ext:yml'
        ]
        
        print(f"[*] Searching for exposed config files on {domain}...")
        all_findings = []
        
        for pattern in config_patterns:
            query = f"site:{domain} {pattern}"
            results = self._execute_search(query)
            
            for result in results:
                finding_data = {
                    'url': result.get('link'),
                    'title': result.get('title'),
                    'snippet': result.get('snippet', ''),
                    'pattern': pattern
                }
                
                all_findings.append(finding_data)
                
                if save_to_db:
                    finding_id = self.db.save_finding(
                        target_domain=domain,
                        finding_type='exposed_config',
                        source_module='core.google_dorks',
                        summary='Found exposed configuration file',
                        details=finding_data,
                        risk_level='high'  # Configs are high risk!
                    )
                    
                    if finding_id:
                        print(f"  [!] HIGH RISK: {result.get('title')[:60]}...")
        
        print(f"[✓] Found {len(all_findings)} exposed config(s)\n")
        return all_findings
    
    def search_backups(
        self, 
        domain: str,
        save_to_db: bool = True
    ) -> List[Dict]:
        """
        Search for backup files and directories
        
        Args:
            domain: Target domain
            save_to_db: Whether to save results to database
        
        Returns:
            List of findings
        """
        backup_patterns = [
            'intitle:"index of" "backup"',
            'ext:sql',
            'ext:bak',
            'ext:old',
            'inurl:backup',
            'intitle:"index of" "db" OR "database"'
        ]
        
        print(f"[*] Searching for backup files on {domain}...")
        all_findings = []
        
        for pattern in backup_patterns:
            query = f"site:{domain} {pattern}"
            results = self._execute_search(query)
            
            for result in results:
                finding_data = {
                    'url': result.get('link'),
                    'title': result.get('title'),
                    'snippet': result.get('snippet', ''),
                    'pattern': pattern
                }
                
                all_findings.append(finding_data)
                
                if save_to_db:
                    # SQL and backup files are CRITICAL risk
                    risk = 'critical' if 'sql' in pattern or 'db' in pattern else 'high'
                    
                    finding_id = self.db.save_finding(
                        target_domain=domain,
                        finding_type='backup_exposure',
                        source_module='core.google_dorks',
                        summary='Found exposed backup file',
                        details=finding_data,
                        risk_level=risk
                    )
                    
                    if finding_id:
                        print(f"  [!!] {risk.upper()} RISK: {result.get('title')[:60]}...")
        
        print(f"[✓] Found {len(all_findings)} backup file(s)\n")
        return all_findings
    
    def search_admin_panels(
        self, 
        domain: str,
        save_to_db: bool = True
    ) -> List[Dict]:
        """
        Search for admin and login panels
        
        Args:
            domain: Target domain
            save_to_db: Whether to save results to database
        
        Returns:
            List of findings
        """
        admin_patterns = [
            'inurl:admin',
            'inurl:login',
            'inurl:dashboard',
            'intitle:"admin panel"',
            'intitle:"login"'
        ]
        
        print(f"[*] Searching for admin panels on {domain}...")
        all_findings = []
        
        for pattern in admin_patterns:
            query = f"site:{domain} {pattern}"
            results = self._execute_search(query)
            
            for result in results:
                finding_data = {
                    'url': result.get('link'),
                    'title': result.get('title'),
                    'snippet': result.get('snippet', ''),
                    'pattern': pattern
                }
                
                all_findings.append(finding_data)
                
                if save_to_db:
                    finding_id = self.db.save_finding(
                        target_domain=domain,
                        finding_type='admin_panel',
                        source_module='core.google_dorks',
                        summary='Found admin/login panel',
                        details=finding_data,
                        risk_level='low'  # Panels themselves are low, but good to know
                    )
                    
                    if finding_id:
                        print(f"  [+] Found: {result.get('title')[:60]}...")
        
        print(f"[✓] Found {len(all_findings)} admin panel(s)\n")
        return all_findings
    
    def full_scan(self, domain: str) -> Dict[str, List]:
        """
        Perform a complete scan using all available dorks
        
        Args:
            domain: Target domain
        
        Returns:
            Dictionary containing all findings by category
        """
        print(f"\n{'='*60}")
        print(f"Starting full OSINT scan on: {domain}")
        print(f"{'='*60}\n")
        
        results = {}
        
        # Search for common file types
        file_types = self.config['modules']['google_dorks']['file_types']
        results['files'] = {}
        
        for file_type in file_types:
            results['files'][file_type] = self.search_files(domain, file_type)
        
        # Search for configs if enabled
        if self.config['modules']['google_dorks']['search_configs']:
            results['configs'] = self.search_exposed_configs(domain)
        
        # Search for backups if enabled
        if self.config['modules']['google_dorks']['search_backups']:
            results['backups'] = self.search_backups(domain)
        
        # Search for admin panels if enabled
        if self.config['modules']['google_dorks']['search_admin_panels']:
            results['admin_panels'] = self.search_admin_panels(domain)
        
        print(f"\n{'='*60}")
        print(f"Scan complete!")
        print(f"{'='*60}\n")
        
        return results
