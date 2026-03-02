"""
Database Handler - Central data access layer
Handles all database operations with transaction safety
"""

import sqlite3
import os
from datetime import datetime
from typing import Dict, List, Optional, Any


class DatabaseHandler:
    """
    Manages all database operations for the OSINT tool.
    Uses transactions to ensure data integrity.
    """
    
    def __init__(self, db_path: str = "osint_recon.db"):
        """
        Initialize database handler.
        
        Args:
            db_path: Path to SQLite database file
        """
        self.db_path = db_path
        self._ensure_database_exists()
    
    def _ensure_database_exists(self):
        """
        Create database and tables if they don't exist.
        """
        if not os.path.exists(self.db_path):
            # Database doesn't exist, create it
            schema_path = os.path.join(
                os.path.dirname(__file__), 
                'schema.sql'
            )
            
            if os.path.exists(schema_path):
                with open(schema_path, 'r') as f:
                    schema = f.read()
                
                conn = sqlite3.connect(self.db_path)
                conn.executescript(schema)
                conn.close()
    
    def _get_connection(self) -> sqlite3.Connection:
        """
        Get database connection with row factory for dict-like access.
        
        Returns:
            SQLite connection object
        """
        conn = sqlite3.connect(self.db_path)
        # This makes rows accessible like dictionaries
        conn.row_factory = sqlite3.Row
        return conn
    
    def save_finding(
        self,
        target_domain: str,
        finding_type: str,
        source_module: str,
        summary: str,
        details: Dict[str, str],
        risk_level: str = 'unknown'
    ) -> Optional[int]:
        """
        Save a finding with its details in a single atomic transaction.
        
        Args:
            target_domain: Domain being scanned (e.g., "example.com")
            finding_type: Type of finding ("google_dork", "subdomain", etc.)
            source_module: Module that discovered this ("core.google_dorks")
            summary: Human-readable description
            details: Dictionary of key-value pairs (e.g., {'url': '...', 'file_type': 'pdf'})
            risk_level: Risk assessment ("low", "medium", "high", "critical")
        
        Returns:
            Finding ID if successful, None if failed
        """
        conn = self._get_connection()
        
        try:
            # BEGIN TRANSACTION (automatic with 'with' statement)
            with conn:
                # Step 1: Insert into findings table
                cursor = conn.execute("""
                    INSERT INTO findings 
                    (target_domain, finding_type, source_module, summary, risk_level)
                    VALUES (?, ?, ?, ?, ?)
                """, (target_domain, finding_type, source_module, summary, risk_level))
                
                # Step 2: Get the ID that was just created
                finding_id = cursor.lastrowid
                
                # Step 3: Insert all details
                for key, value in details.items():
                    conn.execute("""
                        INSERT INTO finding_details (finding_id, key, value)
                        VALUES (?, ?, ?)
                    """, (finding_id, key, str(value)))
                
                # If we get here, everything worked!
                # COMMIT happens automatically
                return finding_id
                
        except sqlite3.Error as e:
            # Something went wrong - transaction is ROLLED BACK automatically
            print(f"[ERROR] Failed to save finding: {e}")
            return None
        
        finally:
            conn.close()
    
    def get_findings(
        self,
        target_domain: Optional[str] = None,
        finding_type: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Retrieve findings with optional filters.
        
        Args:
            target_domain: Filter by domain (optional)
            finding_type: Filter by type (optional)
            limit: Maximum number of results
        
        Returns:
            List of finding dictionaries
        """
        conn = self._get_connection()
        
        try:
            query = "SELECT * FROM findings WHERE 1=1"
            params = []
            
            if target_domain:
                query += " AND target_domain = ?"
                params.append(target_domain)
            
            if finding_type:
                query += " AND finding_type = ?"
                params.append(finding_type)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            cursor = conn.execute(query, params)
            findings = [dict(row) for row in cursor.fetchall()]
            
            return findings
            
        except sqlite3.Error as e:
            print(f"[ERROR] Failed to retrieve findings: {e}")
            return []
        
        finally:
            conn.close()
    
    def get_finding_details(self, finding_id: int) -> Dict[str, str]:
        """
        Get all details for a specific finding.
        
        Args:
            finding_id: ID of the finding
        
        Returns:
            Dictionary of key-value pairs
        """
        conn = self._get_connection()
        
        try:
            cursor = conn.execute("""
                SELECT key, value FROM finding_details
                WHERE finding_id = ?
            """, (finding_id,))
            
            # Convert rows to dictionary
            details = {row['key']: row['value'] for row in cursor.fetchall()}
            return details
            
        except sqlite3.Error as e:
            print(f"[ERROR] Failed to retrieve details: {e}")
            return {}
        
        finally:
            conn.close()
    
    def get_finding_with_details(self, finding_id: int) -> Optional[Dict[str, Any]]:
        """
        Get a complete finding with all its details.
        
        Args:
            finding_id: ID of the finding
        
        Returns:
            Dictionary with finding info and nested details
        """
        conn = self._get_connection()
        
        try:
            # Get the finding
            cursor = conn.execute("""
                SELECT * FROM findings WHERE id = ?
            """, (finding_id,))
            
            row = cursor.fetchone()
            if not row:
                return None
            
            finding = dict(row)
            
            # Get the details
            finding['details'] = self.get_finding_details(finding_id)
            
            return finding
            
        except sqlite3.Error as e:
            print(f"[ERROR] Failed to retrieve finding: {e}")
            return None
        
        finally:
            conn.close()
    
    def update_risk_level(self, finding_id: int, risk_level: str) -> bool:
        """
        Update the risk level of a finding.
        
        Args:
            finding_id: ID of the finding
            risk_level: New risk level ("low", "medium", "high", "critical")
        
        Returns:
            True if successful, False otherwise
        """
        conn = self._get_connection()
        
        try:
            conn.execute("""
                UPDATE findings 
                SET risk_level = ?
                WHERE id = ?
            """, (risk_level, finding_id))
            
            conn.commit()
            return True
            
        except sqlite3.Error as e:
            print(f"[ERROR] Failed to update risk level: {e}")
            return False
        
        finally:
            conn.close()
    
    def get_stats(self, target_domain: Optional[str] = None) -> Dict[str, Any]:
        """
        Get statistics about findings.
        
        Args:
            target_domain: Filter by domain (optional)
        
        Returns:
            Dictionary with statistics
        """
        conn = self._get_connection()
        
        try:
            query_filter = ""
            params = []
            
            if target_domain:
                query_filter = "WHERE target_domain = ?"
                params.append(target_domain)
            
            # Total findings
            cursor = conn.execute(f"""
                SELECT COUNT(*) as total FROM findings {query_filter}
            """, params)
            total = cursor.fetchone()['total']
            
            # Findings by type
            cursor = conn.execute(f"""
                SELECT finding_type, COUNT(*) as count 
                FROM findings {query_filter}
                GROUP BY finding_type
            """, params)
            by_type = {row['finding_type']: row['count'] for row in cursor.fetchall()}
            
            # Findings by risk level
            cursor = conn.execute(f"""
                SELECT risk_level, COUNT(*) as count 
                FROM findings {query_filter}
                GROUP BY risk_level
            """, params)
            by_risk = {row['risk_level']: row['count'] for row in cursor.fetchall()}
            
            return {
                'total': total,
                'by_type': by_type,
                'by_risk': by_risk
            }
            
        except sqlite3.Error as e:
            print(f"[ERROR] Failed to get stats: {e}")
            return {'total': 0, 'by_type': {}, 'by_risk': {}}
        
        finally:
            conn.close()
