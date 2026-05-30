"""
SQLite storage for CVE cache and scan history.
"""

import sqlite3
import json
import time
from pathlib import Path
from typing import Optional, List, Dict, Any
from contextlib import contextmanager


class SQLiteStore:
    """SQLite storage handler for caching CVE lookups and scan history."""

    def __init__(self, db_path: str = "data/sentinel.db"):
        self.db_path = db_path
        self._ensure_db_dir()

    def _ensure_db_dir(self):
        """Ensure the database directory exists."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _get_connection(self):
        """Get a database connection with context manager."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self):
        """Initialize database tables."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # CVE cache table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cve_cache (
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    cve_json TEXT NOT NULL,
                    cached_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY (package, version, ecosystem)
                )
            """)

            # Scan history table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_time REAL NOT NULL,
                    target_path TEXT NOT NULL,
                    component_count INTEGER DEFAULT 0,
                    cve_count INTEGER DEFAULT 0,
                    risk_summary TEXT
                )
            """)

            # Scan components table (detailed component records per scan)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_components (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    ecosystem TEXT,
                    file_path TEXT,
                    cve_count INTEGER DEFAULT 0,
                    risk_level TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
            """)

    def cache_cve_lookup(
        self,
        package: str,
        version: str,
        ecosystem: str,
        cve_results: List[Dict[str, Any]],
        ttl_seconds: int = 86400
    ) -> bool:
        """
        Cache a CVE lookup result.

        Args:
            package: Package name
            version: Package version
            ecosystem: Package ecosystem (npm/PyPI/Linux/Docker/etc.)
            cve_results: List of CVE records to cache
            ttl_seconds: Time-to-live in seconds (default 24 hours)

        Returns:
            True if cached successfully, False otherwise
        """
        now = time.time()
        expires_at = now + ttl_seconds

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT OR REPLACE INTO cve_cache
                    (package, version, ecosystem, cve_json, cached_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    package,
                    version,
                    ecosystem,
                    json.dumps(cve_results, ensure_ascii=False),
                    now,
                    expires_at
                ))
            return True
        except sqlite3.Error:
            return False

    def get_cached(
        self,
        package: str,
        version: str,
        ecosystem: str
    ) -> Optional[List[Dict[str, Any]]]:
        """
        Retrieve cached CVE results if not expired.

        Args:
            package: Package name
            version: Package version
            ecosystem: Package ecosystem

        Returns:
            List of CVE records if cached and not expired, None otherwise
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT cve_json, expires_at FROM cve_cache
                    WHERE package = ? AND version = ? AND ecosystem = ?
                """, (package, version, ecosystem))

                row = cursor.fetchone()
                if row is None:
                    return None

                # Check if expired
                if time.time() > row["expires_at"]:
                    # Delete expired entry
                    cursor.execute("""
                        DELETE FROM cve_cache
                        WHERE package = ? AND version = ? AND ecosystem = ?
                    """, (package, version, ecosystem))
                    return None

                return json.loads(row["cve_json"])
        except sqlite3.Error:
            return None

    def set_cached(
        self,
        package: str,
        version: str,
        ecosystem: str,
        cve_results: List[Dict[str, Any]],
        ttl_seconds: int = 86400
    ) -> bool:
        """
        Explicitly set cached CVE results (alias for cache_cve_lookup).

        Args:
            package: Package name
            version: Package version
            ecosystem: Package ecosystem
            cve_results: List of CVE records to cache
            ttl_seconds: Time-to-live in seconds (default 24 hours)

        Returns:
            True if cached successfully
        """
        return self.cache_cve_lookup(package, version, ecosystem, cve_results, ttl_seconds)

    def save_scan(
        self,
        target_path: str,
        component_count: int,
        cve_count: int,
        risk_summary: str,
        components: Optional[List[Dict[str, Any]]] = None
    ) -> int:
        """
        Save a scan record to history.

        Args:
            target_path: Path that was scanned
            component_count: Number of components found
            cve_count: Number of CVEs found
            risk_summary: JSON string of risk summary
            components: Optional list of component details

        Returns:
            Scan ID (integer)
        """
        scan_time = time.time()

        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Insert scan record
            cursor.execute("""
                INSERT INTO scans (scan_time, target_path, component_count, cve_count, risk_summary)
                VALUES (?, ?, ?, ?, ?)
            """, (scan_time, target_path, component_count, cve_count, risk_summary))

            scan_id = cursor.lastrowid

            # Insert component details if provided
            if components:
                for comp in components:
                    cursor.execute("""
                        INSERT INTO scan_components
                        (scan_id, package, version, ecosystem, file_path, cve_count, risk_level)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        scan_id,
                        comp.get("package", ""),
                        comp.get("version", ""),
                        comp.get("ecosystem", ""),
                        comp.get("file_path", ""),
                        comp.get("cve_count", 0),
                        comp.get("risk_level", "unknown")
                    ))

            return scan_id

    def get_scan(self, scan_id: int) -> Optional[Dict[str, Any]]:
        """
        Retrieve a single scan record by ID.

        Args:
            scan_id: Scan ID

        Returns:
            Scan record dict or None if not found
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                # Get scan record
                cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
                row = cursor.fetchone()

                if row is None:
                    return None

                scan = dict(row)

                # Get component details
                cursor.execute("""
                    SELECT * FROM scan_components WHERE scan_id = ?
                """, (scan_id,))

                scan["components"] = [dict(r) for r in cursor.fetchall()]

                return scan
        except sqlite3.Error:
            return None

    def list_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        List recent scans.

        Args:
            limit: Maximum number of scans to return

        Returns:
            List of scan records (most recent first)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute("""
                    SELECT * FROM scans
                    ORDER BY scan_time DESC
                    LIMIT ?
                """, (limit,))

                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error:
            return []

    def clear_expired_cache(self) -> int:
        """
        Clear all expired CVE cache entries.

        Returns:
            Number of entries deleted
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute("""
                    DELETE FROM cve_cache WHERE expires_at < ?
                """, (time.time(),))

                return cursor.rowcount
        except sqlite3.Error:
            return 0

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        Get cache statistics.

        Returns:
            Dict with cache stats (total entries, expired count, etc.)
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()

                cursor.execute("SELECT COUNT(*) as total FROM cve_cache")
                total = cursor.fetchone()["total"]

                cursor.execute("SELECT COUNT(*) as expired FROM cve_cache WHERE expires_at < ?", (time.time(),))
                expired = cursor.fetchone()["expired"]

                cursor.execute("SELECT COUNT(*) as scans FROM scans")
                total_scans = cursor.fetchone()["scans"]

                return {
                    "total_cached": total,
                    "expired_cached": expired,
                    "valid_cached": total - expired,
                    "total_scans": total_scans
                }
        except sqlite3.Error:
            return {"total_cached": 0, "expired_cached": 0, "valid_cached": 0, "total_scans": 0}