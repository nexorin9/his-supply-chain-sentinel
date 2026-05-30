"""
Tests for SQLite storage module.
"""

import pytest
import tempfile
import os
import sys
import time
import sqlite3
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.storage.sqlite_store import SQLiteStore


class TestSQLiteStore:
    """Test cases for SQLiteStore."""

    @pytest.fixture
    def store(self):
        """Create SQLiteStore instance with temporary database."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_sentinel.db")
            store = SQLiteStore(db_path=db_path)
            store.init_db()
            yield store

    def test_init_db_creates_tables(self, store):
        """Test that init_db creates required tables."""
        import sqlite3
        conn = sqlite3.connect(store.db_path)
        cursor = conn.cursor()

        # Check cve_cache table exists
        cursor.execute("""
            SELECT name FROM sqlite_master WHERE type='table' AND name='cve_cache'
        """)
        assert cursor.fetchone() is not None

        # Check scans table exists
        cursor.execute("""
            SELECT name FROM sqlite_master WHERE type='table' AND name='scans'
        """)
        assert cursor.fetchone() is not None

        # Check scan_components table exists
        cursor.execute("""
            SELECT name FROM sqlite_master WHERE type='table' AND name='scan_components'
        """)
        assert cursor.fetchone() is not None

        conn.close()

    def test_cache_cve_lookup_and_get_cached(self, store):
        """Test caching and retrieving CVE results."""
        package = "lodash"
        version = "4.17.21"
        ecosystem = "npm"
        cve_results = [
            {"id": "CVE-2021-23337", "severity": "HIGH", "summary": "Prototype Pollution"}
        ]

        # Cache the result
        result = store.cache_cve_lookup(package, version, ecosystem, cve_results, ttl_seconds=3600)
        assert result is True

        # Retrieve cached result
        cached = store.get_cached(package, version, ecosystem)
        assert cached is not None
        assert len(cached) == 1
        assert cached[0]["id"] == "CVE-2021-23337"

    def test_get_cached_not_found(self, store):
        """Test retrieving non-existent cached entry."""
        cached = store.get_cached("nonexistent", "1.0.0", "npm")
        assert cached is None

    def test_get_cached_expired(self, store):
        """Test that expired cache entries are deleted and return None."""
        package = "lodash"
        version = "4.17.21"
        ecosystem = "npm"
        cve_results = [{"id": "CVE-2021-23337"}]

        # Cache with very short TTL (1 second)
        store.cache_cve_lookup(package, version, ecosystem, cve_results, ttl_seconds=1)

        # Wait for expiration
        time.sleep(1.5)

        # Should return None and delete expired entry
        cached = store.get_cached(package, version, ecosystem)
        assert cached is None

    def test_set_cached_alias(self, store):
        """Test that set_cached is an alias for cache_cve_lookup."""
        package = "express"
        version = "4.18.0"
        ecosystem = "npm"
        cve_results = [{"id": "CVE-2022-99999", "summary": "Test"}]

        result = store.set_cached(package, version, ecosystem, cve_results, ttl_seconds=3600)
        assert result is True

        cached = store.get_cached(package, version, ecosystem)
        assert cached is not None
        assert cached[0]["id"] == "CVE-2022-99999"

    def test_save_scan_and_get_scan(self, store):
        """Test saving and retrieving scan records."""
        scan_id = store.save_scan(
            target_path="/his/install",
            component_count=50,
            cve_count=5,
            risk_summary='{"critical": 1, "high": 2, "medium": 2}'
        )
        assert scan_id is not None
        assert scan_id > 0

        # Retrieve the scan
        scan = store.get_scan(scan_id)
        assert scan is not None
        assert scan["target_path"] == "/his/install"
        assert scan["component_count"] == 50
        assert scan["cve_count"] == 5

    def test_save_scan_with_components(self, store):
        """Test saving scan with component details."""
        components = [
            {"package": "lodash", "version": "4.17.21", "ecosystem": "npm",
             "file_path": "/his/node_modules/lodash", "cve_count": 1, "risk_level": "high"},
            {"package": "express", "version": "4.18.0", "ecosystem": "npm",
             "file_path": "/his/node_modules/express", "cve_count": 0, "risk_level": "low"}
        ]

        scan_id = store.save_scan(
            target_path="/his/install",
            component_count=2,
            cve_count=1,
            risk_summary='{"high": 1}',
            components=components
        )

        scan = store.get_scan(scan_id)
        assert scan is not None
        assert "components" in scan
        assert len(scan["components"]) == 2

    def test_get_scan_not_found(self, store):
        """Test retrieving non-existent scan."""
        scan = store.get_scan(9999)
        assert scan is None

    def test_list_scans(self, store):
        """Test listing recent scans."""
        # Create multiple scans
        for i in range(5):
            store.save_scan(
                target_path=f"/his/install_{i}",
                component_count=i * 10,
                cve_count=i,
                risk_summary='{}'
            )

        scans = store.list_scans(limit=3)
        assert len(scans) == 3
        # Should be most recent first
        assert scans[0]["target_path"] == "/his/install_4"

    def test_list_scans_default_limit(self, store):
        """Test listing scans with default limit."""
        # Create multiple scans
        for i in range(15):
            store.save_scan(
                target_path=f"/his/install_{i}",
                component_count=i,
                cve_count=0,
                risk_summary='{}'
            )

        scans = store.list_scans()  # Default limit is 10
        assert len(scans) == 10

    def test_clear_expired_cache(self, store):
        """Test clearing expired cache entries."""
        # Add cache entries with short TTL
        for i in range(3):
            store.cache_cve_lookup(f"pkg{i}", "1.0.0", "npm", [{"id": f"CVE-{i}"}], ttl_seconds=1)

        # Wait for expiration
        time.sleep(1.5)

        # Clear expired entries
        deleted = store.clear_expired_cache()
        assert deleted == 3

        # Verify all entries are gone
        for i in range(3):
            cached = store.get_cached(f"pkg{i}", "1.0.0", "npm")
            assert cached is None

    def test_get_cache_stats(self, store):
        """Test getting cache statistics."""
        # Add some cache entries
        for i in range(5):
            store.cache_cve_lookup(f"pkg{i}", "1.0.0", "npm", [{"id": f"CVE-{i}"}], ttl_seconds=3600)

        # Add some scans
        for i in range(3):
            store.save_scan(f"/his/{i}", 10, 2, "{}")

        stats = store.get_cache_stats()
        assert stats["total_cached"] == 5
        assert stats["expired_cached"] == 0
        assert stats["valid_cached"] == 5
        assert stats["total_scans"] == 3

    def test_multiple_packages_different_ecosystems(self, store):
        """Test caching packages from different ecosystems."""
        packages = [
            ("lodash", "4.17.21", "npm"),
            ("requests", "2.28.0", "PyPI"),
            ("openssl", "1.1.1", "Linux"),
        ]

        for pkg, ver, eco in packages:
            store.cache_cve_lookup(pkg, ver, eco, [{"id": f"CVE-{pkg}"}], ttl_seconds=3600)

        # Verify each can be retrieved
        for pkg, ver, eco in packages:
            cached = store.get_cached(pkg, ver, eco)
            assert cached is not None
            assert cached[0]["id"] == f"CVE-{pkg}"

    def test_cache_update_replaces_existing(self, store):
        """Test that caching same package updates existing entry."""
        package = "lodash"
        version = "4.17.21"
        ecosystem = "npm"

        # First cache
        store.cache_cve_lookup(package, version, ecosystem, [{"id": "CVE-OLD"}], ttl_seconds=3600)

        # Update with new data
        store.cache_cve_lookup(package, version, ecosystem, [{"id": "CVE-NEW"}], ttl_seconds=3600)

        cached = store.get_cached(package, version, ecosystem)
        assert cached is not None
        assert len(cached) == 1
        assert cached[0]["id"] == "CVE-NEW"

    def test_connection_context_manager_rollback(self, store):
        """Test that connection errors don't leave database locked."""
        # This test verifies the context manager handles errors properly
        try:
            with store._get_connection() as conn:
                cursor = conn.cursor()
                # Force an error
                cursor.execute("INVALID SQL")
        except sqlite3.Error:
            pass  # Expected

        # Should still be able to use the store after error
        result = store.cache_cve_lookup("test", "1.0.0", "npm", [{"id": "TEST"}], ttl_seconds=3600)
        assert result is True