from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_SQLITE_PATH = Path(__file__).resolve().parents[1] / "apexpay.db"


def get_database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def connect() -> Any:
    """Connect to Postgres if available/configured, else local SQLite."""
    url = get_database_url()
    if url.startswith("postgres"):
        try:
            import psycopg  # type: ignore

            return psycopg.connect(url)
        except Exception:
            try:
                import psycopg2  # type: ignore

                return psycopg2.connect(url)
            except Exception:
                pass
    path = Path(os.getenv("SQLITE_PATH", str(DEFAULT_SQLITE_PATH)))
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    return conn


def is_postgres(conn: Any) -> bool:
    return conn.__class__.__module__.startswith("psycopg")


def placeholder(conn: Any) -> str:
    return "%s" if is_postgres(conn) else "?"
