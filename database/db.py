import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "data.db"


def get_conn():
    """Return a SQLite connection to database/data.db (file-based DB)."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def _column_exists(cur, table, column):
    cur.execute(f"PRAGMA table_info({table})")
    cols = [row[1] for row in cur.fetchall()]
    return column in cols


def _add_column_if_missing(cur, table, column, sql_type):
    if not _column_exists(cur, table, column):
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {sql_type}")


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    # Login attempts (all attempts)
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        ip TEXT,
        ip_source TEXT,
        ip_raw TEXT,
        user_agent TEXT,
        fingerprint TEXT,
        success INTEGER,
        attempt_source TEXT,
        created_at TEXT
    )
    """
    )

    # Backwards-compat: add IP provenance fields if missing
    for col, typ in [("ip_source", "TEXT"), ("ip_raw", "TEXT")]:
        _add_column_if_missing(cur, "login_attempts", col, typ)

    # Confirmed attacker sessions
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS attacker_sessions (
        attacker_id TEXT PRIMARY KEY,
        ip TEXT,
        ip_source TEXT,
        ip_raw TEXT,
        user_agent TEXT,
        fingerprint TEXT,
        first_seen TEXT,
        last_seen TEXT,
        risk_score REAL,
        risk_label TEXT,
        model_attack_prob REAL,
        anomaly_score REAL,
        country TEXT,
        region TEXT,
        city TEXT,
        lat REAL,
        lon REAL,
        asn TEXT,
        isp TEXT,
        org TEXT,
        vpn_suspected INTEGER,
        geo_provider TEXT
    )
    """
    )

    # Credentials captured (from fake portal / extension demo)
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS stolen_credentials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attacker_id TEXT,
        username TEXT,
        password TEXT,
        source_url TEXT,
        created_at TEXT
    )
    """
    )


    # Browser/device fingerprints
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS fingerprints (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attacker_id TEXT,
        fingerprint TEXT,
        platform TEXT,
        language TEXT,
        screen TEXT,
        timezone TEXT,
        user_agent TEXT,
        created_at TEXT
    )
    """
    )

    # Activity inside fake environment
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS attacker_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attacker_id TEXT,
        action TEXT,
        resource TEXT,
        meta TEXT,
        created_at TEXT
    )
    """
    )

    # Cache of IP -> approximate geolocation (server-side)
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS ip_geo_cache (
        ip TEXT PRIMARY KEY,
        country TEXT,
        region TEXT,
        city TEXT,
        lat REAL,
        lon REAL,
        asn TEXT,
        isp TEXT,
        org TEXT,
        vpn_suspected INTEGER,
        provider TEXT,
        updated_at TEXT
    )
    """
    )


    # Backwards-compat: login_attempts may exist without forwarded-ip details
    for col, typ in [
        ("ip_source", "TEXT"),
        ("ip_raw", "TEXT"),
    ]:
        _add_column_if_missing(cur, "login_attempts", col, typ)

    # Backwards-compat: if an older DB exists without new geo columns
    for col, typ in [
        ("country", "TEXT"),
        ("region", "TEXT"),
        ("city", "TEXT"),
        ("lat", "REAL"),
        ("lon", "REAL"),
        ("asn", "TEXT"),
        ("isp", "TEXT"),
        ("org", "TEXT"),
        ("vpn_suspected", "INTEGER"),
        ("provider", "TEXT"),
        ("ip_source", "TEXT"),
        ("ip_raw", "TEXT"),
        ("geo_provider", "TEXT"),
    ]:
        _add_column_if_missing(cur, "attacker_sessions", col, typ)

    for col, typ in [
        ("asn", "TEXT"),
        ("isp", "TEXT"),
        ("org", "TEXT"),
        ("vpn_suspected", "INTEGER"),
        ("provider", "TEXT"),
    ]:
        _add_column_if_missing(cur, "ip_geo_cache", col, typ)

    conn.commit()
    conn.close()
