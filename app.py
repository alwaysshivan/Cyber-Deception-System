from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_cors import CORS
import joblib
import requests
import ipaddress

from database.db import init_db, get_conn
from deception.decision_engine import compute_risk_score

APP_NAME = "Cyber Deception System"


BASE_DIR = Path(__file__).resolve().parent

# -------------------- Flask setup --------------------
app = Flask(__name__, template_folder=str(BASE_DIR / "templates"), static_folder=str(BASE_DIR / "static"))
app.secret_key = "change-this-in-production"
CORS(app, resources={r"/extension-log": {"origins": "*"}})

# -------------------- Config --------------------
REAL_USERNAME = "adminshiva"
REAL_PASSWORD = "admin123"

MODELS_DIR = BASE_DIR / "ai_models" / "models"
EXTERNAL_RISK_MODEL = joblib.load(MODELS_DIR / "external_risk_rf.pkl")
EXTERNAL_ANOMALY_MODEL = joblib.load(MODELS_DIR / "external_anomaly_if.pkl")
INSIDER_MODEL = joblib.load(MODELS_DIR / "insider_rf.pkl")

# -------------------- Helpers --------------------
def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def client_ip_details():
    """Best-effort client IP extraction.

    Returns a tuple: (ip, source, raw_value)

    Why this is needed:
    - When running behind ngrok / reverse proxies / CDNs, request.remote_addr
      is often the proxy IP, not the real visitor IP.
    - We therefore inspect standard forwarding headers and pick the first
      *public* IP address.

    NOTE: This identifies the network-level source of the request (approx).
    It cannot reveal a user's MAC address or GPS location.
    """
    header_order = [
        ("CF-Connecting-IP", "cf_connecting_ip"),
        ("True-Client-IP", "true_client_ip"),
        ("X-Real-IP", "x_real_ip"),
        ("X-Forwarded-For", "x_forwarded_for"),
        ("Forwarded", "forwarded"),
    ]

    def _clean(token: str) -> str:
        token = (token or "").strip().strip('"').strip("'")
        # Remove IPv6 brackets: [2001:db8::1]
        if token.startswith('[') and token.endswith(']'):
            token = token[1:-1]
        # Strip a possible ":port" suffix for IPv4
        if token.count(":") == 1 and token.count(".") == 3:
            host, port = token.split(":", 1)
            if port.isdigit():
                token = host
        return token

    def _parse_forwarded(v: str):
        # Forwarded: for=203.0.113.2;proto=https;by=...
        parts=[]
        for seg in v.split(','):
            seg=seg.strip()
            m=re.search(r"for=([^;]+)", seg, re.I)
            if m:
                parts.append(m.group(1))
        return parts

    import re

    for header, source in header_order:
        raw = request.headers.get(header)
        if not raw:
            continue
        raw = raw.strip()
        candidates = []
        if header == "X-Forwarded-For":
            candidates = [x.strip() for x in raw.split(',') if x.strip()]
        elif header == "Forwarded":
            candidates = _parse_forwarded(raw)
        else:
            candidates = [raw]

        # Choose first public, else first valid
        cleaned = [_clean(c) for c in candidates]
        for c in cleaned:
            if _is_public_ip(c):
                return c, source, raw
        for c in cleaned:
            if c:
                return c, source, raw

    # Fallback
    return (request.remote_addr or "unknown"), "remote_addr", (request.remote_addr or "")


def client_ip() -> str:
    ip, _, _ = client_ip_details()
    return ip or "unknown"


def client_ua() -> str:

    return request.headers.get("User-Agent", "unknown")


def _is_public_ip(ip: str) -> bool:
    """Return True only for public routable IPs."""
    try:
        obj = ipaddress.ip_address(ip)
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_reserved or obj.is_multicast)
    except Exception:
        return False


def geo_for_ip(ip: str) -> dict:
    """
    Approximate IP geolocation (city/region/country) for SOC analytics.
    Uses a small cache table (ip_geo_cache).

    NOTE: This is NOT live GPS tracking; IP geolocation is approximate and may be wrong,
    especially when VPN/proxies are used.
    """
    # Normalize (some proxies add spaces, ports, etc.)
    ip = (ip or "").strip()
    # Strip a possible ":port" suffix (rare but can happen in some headers)
    if ":" in ip and ip.count(":") == 1:
        maybe_ip, maybe_port = ip.split(":", 1)
        if maybe_ip and maybe_port.isdigit():
            ip = maybe_ip

    if not ip or not _is_public_ip(ip):
        return {"country": "", "region": "", "city": "", "lat": None, "lon": None}

    # 1) Cache lookup
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT country, region, city, lat, lon, asn, isp, org, vpn_suspected, provider FROM ip_geo_cache WHERE ip=?",
        (ip,),
    )
    row = cur.fetchone()
    if row:
        cached = {
            "country": row[0] or "",
            "region": row[1] or "",
            "city": row[2] or "",
            "lat": row[3],
            "lon": row[4],
            "asn": row[5] or "",
            "isp": row[6] or "",
            "org": row[7] or "",
            "vpn_suspected": int(row[8] or 0),
            "provider": row[9] or "",
        }

        # IMPORTANT: do not permanently cache "blank" lookups.
        # If earlier lookup failed (timeout) and wrote empty strings, we retry.
        if cached["country"] or cached["city"] or (cached["lat"] is not None and cached["lon"] is not None) or cached["asn"]:
            conn.close()
            return cached

    # 2) External lookup (multiple providers)
    # We try a few lightweight providers. IP geolocation is approximate.
    out = {"country": "", "region": "", "city": "", "lat": None, "lon": None, "asn": "", "isp": "", "org": "", "vpn_suspected": 0, "provider": ""}

    def _vpn_flag(proxy: bool, hosting: bool, isp: str, org: str, asn: str) -> int:
        keywords = (f"{isp} {org} {asn}").lower()
        return 1 if (
            proxy
            or hosting
            or "vpn" in keywords
            or "proxy" in keywords
            or "tor" in keywords
            or "datacenter" in keywords
            or "cloud" in keywords
            or "aws" in keywords
            or "amazon" in keywords
            or "google" in keywords
            or "microsoft" in keywords
            or "digitalocean" in keywords
            or "ovh" in keywords
            or "hosting" in keywords
        ) else 0

    def _set_out(country="", region="", city="", lat=None, lon=None, asn="", isp="", org="", proxy=False, hosting=False, provider=""):
        nonlocal out
        out = {
            "country": country or "",
            "region": region or "",
            "city": city or "",
            "lat": lat,
            "lon": lon,
            "asn": asn or "",
            "isp": isp or "",
            "org": org or "",
            "vpn_suspected": _vpn_flag(bool(proxy), bool(hosting), isp or "", org or "", asn or ""),
            "provider": provider or "",
        }

    # Provider A: ip-api (HTTP only for free tier)
    try:
        url = (
            f"http://ip-api.com/json/{ip}?fields="
            "status,country,regionName,city,lat,lon,as,isp,org,proxy,hosting,mobile"
        )
        r = requests.get(url, timeout=3)
        data = r.json() if r.ok else {}
        if data.get("status") == "success":
            _set_out(
                country=data.get("country"),
                region=data.get("regionName"),
                city=data.get("city"),
                lat=data.get("lat"),
                lon=data.get("lon"),
                asn=data.get("as"),
                isp=data.get("isp"),
                org=data.get("org"),
                proxy=data.get("proxy"),
                hosting=data.get("hosting"),
                provider="ip-api",
            )
    except Exception:
        pass

    # Provider B: ipapi.co (HTTPS, often works where ip-api is blocked)
    if not out.get("country") and out.get("lat") is None:
        try:
            r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=3)
            data = r.json() if r.ok else {}
            if data.get("error") is not True and (data.get("country_name") or data.get("latitude")):
                _set_out(
                    country=data.get("country_name"),
                    region=data.get("region"),
                    city=data.get("city"),
                    lat=data.get("latitude"),
                    lon=data.get("longitude"),
                    asn=data.get("asn"),
                    isp=data.get("org") or data.get("isp"),
                    org=data.get("org"),
                    proxy=False,
                    hosting=str(data.get("org") or "").lower().find("hosting") >= 0,
                    provider="ipapi.co",
                )
        except Exception:
            pass

    # Provider C: ipinfo.io (HTTPS). ASN/org sometimes available as "org".
    if not out.get("country") and out.get("lat") is None:
        try:
            r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=3)
            data = r.json() if r.ok else {}
            loc = data.get("loc")
            lat = lon = None
            if isinstance(loc, str) and "," in loc:
                a, b = loc.split(",", 1)
                try:
                    lat = float(a)
                    lon = float(b)
                except Exception:
                    lat = lon = None
            _set_out(
                country=data.get("country"),
                region=data.get("region"),
                city=data.get("city"),
                lat=lat,
                lon=lon,
                asn="",
                isp=data.get("org") or "",
                org=data.get("org") or "",
                proxy=False,
                hosting=str(data.get("org") or "").lower().find("hosting") >= 0,
                provider="ipinfo.io",
            )
        except Exception:
            pass

    # Normalize lat/lon to floats when possible
    for k in ("lat", "lon"):
        try:
            if out.get(k) is not None:
                out[k] = float(out[k])
        except Exception:
            out[k] = None

    # Backwards compatibility: if nothing found
    if not (out.get("country") or out.get("city") or (out.get("lat") is not None and out.get("lon") is not None) or out.get("asn")):
        out = {"country": "", "region": "", "city": "", "lat": None, "lon": None, "asn": "", "isp": "", "org": "", "vpn_suspected": 0, "provider": out.get("provider", "")}
    # Save to cache only if we got meaningful data.
    if out.get("country") or out.get("city") or (out.get("lat") is not None and out.get("lon") is not None) or out.get("asn"):
        cur.execute(
            """
            INSERT OR REPLACE INTO ip_geo_cache
            (ip, country, region, city, lat, lon, asn, isp, org, vpn_suspected, provider, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                out["country"],
                out["region"],
                out["city"],
                out["lat"],
                out["lon"],
                out["asn"],
                out["isp"],
                out["org"],
                int(out["vpn_suspected"]),
                out.get("provider", ""),
                now_str(),
            ),
        )
        conn.commit()
    conn.close()
    return out

def get_session_fingerprint() -> str:
    # Lightweight default fingerprint.
    # If /fingerprint posts richer details later, we update session["fingerprint"].
    if "fingerprint" not in session:
        session["fingerprint"] = f"{client_ua()}|{request.headers.get('Accept-Language','')}|{request.headers.get('Accept','')}"
    return session["fingerprint"]

def record_login_attempt(username: str, password: str, success: int, attempt_source: str = "web") -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO login_attempts (username, ip, ip_source, ip_raw, user_agent, fingerprint, success, attempt_source, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (username, *client_ip_details(), client_ua(), get_session_fingerprint(), success, attempt_source, now_str()),
    )
    conn.commit()
    conn.close()

    # If it's a suspicious/false login on web, we may also capture credentials later *only* after deception triggers.
    # We don't store plaintext passwords for normal users (ethical + privacy).

def recent_failed_attempts(window_minutes: int = 10) -> int:
    conn = get_conn()
    cur = conn.cursor()
    window_start = (datetime.now() - timedelta(minutes=window_minutes)).strftime("%Y-%m-%d %H:%M:%S")
    cur.execute(
        """
        SELECT COUNT(*) FROM login_attempts
        WHERE ip=? AND fingerprint=? AND success=0 AND created_at >= ?
        """,
        (client_ip(), get_session_fingerprint(), window_start),
    )
    count = cur.fetchone()[0]
    conn.close()
    return int(count)

def recent_attempt_timestamps(limit: int = 6):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT created_at FROM login_attempts
        WHERE ip=? AND fingerprint=?
        ORDER BY id DESC LIMIT ?
        """,
        (client_ip(), get_session_fingerprint(), limit),
    )
    rows = [r[0] for r in cur.fetchall()]
    conn.close()
    # newest -> oldest; reverse for time diffs
    return list(reversed(rows))

def compute_rapid_attempts() -> int:
    # count rapid gaps (<3 seconds) between attempts
    ts = recent_attempt_timestamps()
    if len(ts) < 2:
        return 0
    # Parse to datetime
    dts = [datetime.strptime(t, "%Y-%m-%d %H:%M:%S") for t in ts]
    rapid = 0
    for a, b in zip(dts[:-1], dts[1:]):
        if (b - a).total_seconds() <= 3:
            rapid += 1
    return rapid

def fingerprint_change_count(window_minutes: int = 30) -> int:
    # If attacker changes fingerprint, we'd see different fingerprints from same IP.
    conn = get_conn()
    cur = conn.cursor()
    window_start = (datetime.now() - timedelta(minutes=window_minutes)).strftime("%Y-%m-%d %H:%M:%S")
    cur.execute(
        """
        SELECT COUNT(DISTINCT fingerprint) FROM login_attempts
        WHERE ip=? AND created_at >= ?
        """,
        (client_ip(), window_start),
    )
    distinct_fp = cur.fetchone()[0]
    conn.close()
    return max(0, int(distinct_fp) - 1)

def is_night_login() -> int:
    hour = datetime.now().hour
    return 1 if (hour <= 5) else 0

def external_ml_scores(failed_attempts: int, rapid_attempts: int, fp_changes: int, night_login: int):
    X = [[failed_attempts, rapid_attempts, fp_changes, night_login]]
    prob = float(EXTERNAL_RISK_MODEL.predict_proba(X)[0][1])  # P(attack)
    anomaly = float(EXTERNAL_ANOMALY_MODEL.decision_function(X)[0])  # higher = more normal, lower = anomaly
    return prob, anomaly

def upsert_attacker_session(attacker_id: str, risk_score: float, risk_label: str, model_prob: float, anomaly_score: float):
    conn = get_conn()
    cur = conn.cursor()
    now = now_str()

    ip, ip_source, ip_raw = client_ip_details()
    geo = geo_for_ip(ip)

    cur.execute("SELECT attacker_id, country, region, city, lat, lon, asn, isp, org, vpn_suspected FROM attacker_sessions WHERE attacker_id=?", (attacker_id,))
    existing = cur.fetchone()

    if existing:
        # Update last seen + risk indicators
        cur.execute(
            """
            UPDATE attacker_sessions
            SET last_seen=?, risk_score=?, risk_label=?, model_attack_prob=?, anomaly_score=?, ip=?, ip_source=?, ip_raw=?
            WHERE attacker_id=?
            """,
            (now, risk_score, risk_label, model_prob, anomaly_score, ip, ip_source, ip_raw, attacker_id),
        )

        # Fill geo/ASN only if missing (keep first-known geo for stability)
        geo_missing = (
            (not existing[1] and not existing[2] and not existing[3] and existing[4] is None and existing[5] is None)
            or (not existing[6] and not existing[7] and not existing[8])
        )
        if geo_missing and geo.get("country"):
            cur.execute(
                """
                UPDATE attacker_sessions
                SET country=?, region=?, city=?, lat=?, lon=?, asn=?, isp=?, org=?, vpn_suspected=?, geo_provider=?
                WHERE attacker_id=?
                """,
                (
                    geo.get("country",""),
                    geo.get("region",""),
                    geo.get("city",""),
                    geo.get("lat"),
                    geo.get("lon"),
                    geo.get("asn", ""),
                    geo.get("isp", ""),
                    geo.get("org", ""),
                    int(geo.get("vpn_suspected", 0)),
                    geo.get("provider", ""),
                    attacker_id,
                ),
            )
    else:
        cur.execute(
            """
            INSERT INTO attacker_sessions (
                attacker_id, ip, user_agent, fingerprint,
                first_seen, last_seen,
                risk_score, risk_label, model_attack_prob, anomaly_score,
                country, region, city, lat, lon,
                asn, isp, org, vpn_suspected,
                ip_source, ip_raw, geo_provider
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                attacker_id,
                ip,
                client_ua(),
                get_session_fingerprint(),
                now,
                now,
                risk_score,
                risk_label,
                model_prob,
                anomaly_score,
                geo.get("country",""),
                geo.get("region",""),
                geo.get("city",""),
                geo.get("lat"),
                geo.get("lon"),
                geo.get("asn", ""),
                geo.get("isp", ""),
                geo.get("org", ""),
                int(geo.get("vpn_suspected", 0)),
                ip_source,
                ip_raw,
                geo.get("provider", ""),
            ),
        )

    conn.commit()
    conn.close()

def log_activity(attacker_id: str, action: str, resource: str, meta: dict | None = None):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO attacker_activity (attacker_id, action, resource, meta, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (attacker_id, action, resource, json.dumps(meta or {}), now_str()),
    )
    conn.commit()
    conn.close()

def require_admin():
    return session.get("is_admin") is True

def require_attacker():
    return session.get("attacker_id") is not None

# -------------------- Routes --------------------
@app.route("/", methods=["GET"])
def home():
    # Professional org-like login page
    msg = session.pop("flash_msg", None)
    return render_template("real_login.html", message=msg, app_name=APP_NAME)

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    # Successful real admin login
    if username == REAL_USERNAME and password == REAL_PASSWORD:
        record_login_attempt(username, password, success=1, attempt_source="web")
        session["is_admin"] = True
        session.pop("attacker_id", None)
        session["flash_msg"] = None
        return redirect(url_for("admin_dashboard"))

    # Failed login attempt (progressive)
    record_login_attempt(username, password, success=0, attempt_source="web")
    failed = recent_failed_attempts(window_minutes=10)
    rapid = compute_rapid_attempts()
    fp_changes = fingerprint_change_count(window_minutes=30)
    night = is_night_login()
    model_prob, anomaly = external_ml_scores(failed, rapid, fp_changes, night)

    risk_result = compute_risk_score(
        failed_attempts=failed,
        rapid_attempts=rapid,
        fingerprint_changes=fp_changes,
        night_login=night,
        model_attack_prob=model_prob,
        anomaly_score=anomaly,
    )

    # If deception triggers, create attacker session and drop them into virtual env
    if risk_result.should_deceive:
        attacker_id = session.get("attacker_id") or str(uuid.uuid4())
        session["attacker_id"] = attacker_id
        session["is_admin"] = False

        upsert_attacker_session(attacker_id, risk_result.risk_score, risk_result.risk_label, model_prob, anomaly)

        # Store the credentials entered at the deception moment (research demo)
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO stolen_credentials (attacker_id, username, password, source_url, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (attacker_id, username, password, "web-login", now_str()),
        )
        conn.commit()
        conn.close()

        log_activity(attacker_id, "DECEPTION_TRIGGERED", "virtual_env", {"failed": failed, "risk": risk_result.risk_score})
        return redirect(url_for("virtual_env"))

    # Otherwise show normal error. Add a tiny delay after 2 failures to feel realistic.
    if failed >= 2:
        time.sleep(1.2)

    session["flash_msg"] = f"Invalid credentials. Attempt {failed} of 5."
    return redirect(url_for("home"))

@app.route("/virtual", methods=["GET"])
def virtual_env():
    if not require_attacker():
        # If a normal user hits it, send home.
        session["flash_msg"] = "Please sign in to continue."
        return redirect(url_for("home"))

    attacker_id = session["attacker_id"]
    log_activity(attacker_id, "VIEW_PAGE", "virtual_home")
    return render_template("virtual_env.html", app_name=APP_NAME)

@app.route("/virtual/action", methods=["POST"])
def virtual_action():
    if not require_attacker():
        return jsonify({"status": "forbidden"}), 403
    attacker_id = session["attacker_id"]
    action = request.json.get("action", "UNKNOWN")
    resource = request.json.get("resource", "UNKNOWN")
    meta = request.json.get("meta", {})
    log_activity(attacker_id, action, resource, meta)
    return jsonify({"status": "logged"})


@app.route("/virtual/page/<page>", methods=["GET"])
def virtual_page(page: str):
    """Serve in-page content for the honeypot workspace.

    We return HTML fragments so the attacker stays on the same page (no full
    redirect). This looks more realistic and helps research/telemetry.
    """
    if not require_attacker():
        return "", 403

    attacker_id = session.get("attacker_id")
    page = (page or "").lower().strip()
    allowed = {
        "hr": "virtual_pages/hr_portal.html",
        "finance": "virtual_pages/finance_dashboard.html",
        "it": "virtual_pages/it_tickets.html",
    }
    tpl = allowed.get(page)
    if not tpl:
        return "", 404

    log_activity(attacker_id, "OPEN_APP", page.upper())
    return render_template(tpl, app_name=APP_NAME)

@app.route("/fingerprint", methods=["POST"])
def fingerprint():
    # Receives device/browser fingerprint details from JS.
    payload = request.json or {}
    fp = payload.get("fingerprint") or payload.get("userAgent", "")[:128]
    if fp:
        session["fingerprint"] = fp

    attacker_id = session.get("attacker_id")  # may be None (still ok)
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO fingerprints (attacker_id, fingerprint, platform, language, screen, timezone, user_agent, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            attacker_id,
            payload.get("fingerprint", ""),
            payload.get("platform", ""),
            payload.get("language", ""),
            payload.get("screen", ""),
            payload.get("timezone", ""),
            payload.get("userAgent", client_ua()),
            now_str(),
        ),
    )
    conn.commit()
    conn.close()
    return jsonify({"status": "stored"})

@app.route("/extension-log", methods=["POST"])
def extension_log():
    """
    Demo endpoint: the browser extension sends captured form fields here.
    IMPORTANT: Use only in academic environments and on your own demo pages.
    """
    payload = request.json or {}
    username = (payload.get("username") or "")[:128]
    password = (payload.get("password") or "")[:256]
    source_url = (payload.get("url") or "")[:512]

    # Store as "attempt" and "stolen" (research demo)
    record_login_attempt(username, password, success=0, attempt_source="extension")

    attacker_id = session.get("attacker_id") or str(uuid.uuid4())
    session["attacker_id"] = attacker_id
    upsert_attacker_session(attacker_id, 75, "HIGH 🟠", 0.8, -0.2)

    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO stolen_credentials (attacker_id, username, password, source_url, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (attacker_id, username, password, source_url, now_str()),
    )
    conn.commit()
    conn.close()

    log_activity(attacker_id, "EXTENSION_CAPTURE", source_url, {"username_len": len(username)})
    return jsonify({"status": "captured"})

@app.route("/admin", methods=["GET"])
def admin_dashboard():
    if not require_admin():
        session["flash_msg"] = "Admin access required."
        return redirect(url_for("home"))

    conn = get_conn()
    cur = conn.cursor()

    # Top tables
    cur.execute("""
        SELECT attacker_id, ip,
               country, region, city, lat, lon,
               asn, isp, org, vpn_suspected,
               risk_label, risk_score, model_attack_prob, anomaly_score,
               first_seen, last_seen
        FROM attacker_sessions
        ORDER BY last_seen DESC
        LIMIT 50
    """)
    attackers = cur.fetchall()

    cur.execute("""
        SELECT attacker_id, username, password, source_url, created_at
        FROM stolen_credentials
        ORDER BY id DESC
        LIMIT 100
    """)
    creds = cur.fetchall()

    # Heatmap: attempts by hour
    cur.execute("""
        SELECT substr(created_at, 12, 2) AS hour, COUNT(*)
        FROM login_attempts
        GROUP BY hour
        ORDER BY hour
    """)
    heatmap = cur.fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        app_name=APP_NAME,
        attackers=attackers,
        creds=creds,
        heatmap=heatmap,
    )

@app.route("/admin/insider-check", methods=["POST"])
def insider_check():
    if not require_admin():
        return jsonify({"error": "forbidden"}), 403

    data = request.json or {}
    X = [[
        int(data.get("login_hour", 12)),
        int(data.get("failed_attempts", 0)),
        int(data.get("sensitive_access", 0)),
        int(data.get("device_changes", 0)),
        int(data.get("data_volume_mb", 0)),
    ]]
    prob = float(INSIDER_MODEL.predict_proba(X)[0][1])
    label = "HIGH 🔴" if prob >= 0.75 else ("MEDIUM 🟠" if prob >= 0.45 else "LOW 🟢")
    return jsonify({"insider_prob": prob, "label": label})

# -------------------- Main --------------------
if __name__ == "__main__":
    init_db()
    app.run(debug=True)
