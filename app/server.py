#!/usr/bin/env python3
"""
Traefik Traffic & Security Monitor
Streams JSON access logs from Traefik pods via Kubernetes API, classifies traffic
(human, bot, scanner, attacks/probes), persists in SQLite, and serves a dashboard API + UI.
"""

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("DB_PATH", "/data/traffic.db")
PORT = int(os.environ.get("PORT", "8080"))
TRAEFIK_NAMESPACE = os.environ.get("TRAEFIK_NAMESPACE", "traefik")
TRAEFIK_LABEL = os.environ.get("TRAEFIK_LABEL", "app.kubernetes.io/name=traefik")
SELF_HOST = os.environ.get("SELF_HOST", "").lower()
RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "14"))
MAX_ROWS = int(os.environ.get("MAX_ROWS", "500000"))
UI_PATH = os.environ.get("UI_PATH", "/app/index.html")
STATIC_DIR = os.path.dirname(os.path.abspath(UI_PATH))
STATIC_ASSETS = {
    "/favicon.ico": ("favicon.ico", "image/x-icon"),
    "/favicon.png": ("favicon.png", "image/png"),
    "/apple-touch-icon.png": ("apple-touch-icon.png", "image/png"),
}

# ---------------------------------------------------------------------------
# Classification Rules
# ---------------------------------------------------------------------------

ATTACK_RULES = [
    # (tag, label, severity, target: 'path'|'ua'|'both', compiled regex)
    ("sqli", "SQL Injection", "critical", "path", re.compile(
        r"(\bunion\b.{0,30}\bselect\b|\bselect\b.{0,30}\bfrom\b.{0,30}\b(information_schema|mysql|pg_catalog|sysobjects)\b|"
        r"\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|"
        r"\bwaitfor\s+delay\b|\bxp_cmdshell\b|['\"]\s*;\s*(drop|delete|insert|update|exec)\b|"
        r"\bextractvalue\s*\(|\bupdatexml\s*\(|\bconcat\s*\(.*0x)", re.I)),
    ("rce", "RCE / Exploit", "critical", "both", re.compile(
        r"(\$\{jndi:|eval-stdin\.php|phpunit|think\\app|invokefunction|call_user_func_array|"
        r"/cgi-bin/|/boaform/|/hnap1|/telerik\.web\.ui|/solr/admin|/struts|/invoker/jmxinvokerservlet|"
        r"/manager/html|/geoserver/web|/nacos/v1|/jolokia|;\s*(wget|curl|sh|bash|nc|python|perl)\s+|"
        r"\|\s*(wget|curl|sh|bash|id|whoami|cat\s+/etc))", re.I)),
    ("lfi", "Path Traversal / LFI", "critical", "path", re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self/environ|/proc/version|"
        r"win\.ini|boot\.ini|php://(filter|input)|file:///|expect://)", re.I)),
    ("xss", "XSS Probe", "high", "path", re.compile(
        r"(<script\b|</script>|javascript:|on(error|load|mouseover|focus|click)\s*=|"
        r"<svg[^>]*onload|<img[^>]*onerror|document\.cookie|alert\s*\()", re.I)),
    ("attack-tool", "Attack Tool UA", "high", "ua", re.compile(
        r"(sqlmap|nikto|nuclei|masscan|zgrab|nmap|acunetix|nessus|openvas|gobuster|dirbuster|"
        r"ffuf|feroxbuster|wfuzz|hydra|metasploit|burpsuite|havij|wpscan|jaeles|xray|commix|"
        r"dalfox|arachni|w3af|netsparker|appscan|qualys|invicti|grabber|skipfish|paros|webinspect|"
        r"morfeus|zmeu|jorgee|masscan-ng|palo\s*alto\s*networks\s*xpanse)", re.I)),
    ("secret-probe", "Secret / Config Leak Probe", "high", "path", re.compile(
        r"(/\.env\b|/\.git(/|$)|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/\.htaccess|/\.htpasswd|/\.ds_store|"
        r"/wp-config|phpinfo\.php|/config\.(php|json|yml|yaml|bak|old)|/docker-compose|"
        r"/id_rsa|/credentials|/secrets\.|/backup\.(sql|zip|tar|gz)|/dump\.sql|/db\.sql|"
        r"/actuator(/|$)|/server-status|/server-info|/debug/pprof|/elmah\.axd|/trace\.axd|"
        r"/\.kube/|/\.docker/|/swagger-ui|/v2/api-docs|/graphql/console)", re.I)),
    ("cms-probe", "CMS / Admin Probe", "medium", "path", re.compile(
        r"(/wp-login\.php|/wp-admin(/|$)|/xmlrpc\.php|/wp-includes/|/wp-content/|/wlwmanifest\.xml|"
        r"/wp-json/wp/v2/users|/phpmyadmin|/pma(/|$)|/myadmin|/adminer|/mysql|/joomla|/drupal|"
        r"/magento|/autodiscover/autodiscover\.xml|/owa/|/ecp/|/vendor/phpunit|/fckeditor|"
        r"/ckfinder|/elfinder|/shell\.php|/c99\.php|/r57\.php|/webshell|/alfa\.php|/x\.php)", re.I)),
]

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

BOT_RULES = [
    ("Googlebot", re.compile(r"googlebot|google-inspectiontool|adsbot-google|mediapartners-google|apis-google|googleother", re.I)),
    ("Bingbot", re.compile(r"bingbot|msnbot|adidxbot|bingpreview", re.I)),
    ("Applebot", re.compile(r"applebot", re.I)),
    ("DuckDuckBot", re.compile(r"duckduckbot|duckduckgo", re.I)),
    ("YandexBot", re.compile(r"yandexbot|yandeximages|yandex", re.I)),
    ("Baiduspider", re.compile(r"baiduspider", re.I)),
    ("GPTBot / OpenAI", re.compile(r"gptbot|oai-searchbot|chatgpt-user", re.I)),
    ("ClaudeBot", re.compile(r"claudebot|claude-web|anthropic-ai", re.I)),
    ("PerplexityBot", re.compile(r"perplexitybot|perplexity-user", re.I)),
    ("ByteSpider", re.compile(r"bytespider", re.I)),
    ("Meta / Facebook", re.compile(r"facebookexternalhit|meta-externalagent|meta-externalfetcher|facebot", re.I)),
    ("Twitter / X", re.compile(r"twitterbot", re.I)),
    ("LinkedInBot", re.compile(r"linkedinbot", re.I)),
    ("WhatsApp / Social", re.compile(r"whatsapp|telegrambot|discordbot|slackbot|pinterestbot|redditbot", re.I)),
    ("SEO Crawler", re.compile(r"ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|screaming frog|rogerbot|seznambot|ccbot|dataforseobot|barkrowler|blexbot|amazonbot", re.I)),
    ("Cloudflare", re.compile(r"cloudflare|cf-worker", re.I)),
    ("Monitor / Probe", re.compile(r"uptimerobot|pingdom|statuscake|datadog|newrelic|site24x7|kube-probe|prometheus|alerthawk|hetrixtools|better\s*uptime|freshping|checkly", re.I)),
    ("Other Bot", re.compile(r"bot\b|crawler|spider|slurp|fetcher|archiver|ia_archiver|feedfetcher", re.I)),
]

SCANNER_UA_RE = re.compile(
    r"(^$|^-?$|\bcurl/|\bwget/|\bpython-requests|\bpython-urllib|\baiohttp|\bhttpx|\bgo-http-client|"
    r"\baxios/|\bnode-fetch|\bundici|\bjava/|\bokhttp|\blibwww-perl|\bscrapy|\bheadlesschrome|"
    r"\bphantomjs|\bpuppeteer|\bplaywright|\bselenium|\bcensys|\bshodan|\binternetmeasurement|"
    r"\bexpanse|\bl9explore|\bl9tcpid|\bfasthttp|\bruby\b|\bphp/|\bguzzlehttp|\bhttpclient|"
    r"\bpostmanruntime|\binsomnia|\btestcheck|\bscanner|\bcheck_http|\bnetcraft|\bzoominfo|"
    r"\bkeys-so-bot|\bpalo alto|\bbitdiscovery|\bdriftnet|\bshadowserver)", re.I)

SCANNER_404_EXT_RE = re.compile(
    r"\.(php|asp|aspx|jsp|jspx|cgi|pl|bak|old|orig|save|swp|sql|zip|tar|gz|tgz|rar|7z|env|ini|conf|cfg|log|yml|yaml)(\?|$)", re.I)

BROWSER_RULES = [
    ("Edge", re.compile(r"edg/|edga/|edgios/", re.I)),
    ("Opera", re.compile(r"opr/|opera", re.I)),
    ("Chrome", re.compile(r"chrome/|crios/", re.I)),
    ("Firefox", re.compile(r"firefox/|fxios/", re.I)),
    ("Safari", re.compile(r"safari/", re.I)),
]


def decode_path(path: str) -> str:
    try:
        once = urllib.parse.unquote(path)
        return urllib.parse.unquote(once)
    except Exception:
        return path


def classify_request(path: str, ua: str, status: int, method: str):
    decoded = decode_path(path or "")
    ua_clean = (ua or "").strip()

    tags = []
    best_sev = "none"
    best_label = ""

    for tag, label, sev, target, regex in ATTACK_RULES:
        matched = False
        if target in ("path", "both") and regex.search(decoded):
            matched = True
        if target in ("ua", "both") and regex.search(ua_clean):
            matched = True
        if matched:
            tags.append(tag)
            if SEVERITY_RANK[sev] > SEVERITY_RANK[best_sev]:
                best_sev = sev
                best_label = label

    # Unusual HTTP methods like CONNECT / TRACE / PROPFIND
    if method in ("TRACE", "TRACK", "CONNECT", "PROPFIND", "SEARCH"):
        tags.append("weird-method")
        if SEVERITY_RANK["medium"] > SEVERITY_RANK[best_sev]:
            best_sev = "medium"
            best_label = f"Suspicious Method ({method})"

    if tags:
        return "attack", best_label, best_sev, ",".join(tags)

    # Check known bots / crawlers
    for bot_name, regex in BOT_RULES:
        if regex.search(ua_clean):
            return "bot", bot_name, "none", ""

    # Check automated scanners / CLI clients / empty UA / 404 probing sensitive extensions
    if SCANNER_UA_RE.search(ua_clean):
        sub = "Empty UA" if not ua_clean or ua_clean == "-" else ua_clean.split("/")[0].split(" ")[0][:28]
        sev = "low" if status in (400, 401, 403, 404, 405, 429) else "none"
        return "scanner", sub, sev, ("http-probe" if sev == "low" else "")

    if status == 404 and SCANNER_404_EXT_RE.search(decoded):
        return "scanner", "File/Ext Probe", "low", "ext-probe"

    # Standard browser / human
    for browser, regex in BROWSER_RULES:
        if regex.search(ua_clean):
            return "human", browser, "none", ""

    if "mozilla/" in ua_clean.lower():
        return "human", "Browser", "none", ""

    return "scanner", (ua_clean[:28] if ua_clean else "Unknown"), "none", ""


def extract_client_ip(rec: dict) -> str:
    cf = rec.get("request_Cf-Connecting-Ip") or rec.get("request_CF-Connecting-IP")
    if cf and cf != "-":
        return cf.strip()
    xff = rec.get("request_X-Forwarded-For") or rec.get("request_X-Forwarded-for")
    if xff and xff != "-":
        first = xff.split(",")[0].strip()
        if first:
            return first
    xri = rec.get("request_X-Real-Ip") or rec.get("request_X-Real-IP")
    if xri and xri != "-":
        return xri.strip()
    return (rec.get("ClientHost") or "unknown").strip()


def parse_timestamp(rec: dict) -> float:
    raw = rec.get("StartUTC") or rec.get("time") or ""
    if raw:
        try:
            # Handle nanoseconds in ISO timestamp
            s = raw.replace("Z", "+00:00")
            if "." in s:
                head, rest = s.split(".", 1)
                if "+" in rest:
                    frac, tz = rest.split("+", 1)
                    s = f"{head}.{frac[:6]}+{tz}"
                elif "-" in rest:
                    frac, tz = rest.split("-", 1)
                    s = f"{head}.{frac[:6]}-{tz}"
            return datetime.fromisoformat(s).timestamp()
        except Exception:
            pass
    return time.time()


def status_class_of(code: int) -> str:
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    if 500 <= code < 600:
        return "5xx"
    return "other"


# ---------------------------------------------------------------------------
# Database Layer
# ---------------------------------------------------------------------------

db_lock = threading.Lock()


def open_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("PRAGMA cache_size=-32000;")
    return conn


def init_db():
    conn = open_db()
    with conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dedup_key TEXT UNIQUE,
                ts REAL NOT NULL,
                client_ip TEXT NOT NULL,
                country TEXT NOT NULL,
                host TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status INTEGER NOT NULL,
                status_class TEXT NOT NULL,
                duration_ms REAL NOT NULL,
                bytes INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                scheme TEXT NOT NULL,
                router TEXT NOT NULL,
                service TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                referer TEXT NOT NULL,
                category TEXT NOT NULL,
                subcategory TEXT NOT NULL,
                severity TEXT NOT NULL,
                threat_tags TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_req_ts_host ON requests(ts, host);
            CREATE INDEX IF NOT EXISTS idx_req_ts_cat ON requests(ts, category);
            CREATE INDEX IF NOT EXISTS idx_req_ts_sc ON requests(ts, status_class);
            CREATE INDEX IF NOT EXISTS idx_req_ts_ip ON requests(ts, client_ip);
        """)
    conn.close()


# ---------------------------------------------------------------------------
# Kubernetes Traefik Log Collector
# ---------------------------------------------------------------------------

collector_state = {
    "status": "starting",
    "pods": [],
    "lines_ingested": 0,
    "last_event_ts": 0.0,
    "last_error": "",
    "started_at": time.time(),
}


class K8sLogCollector:
    def __init__(self):
        self.write_conn = open_db()
        self.batch = []
        self.batch_lock = threading.Lock()
        self.watched_pods = {}
        self.k8s_host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        self.k8s_port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
        self.token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        self.ca_path = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        self.ssl_ctx = ssl.create_default_context(cafile=self.ca_path) if os.path.exists(self.ca_path) else ssl._create_unverified_context()

    def _token(self) -> str:
        with open(self.token_path, "r", encoding="utf-8") as f:
            return f.read().strip()

    def _api_request(self, path: str, timeout: int = 30):
        url = f"https://{self.k8s_host}:{self.k8s_port}{path}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {self._token()}"})
        return urllib.request.urlopen(req, context=self.ssl_ctx, timeout=timeout)

    def _flush_loop(self):
        last_prune = time.time()
        while True:
            time.sleep(0.5)
            rows = None
            with self.batch_lock:
                if self.batch:
                    rows = self.batch
                    self.batch = []
            if rows:
                try:
                    with db_lock:
                        self.write_conn.executemany(
                            """INSERT OR IGNORE INTO requests (
                                dedup_key, ts, client_ip, country, host, method, path,
                                status, status_class, duration_ms, bytes, protocol, scheme,
                                router, service, user_agent, referer, category, subcategory,
                                severity, threat_tags
                            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            rows,
                        )
                        self.write_conn.commit()
                    collector_state["lines_ingested"] += len(rows)
                    collector_state["last_event_ts"] = time.time()
                except Exception as e:
                    collector_state["last_error"] = f"db write: {e}"

            # Periodic retention pruning every 30 minutes
            if time.time() - last_prune > 1800:
                last_prune = time.time()
                try:
                    cutoff = time.time() - (RETENTION_DAYS * 86400)
                    with db_lock:
                        self.write_conn.execute("DELETE FROM requests WHERE ts < ?", (cutoff,))
                        self.write_conn.execute(
                            "DELETE FROM requests WHERE id NOT IN (SELECT id FROM requests ORDER BY id DESC LIMIT ?)",
                            (MAX_ROWS,),
                        )
                        self.write_conn.commit()
                except Exception as e:
                    collector_state["last_error"] = f"prune: {e}"

    def _ingest_line(self, line: str):
        line = line.strip()
        if not line.startswith("{"):
            return
        try:
            rec = json.loads(line)
        except Exception:
            return

        # Must look like a Traefik access log
        if "DownstreamStatus" not in rec or "RequestMethod" not in rec:
            return
        # Skip internal Traefik health pings
        if rec.get("entryPointName") == "traefik" and rec.get("RequestPath") == "/ping":
            return

        ts = parse_timestamp(rec)
        client_ip = extract_client_ip(rec)
        country = (rec.get("request_Cf-Ipcountry") or rec.get("request_CF-IPCountry") or "--").strip().upper()
        if not country or country == "-":
            country = "--"
        host = (rec.get("RequestHost") or rec.get("RequestAddr") or "unknown").split(":")[0].lower()
        method = (rec.get("RequestMethod") or "GET").upper()[:16]
        path = (rec.get("RequestPath") or "/")[:2048]
        status = int(rec.get("DownstreamStatus") or 0)
        sc = status_class_of(status)
        dur_ns = int(rec.get("Duration") or 0)
        duration_ms = round(dur_ns / 1_000_000.0, 2)
        byte_size = int(rec.get("DownstreamContentSize") or 0)
        protocol = (rec.get("RequestProtocol") or "")[:16]
        scheme = (rec.get("RequestScheme") or rec.get("entryPointName") or "http")[:16]
        router = (rec.get("RouterName") or "")[:128]
        service = (rec.get("KubernetesServiceName") or rec.get("ServiceName") or "")[:128]
        ua = (rec.get("request_User-Agent") or "")[:512]
        referer = (rec.get("request_Referer") or "")[:512]

        category, subcategory, severity, threat_tags = classify_request(path, ua, status, method)

        raw_key = f"{rec.get('StartUTC','')}|{rec.get('RequestCount','')}|{client_ip}|{host}|{method}|{path}|{status}|{dur_ns}"
        dedup_key = hashlib.sha1(raw_key.encode("utf-8", errors="ignore")).hexdigest()

        row = (
            dedup_key, ts, client_ip, country, host, method, path,
            status, sc, duration_ms, byte_size, protocol, scheme,
            router, service, ua, referer, category, subcategory,
            severity, threat_tags,
        )
        with self.batch_lock:
            self.batch.append(row)

    def _watch_pod(self, pod_name: str):
        since_seconds = 3600
        while pod_name in self.watched_pods:
            try:
                q = urllib.parse.urlencode({
                    "follow": "true",
                    "sinceSeconds": str(since_seconds),
                    "tailLines": "5000",
                })
                path = f"/api/v1/namespaces/{TRAEFIK_NAMESPACE}/pods/{pod_name}/log?{q}"
                collector_state["status"] = "streaming"
                with self._api_request(path, timeout=None) as resp:
                    since_seconds = 15
                    for raw_line in resp:
                        if pod_name not in self.watched_pods:
                            break
                        self._ingest_line(raw_line.decode("utf-8", errors="replace"))
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    break
                collector_state["last_error"] = f"pod {pod_name} HTTP {e.code}"
                time.sleep(3)
            except Exception as e:
                collector_state["last_error"] = f"pod {pod_name}: {e}"
                time.sleep(3)
        self.watched_pods.pop(pod_name, None)

    def _discover_loop(self):
        while True:
            try:
                q = urllib.parse.urlencode({"labelSelector": TRAEFIK_LABEL})
                with self._api_request(f"/api/v1/namespaces/{TRAEFIK_NAMESPACE}/pods?{q}", timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                active = set()
                for item in data.get("items", []):
                    phase = item.get("status", {}).get("phase")
                    name = item.get("metadata", {}).get("name")
                    if name and phase == "Running":
                        active.add(name)
                        if name not in self.watched_pods:
                            t = threading.Thread(target=self._watch_pod, args=(name,), daemon=True)
                            self.watched_pods[name] = t
                            t.start()
                for gone in list(self.watched_pods.keys()):
                    if gone not in active:
                        self.watched_pods.pop(gone, None)
                collector_state["pods"] = sorted(active)
                if not active:
                    collector_state["status"] = "no-traefik-pods"
            except Exception as e:
                collector_state["status"] = "discovery-error"
                collector_state["last_error"] = str(e)
            time.sleep(10)

    def start(self):
        threading.Thread(target=self._flush_loop, daemon=True).start()
        threading.Thread(target=self._discover_loop, daemon=True).start()


# ---------------------------------------------------------------------------
# Query Helpers
# ---------------------------------------------------------------------------

WINDOW_SPEC = {
    "15m": (900, 30),
    "1h": (3600, 120),
    "6h": (21600, 600),
    "24h": (86400, 1800),
    "7d": (604800, 14400),
    "all": (0, 3600),
}


def build_where(params: dict):
    now = time.time()
    window = params.get("window", "1h")
    secs, bucket = WINDOW_SPEC.get(window, (3600, 120))
    clauses = []
    args = []

    if secs > 0:
        clauses.append("ts >= ?")
        args.append(now - secs)

    if params.get("exclude_self", "1") == "1":
        clauses.append("host != ?")
        args.append(SELF_HOST)

    host = (params.get("host") or "").strip().lower()
    if host:
        clauses.append("host = ?")
        args.append(host)

    category = (params.get("category") or "").strip().lower()
    if category in ("human", "bot", "scanner", "attack"):
        clauses.append("category = ?")
        args.append(category)

    status_class = (params.get("status_class") or "").strip().lower()
    if status_class in ("2xx", "3xx", "4xx", "5xx", "other"):
        clauses.append("status_class = ?")
        args.append(status_class)

    ip = (params.get("ip") or "").strip()
    if ip:
        clauses.append("client_ip = ?")
        args.append(ip)

    q = (params.get("q") or "").strip()
    if q:
        like = f"%{q}%"
        clauses.append("(path LIKE ? OR user_agent LIKE ? OR client_ip LIKE ? OR host LIKE ? OR subcategory LIKE ? OR threat_tags LIKE ?)")
        args.extend([like, like, like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where_sql, args, secs, bucket, now


def query_overview(params: dict) -> dict:
    conn = open_db()
    try:
        where_sql, args, secs, bucket, now = build_where(params)

        # KPIs
        kpi_row = conn.execute(
            f"""SELECT
                COUNT(*) AS total,
                COUNT(DISTINCT client_ip) AS unique_ips,
                COUNT(DISTINCT country) AS countries,
                SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END) AS s2xx,
                SUM(CASE WHEN status_class='3xx' THEN 1 ELSE 0 END) AS s3xx,
                SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END) AS s4xx,
                SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END) AS s5xx,
                SUM(CASE WHEN category='human' THEN 1 ELSE 0 END) AS human,
                SUM(CASE WHEN category='bot' THEN 1 ELSE 0 END) AS bot,
                SUM(CASE WHEN category='scanner' THEN 1 ELSE 0 END) AS scanner,
                SUM(CASE WHEN category='attack' THEN 1 ELSE 0 END) AS attack,
                COALESCE(AVG(duration_ms), 0) AS avg_ms,
                COALESCE(SUM(bytes), 0) AS total_bytes,
                MIN(ts) AS min_ts,
                MAX(ts) AS max_ts
            FROM requests {where_sql}""",
            args,
        ).fetchone()

        total = kpi_row["total"] or 0
        span_mins = max((secs / 60.0) if secs > 0 else max(((kpi_row["max_ts"] or now) - (kpi_row["min_ts"] or now)) / 60.0, 1.0), 1.0)

        # P95 latency
        p95_ms = 0.0
        if total > 0:
            offset = int(total * 0.95)
            p95_row = conn.execute(
                f"SELECT duration_ms FROM requests {where_sql} ORDER BY duration_ms ASC LIMIT 1 OFFSET ?",
                args + [min(offset, total - 1)],
            ).fetchone()
            if p95_row:
                p95_ms = round(p95_row["duration_ms"], 2)

        # Auto bucket sizing for "all"
        if secs == 0 and kpi_row["min_ts"] and kpi_row["max_ts"]:
            span = max(kpi_row["max_ts"] - kpi_row["min_ts"], 300)
            bucket = max(int(span / 48), 60)

        # Time series
        ts_rows = conn.execute(
            f"""SELECT
                CAST(ts / ? AS INTEGER) * ? AS bucket_ts,
                COUNT(*) AS total,
                SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END) AS s2xx,
                SUM(CASE WHEN status_class='3xx' THEN 1 ELSE 0 END) AS s3xx,
                SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END) AS s4xx,
                SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END) AS s5xx,
                SUM(CASE WHEN category='human' THEN 1 ELSE 0 END) AS human,
                SUM(CASE WHEN category='bot' THEN 1 ELSE 0 END) AS bot,
                SUM(CASE WHEN category='scanner' THEN 1 ELSE 0 END) AS scanner,
                SUM(CASE WHEN category='attack' THEN 1 ELSE 0 END) AS attack
            FROM requests {where_sql}
            GROUP BY bucket_ts
            ORDER BY bucket_ts ASC""",
            [bucket, bucket] + args,
        ).fetchall()

        # Fill empty buckets for fixed windows
        ts_map = {int(r["bucket_ts"]): dict(r) for r in ts_rows}
        timeseries = []
        if secs > 0:
            start_b = int((now - secs) // bucket) * bucket
            end_b = int(now // bucket) * bucket
            cur = start_b
            while cur <= end_b:
                entry = ts_map.get(cur) or {
                    "bucket_ts": cur, "total": 0, "s2xx": 0, "s3xx": 0, "s4xx": 0, "s5xx": 0,
                    "human": 0, "bot": 0, "scanner": 0, "attack": 0,
                }
                timeseries.append(entry)
                cur += bucket
        else:
            timeseries = [dict(r) for r in ts_rows]

        # Status codes
        status_codes = [dict(r) for r in conn.execute(
            f"SELECT status, status_class, COUNT(*) AS count FROM requests {where_sql} GROUP BY status ORDER BY count DESC LIMIT 15",
            args,
        ).fetchall()]

        # Traffic subcategories (bots & attacks)
        attack_types = [dict(r) for r in conn.execute(
            f"""SELECT subcategory, severity, COUNT(*) AS count, COUNT(DISTINCT client_ip) AS ips
                FROM requests {where_sql} {'AND' if where_sql else 'WHERE'} category='attack'
                GROUP BY subcategory ORDER BY count DESC LIMIT 12""",
            args,
        ).fetchall()]

        bot_types = [dict(r) for r in conn.execute(
            f"""SELECT subcategory, COUNT(*) AS count
                FROM requests {where_sql} {'AND' if where_sql else 'WHERE'} category IN ('bot','scanner')
                GROUP BY subcategory ORDER BY count DESC LIMIT 12""",
            args,
        ).fetchall()]

        # Hosts breakdown
        hosts = [dict(r) for r in conn.execute(
            f"""SELECT host, COUNT(*) AS total,
                SUM(CASE WHEN status_class='2xx' THEN 1 ELSE 0 END) AS s2xx,
                SUM(CASE WHEN status_class='4xx' THEN 1 ELSE 0 END) AS s4xx,
                SUM(CASE WHEN status_class='5xx' THEN 1 ELSE 0 END) AS s5xx,
                SUM(CASE WHEN category='attack' THEN 1 ELSE 0 END) AS attacks,
                SUM(CASE WHEN category IN ('bot','scanner') THEN 1 ELSE 0 END) AS bots,
                ROUND(AVG(duration_ms), 1) AS avg_ms
            FROM requests {where_sql}
            GROUP BY host ORDER BY total DESC LIMIT 20""",
            args,
        ).fetchall()]

        # Countries
        countries = [dict(r) for r in conn.execute(
            f"""SELECT country, COUNT(*) AS total,
                SUM(CASE WHEN category='attack' THEN 1 ELSE 0 END) AS attacks
            FROM requests {where_sql}
            GROUP BY country ORDER BY total DESC LIMIT 15""",
            args,
        ).fetchall()]

        # Top Client IPs
        top_ips = [dict(r) for r in conn.execute(
            f"""SELECT client_ip, MAX(country) AS country, COUNT(*) AS total,
                SUM(CASE WHEN status_class IN ('4xx','5xx') THEN 1 ELSE 0 END) AS errors,
                SUM(CASE WHEN category='attack' THEN 1 ELSE 0 END) AS attacks,
                SUM(CASE WHEN category='scanner' THEN 1 ELSE 0 END) AS scanners,
                SUM(CASE WHEN category='bot' THEN 1 ELSE 0 END) AS bots,
                MAX(subcategory) AS top_label
            FROM requests {where_sql}
            GROUP BY client_ip ORDER BY total DESC LIMIT 20""",
            args,
        ).fetchall()]

        # Top Paths & Top Error Paths
        top_paths = [dict(r) for r in conn.execute(
            f"""SELECT host, path, COUNT(*) AS total,
                SUM(CASE WHEN status_class IN ('4xx','5xx') THEN 1 ELSE 0 END) AS errors,
                ROUND(AVG(duration_ms), 1) AS avg_ms
            FROM requests {where_sql}
            GROUP BY host, path ORDER BY total DESC LIMIT 15""",
            args,
        ).fetchall()]

        top_error_paths = [dict(r) for r in conn.execute(
            f"""SELECT host, path, status, COUNT(*) AS total, MAX(category) AS category
            FROM requests {where_sql} {'AND' if where_sql else 'WHERE'} status >= 400
            GROUP BY host, path, status ORDER BY total DESC LIMIT 15""",
            args,
        ).fetchall()]

        # Recent Attacks / Suspicious Probes
        recent_attacks = [dict(r) for r in conn.execute(
            f"""SELECT id, ts, client_ip, country, host, method, path, status,
                duration_ms, user_agent, category, subcategory, severity, threat_tags
            FROM requests {where_sql} {'AND' if where_sql else 'WHERE'} (category='attack' OR severity IN ('low','medium','high','critical'))
            ORDER BY ts DESC LIMIT 50""",
            args,
        ).fetchall()]

        # All known hosts for filter dropdown (ignoring host filter)
        all_hosts = [r["host"] for r in conn.execute(
            "SELECT DISTINCT host FROM requests ORDER BY host ASC LIMIT 50"
        ).fetchall()]

        return {
            "kpis": {
                "total": total,
                "rpm": round(total / span_mins, 1),
                "unique_ips": kpi_row["unique_ips"] or 0,
                "countries": kpi_row["countries"] or 0,
                "s2xx": kpi_row["s2xx"] or 0,
                "s3xx": kpi_row["s3xx"] or 0,
                "s4xx": kpi_row["s4xx"] or 0,
                "s5xx": kpi_row["s5xx"] or 0,
                "human": kpi_row["human"] or 0,
                "bot": kpi_row["bot"] or 0,
                "scanner": kpi_row["scanner"] or 0,
                "attack": kpi_row["attack"] or 0,
                "avg_ms": round(kpi_row["avg_ms"] or 0.0, 1),
                "p95_ms": p95_ms,
                "total_bytes": kpi_row["total_bytes"] or 0,
            },
            "timeseries": timeseries,
            "bucket_sec": bucket,
            "status_codes": status_codes,
            "attack_types": attack_types,
            "bot_types": bot_types,
            "hosts": hosts,
            "countries": countries,
            "top_ips": top_ips,
            "top_paths": top_paths,
            "top_error_paths": top_error_paths,
            "recent_attacks": recent_attacks,
            "all_hosts": all_hosts,
            "collector": collector_state,
            "self_host": SELF_HOST,
            "server_time": now,
        }
    finally:
        conn.close()


def query_logs(params: dict) -> dict:
    conn = open_db()
    try:
        where_sql, args, _, _, _ = build_where(params)
        limit = min(max(int(params.get("limit", "150")), 10), 500)
        rows = [dict(r) for r in conn.execute(
            f"""SELECT id, ts, client_ip, country, host, method, path, status, status_class,
                duration_ms, bytes, protocol, scheme, router, service, user_agent, referer,
                category, subcategory, severity, threat_tags
            FROM requests {where_sql}
            ORDER BY ts DESC LIMIT ?""",
            args + [limit],
        ).fetchall()]
        return {"logs": rows, "count": len(rows)}
    finally:
        conn.close()


def export_csv(params: dict) -> str:
    conn = open_db()
    try:
        where_sql, args, _, _, _ = build_where(params)
        rows = conn.execute(
            f"""SELECT ts, client_ip, country, host, method, path, status, duration_ms, bytes,
                category, subcategory, severity, threat_tags, user_agent, referer
            FROM requests {where_sql}
            ORDER BY ts DESC LIMIT 5000""",
            args,
        ).fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["timestamp_utc", "client_ip", "country", "host", "method", "path", "status",
                         "duration_ms", "bytes", "category", "subcategory", "severity", "threat_tags",
                         "user_agent", "referer"])
        for r in rows:
            ts_str = datetime.fromtimestamp(r["ts"], tz=timezone.utc).isoformat()
            writer.writerow([ts_str, r["client_ip"], r["country"], r["host"], r["method"], r["path"],
                             r["status"], r["duration_ms"], r["bytes"], r["category"], r["subcategory"],
                             r["severity"], r["threat_tags"], r["user_agent"], r["referer"]])
        return buf.getvalue()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------

class MonitorHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Suppress noisy access logs from the dashboard itself
        return

    def _send(self, code: int, body: bytes, content_type: str, extra_headers=None, cache=False):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if cache:
            self.send_header("Cache-Control", "public, max-age=86400")
        else:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        if path == "/healthz":
            self._send(200, b'{"status":"ok"}', "application/json")
            return

        if path == "/" or path == "/index.html":
            try:
                with open(UI_PATH, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except Exception as e:
                self._send(500, f"UI load error: {e}".encode(), "text/plain")
            return

        asset = STATIC_ASSETS.get(path)
        if asset:
            filename, content_type = asset
            try:
                with open(os.path.join(STATIC_DIR, filename), "rb") as f:
                    self._send(200, f.read(), content_type, cache=True)
            except FileNotFoundError:
                self._send(404, b'{"error":"not found"}', "application/json")
            except Exception as e:
                self._send(500, f"Asset load error: {e}".encode(), "text/plain")
            return

        if path == "/api/overview":
            try:
                payload = json.dumps(query_overview(qs)).encode("utf-8")
                self._send(200, payload, "application/json; charset=utf-8")
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}).encode(), "application/json")
            return

        if path == "/api/logs":
            try:
                payload = json.dumps(query_logs(qs)).encode("utf-8")
                self._send(200, payload, "application/json; charset=utf-8")
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}).encode(), "application/json")
            return

        if path == "/api/export":
            try:
                data = export_csv(qs).encode("utf-8")
                self._send(
                    200, data, "text/csv; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="traefik-traffic.csv"'},
                )
            except Exception as e:
                self._send(500, f"Export error: {e}".encode(), "text/plain")
            return

        self._send(404, b'{"error":"not found"}', "application/json")


def main():
    init_db()
    collector = K8sLogCollector()
    collector.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), MonitorHandler)
    print(f"[traefik-monitor] listening on :{PORT}, db={DB_PATH}, watching ns={TRAEFIK_NAMESPACE}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
