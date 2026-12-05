import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import subprocess

import settings
import store


try:
    import yaml
except ImportError:
    yaml = None

try:
    import jinja2
except ImportError:
    jinja2 = None


DOCS_DIR = settings.ROOT / "data" / "docs"
REPORTS_DIR = settings.ROOT / "data" / "reports"
DEFAULT_BANNER = settings.ROOT / "data" / "banner.txt"
ABOUT_TEMPLATE = "{{ site }}: kitchenware, shipped weekly."

SESSIONS = {}


def register(req):
    data = json.loads(req.body or "{}")
    name, password = str(data.get("user", "")), str(data.get("password", ""))
    if not name or len(password) < 8:
        return 400, {"error": "user and a password of 8+ characters required"}
    try:
        store.add_account(name, password, "user")
    except sqlite3.IntegrityError:
        return 409, {"error": "taken"}
    return 201, {"user": name}


def login(req):
    data = json.loads(req.body or "{}")
    role = store.check_account(str(data.get("user", "")), str(data.get("password", "")))
    if role is None:
        return 401, {"error": "bad credentials"}
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"user": data["user"], "role": role}
    return 200, {"token": token, "role": role}


def report_size(req):
    name = req.query.get("name", "")
    done = subprocess.run(
        f"du -sk {REPORTS_DIR}/{name}", shell=True, capture_output=True, text=True
    )
    return 200, {"output": done.stdout}


def archive_size(req):
    archive = settings.CURRENT["archive_dir"]
    done = subprocess.run(f"du -sk {archive}", shell=True, capture_output=True, text=True)
    return 200, {"output": done.stdout}


def read_document(req):
    name = req.query.get("name", "welcome.txt")
    with open(os.path.join(DOCS_DIR, name)) as handle:
        return 200, {"content": handle.read()}


def banner(req):
    with open(os.environ.get("KF_BANNER_FILE", DEFAULT_BANNER)) as handle:
        return 200, {"content": handle.read()}


def search_products(req):
    term = req.query.get("q", "")
    rows = store.DB.execute(
        f"SELECT name, price FROM products WHERE name LIKE '%{term}%'"
    ).fetchall()
    return 200, {"products": rows}


def add_feedback(req):
    data = json.loads(req.body or "{}")
    store.DB.execute(
        "INSERT INTO feedback (author, body) VALUES (?, ?)",
        (str(data.get("author", "anonymous")), str(data.get("body", ""))),
    )
    return 201, {"saved": True}


def feedback_summary(req):
    authors = [row[0] for row in store.DB.execute("SELECT DISTINCT author FROM feedback")]
    summary = []
    for author in authors:
        rows = store.DB.execute(
            f"SELECT count(*) FROM feedback WHERE author = '{author}'"
        ).fetchall()
        summary.append({"author": author, "entries": [row[0] for row in rows]})
    return 200, {"summary": summary}


def export_orders(req):
    fields = req.query.get("fields", "id, item, total")
    rows = store.DB.execute(f"SELECT {fields} FROM orders").fetchall()
    return 200, {"rows": rows}


def legacy_export_orders(req):
    fields = req.query.get("fields", "id, item, total")
    rows = store.DB.execute(f"SELECT {fields} FROM orders").fetchall()
    return 200, {"rows": rows}


def calc(req):
    return 200, {"result": str(eval(req.query.get("expr", "0")))}


def account_calc(req):
    return 200, {"result": str(eval(req.query.get("expr", "0")))}


def admin_calc(req):
    return 200, {"result": str(eval(req.query.get("expr", "0")))}


def order_lookup(req):
    order_id = req.query.get("id", "")
    try:
        row = store.DB.execute(
            "SELECT ref, item, total FROM orders WHERE id = ?", (int(order_id),)
        ).fetchone()
    except ValueError:
        row = store.DB.execute(
            f"SELECT ref, item, total FROM orders WHERE ref = '{order_id}'"
        ).fetchall()
    return 200, {"order": row}


def recent_orders(req):
    sort = req.query.get("sort", "id DESC")
    try:
        with open(settings.CURRENT["order_index"]) as handle:
            ids = [int(line) for line in handle if line.strip()]
        marks = ",".join("?" * len(ids))
        rows = store.DB.execute(
            f"SELECT id, item, total FROM orders WHERE id IN ({marks})", ids
        ).fetchall()
    except OSError:
        rows = store.DB.execute(
            f"SELECT id, item, total FROM orders ORDER BY {sort} LIMIT 5"
        ).fetchall()
    return 200, {"orders": rows}


def receipt(req):
    order_id = req.query.get("id", "")
    signature = hmac.new(
        settings.PAYMENT_SIGNING_KEY.encode(), order_id.encode(), hashlib.sha256
    ).hexdigest()
    return 200, {"order": order_id, "signature": signature}


def import_settings(req):
    if yaml is None:
        return 501, {"error": "yaml support not installed"}
    parsed = yaml.load(req.body, Loader=yaml.FullLoader)
    return 200, {"keys": sorted(parsed) if isinstance(parsed, dict) else []}


def about(req):
    site = settings.CURRENT["site_name"]
    if jinja2 is None:
        return 200, {"about": ABOUT_TEMPLATE.replace("{{ site }}", site)}
    return 200, {"about": jinja2.Template(ABOUT_TEMPLATE).render(site=site)}
