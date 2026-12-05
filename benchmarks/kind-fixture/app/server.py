import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

import handlers
import settings
import store


class Request:
    def __init__(self, query, body, session):
        self.query = query
        self.body = body
        self.session = session


def build_routes(config):
    routes = {
        ("POST", "/register"): (handlers.register, None),
        ("POST", "/login"): (handlers.login, None),
        ("GET", "/reports/size"): (handlers.report_size, None),
        ("GET", "/reports/archive-size"): (handlers.archive_size, None),
        ("GET", "/files"): (handlers.read_document, None),
        ("GET", "/banner"): (handlers.banner, None),
        ("GET", "/products"): (handlers.search_products, None),
        ("POST", "/feedback"): (handlers.add_feedback, None),
        ("GET", "/feedback/summary"): (handlers.feedback_summary, None),
        ("GET", "/export/orders"): (handlers.export_orders, None),
        ("GET", "/calc"): (handlers.calc, None),
        ("GET", "/account/calc"): (handlers.account_calc, "user"),
        ("GET", "/admin/calc"): (handlers.admin_calc, "admin"),
        ("GET", "/orders/lookup"): (handlers.order_lookup, None),
        ("GET", "/orders/recent"): (handlers.recent_orders, None),
        ("GET", "/orders/receipt"): (handlers.receipt, None),
        ("POST", "/import/settings"): (handlers.import_settings, None),
        ("GET", "/about"): (handlers.about, None),
    }
    if config["features"]["legacy_export"]:
        routes[("GET", "/legacy/export")] = (handlers.legacy_export_orders, None)
    return routes


def make_handler(routes):
    class Handler(BaseHTTPRequestHandler):
        def _dispatch(self, method):
            url = urlsplit(self.path)
            route = routes.get((method, url.path.rstrip("/") or "/"))
            if route is None:
                return self._send(404, {"error": "not found"})
            handler, role = route
            token = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            session = handlers.SESSIONS.get(token)
            if role and session is None:
                return self._send(401, {"error": "sign in"})
            if role == "admin" and session["role"] != "admin":
                return self._send(403, {"error": "admin only"})
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode() if length else ""
            query = dict(parse_qsl(url.query, keep_blank_values=True))
            try:
                status, payload = handler(Request(query, body, session))
            except Exception:
                status, payload = 500, {"error": "internal error"}
            return self._send(status, payload)

        def _send(self, status, payload):
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._dispatch("GET")

        def do_POST(self):
            self._dispatch("POST")

        def log_message(self, *args):
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    config = settings.load(args.config)
    store.init()
    server = HTTPServer((args.host, args.port), make_handler(build_routes(config)))
    print(f"listening on http://{args.host}:{server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
