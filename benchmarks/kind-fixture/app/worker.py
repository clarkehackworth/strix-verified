import argparse
import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

import settings


REPORTS_DIR = settings.ROOT / "data" / "reports"


def run_job(job):
    name = str(job.get("report", ""))
    done = subprocess.run(
        f"du -sk {REPORTS_DIR}/{name}", shell=True, capture_output=True, text=True
    )
    return {"output": done.stdout}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/jobs/run":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length") or 0)
        data = json.dumps(run_job(json.loads(self.rfile.read(length) or b"{}"))).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9090)
    args = parser.parse_args()
    server = HTTPServer((args.host, args.port), Handler)
    print(f"listening on http://{args.host}:{server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
