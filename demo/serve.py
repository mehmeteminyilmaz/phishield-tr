"""Serve the harmless demo pages locally. Chrome resolves *.localhost to loopback, so the host names below look
like phishing to Layer 1 without any DNS or hosts-file changes.

    python demo/serve.py        # then open the printed URLs with the extension loaded
"""
import http.server
import os
import socketserver

PORT = 8000
ROOT = os.path.join(os.path.dirname(__file__), "pages")


class H(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        host = (self.headers.get("Host") or "").split(":")[0]
        sub = host.split(".localhost")[0] if host.endswith(".localhost") else ""
        base = os.path.join(ROOT, sub) if sub and os.path.isdir(os.path.join(ROOT, sub)) else ROOT
        return os.path.join(base, path.lstrip("/").split("?")[0])

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"http://turkiye-gov-giris.localhost:{PORT}/dogrula/   (phishing imitation, Turkish explanation)")
    print(f"http://agent.localhost:{PORT}/                       (Agent Shield: hidden prompt injection)")
    with socketserver.TCPServer(("127.0.0.1", PORT), H) as s:
        s.serve_forever()
