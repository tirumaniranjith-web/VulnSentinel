"""Controlled intentionally misconfigured local HTTP test target for QA verification."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class DemoAppHandler(BaseHTTPRequestHandler):
    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        # Intentionally omit CSP, X-Frame-Options, X-Content-Type-Options and set insecure cookie
        self.send_header("Set-Cookie", "demo_session=test123; Path=/")
        self.end_headers()

        if parsed.path == "/search":
            q_val = query.get("q", [""])[0]
            body = f"<html><body><h1>Search</h1><p>Results for: {q_val}</p></body></html>"
        elif parsed.path == "/robots.txt":
            body = "User-agent: *\nDisallow: /admin-portal\nDisallow: /backup/\n"
        elif parsed.path == "/backup/":
            body = "<html><body><h1>Backup Index</h1><a href='config.bak'>config.bak</a></body></html>"
        else:
            body = (
                "<html><body><h1>Demo Test Web App</h1>"
                "<form action='/search' method='GET'>"
                "<input name='q' type='text' /><button type='submit'>Search</button>"
                "</form>"
                "<a href='/robots.txt'>robots</a> | <a href='/backup/'>backup</a>"
                "</body></html>"
            )
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    server = HTTPServer(("0.0.0.0", 8080), DemoAppHandler)
    print("Demo test target listening on 0.0.0.0:8080")
    server.serve_forever()


if __name__ == "__main__":
    main()
