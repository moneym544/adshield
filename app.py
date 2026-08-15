#!/usr/bin/env python3
"""
AdShield — development server

Serves the extension folder as a website so the interface can be opened in a
browser, including on a phone over the same wifi.

    python3 app.py

Then open the URL it prints. It prints two: one for this machine and one for
any other device on the network, so you do not have to look up your own IP
address before demonstrating on a phone.

Python standard library only. No pip install.

Note on what this does and does not do. The blocking engine is JavaScript,
because a Chrome extension can only be JavaScript. This file does not block
anything; it serves the files. Chrome ignores it entirely when you load the
folder as an unpacked extension.
"""

import http.server
import os
import socket
import sys

PORT = int(os.environ.get("PORT", 8000))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

REQUIRED = ["index.html", "app.js", "manifest.json"]

# A client that closes a keep-alive socket mid-request is normal, not a fault.
# Left unhandled these print a full stack trace and clutter the terminal
# during a demonstration.
QUIET_ERRORS = (ConnectionResetError, BrokenPipeError, ConnectionAbortedError,
                TimeoutError)


def lan_address():
    """Best guess at this machine's address on the local network.

    No packet is actually sent; connect() on a UDP socket only picks the
    interface the kernel would route through.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("10.255.255.255", 1))
        addr = s.getsockname()[0]
        s.close()
        return addr
    except Exception:                                   # noqa: BLE001
        return None


class Handler(http.server.SimpleHTTPRequestHandler):
    server_version = "AdShield/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def handle(self):
        try:
            super().handle()
        except QUIET_ERRORS:
            self.close_connection = True

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except QUIET_ERRORS:
            self.close_connection = True

    def end_headers(self):
        # Edits should show on the next refresh, not the next browser restart.
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        super().end_headers()

    def log_message(self, fmt, *args):
        # One tidy line per request rather than the default noise.
        sys.stdout.write("  %s  %s\n" % (self.log_date_time_string(), fmt % args))


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if isinstance(err, QUIET_ERRORS):
            return
        super().handle_error(request, client_address)


def main():
    missing = [f for f in REQUIRED if not os.path.isfile(os.path.join(BASE_DIR, f))]
    if missing:
        print("")
        print("  !! Missing from this folder: %s" % ", ".join(missing))
        print("  !! Expected in: %s" % BASE_DIR)
        print("")
        if "index.html" in missing or "app.js" in missing:
            sys.exit(1)

    try:
        server = Server(("", PORT), Handler)
    except OSError as err:
        print("")
        print("  !! Could not start on port %d: %s" % (PORT, err))
        print("  !! Something else may already be using it.")
        print("  !! Try: PORT=8001 python3 app.py")
        print("")
        sys.exit(1)

    lan = lan_address()

    print("")
    print("  AdShield")
    print("  ---------------------------------------------")
    print("  On this computer   http://localhost:%d" % PORT)
    if lan:
        print("  On your phone      http://%s:%d" % (lan, PORT))
        print("                     (same wifi network)")
    else:
        print("  On your phone      could not detect this machine's address")
    print("  ---------------------------------------------")
    print("  As a Chrome extension instead:")
    print("    chrome://extensions  ->  Developer mode  ->  Load unpacked")
    print("    then choose this folder:")
    print("    %s" % BASE_DIR)
    print("  ---------------------------------------------")
    print("  Stop with Ctrl+C")
    print("")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.\n")
        server.server_close()


if __name__ == "__main__":
    main()