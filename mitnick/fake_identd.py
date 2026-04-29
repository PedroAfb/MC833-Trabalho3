#!/usr/bin/env python3
"""Simple identd server for RSH authentication."""

import socket
import sys
import threading


def handle_ident_request(conn, addr):
    """Handle a single ident request."""
    try:
        data = conn.recv(1024).decode().strip()
        # Parse request: "local_port , remote_port"
        parts = data.split(',')
        if len(parts) == 2:
            # Respond: local_port , remote_port : USERID : OS : username
            response = f"{parts[0].strip()}, {parts[1].strip()} : USERID : UNIX : root\r\n"
            conn.sendall(response.encode())
    except Exception as e:
        print(f"Error handling ident request: {e}", file=sys.stderr)
    finally:
        conn.close()


def run_identd(port=113):
    """Run a simple identd server."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(5)
    print(f"[identd] Listening on port {port}", file=sys.stderr)

    try:
        while True:
            conn, addr = sock.accept()
            threading.Thread(target=handle_ident_request, args=(conn, addr)).start()
    except KeyboardInterrupt:
        print("\n[identd] Shutting down...", file=sys.stderr)
    finally:
        sock.close()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 113
    run_identd(port)
