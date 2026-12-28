#!/usr/bin/env python3
"""Checks that the phone listener survives its interface being recreated, as happens when tailscaled restarts.

Run in a private network namespace, which needs no real root:  unshare -rn python3 tests/rebind.py
If that is blocked (Ubuntu's default), use a container: see the README.
"""
import pathlib
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from root_broker import phone  # noqa: E402

DEV, IP, PORT = "rbtest0", "100.64.0.1", 7444


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def add():
    ip("link", "add", DEV, "type", "dummy")
    ip("addr", "add", f"{IP}/32", "dev", DEV)
    ip("link", "set", DEV, "up")


def connects():
    # A connection to a local IP arrives on lo, so a listener bound to DEV refuses it unless the client is
    # bound to DEV as well.
    with socket.socket() as c:
        c.settimeout(1)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEV.encode())
        try:
            c.connect((IP, PORT))
            return True
        except OSError:
            return False


def wait(what, secs):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if connects():
            print("ok  ", what)
            return
        time.sleep(0.2)
    sys.exit(f"FAIL {what}")


if any(name == "tailscale0" for _, name in socket.if_nameindex()):
    sys.exit("run in a private network namespace: unshare -rn python3 tests/rebind.py")
ip("link", "set", "lo", "up")
add()
threading.Thread(target=phone.serve, daemon=True, args=(
    None, {"listen": f"{IP}:{PORT}", "nodes": ["nPHONE"], "bind_device": DEV})).start()
wait("listener is up", 5)
ip("link", "del", DEV)
add()
wait("listener is back after a quick recreate", 20)
ip("link", "del", DEV)
time.sleep(3)
add()
wait("listener is back after the interface was gone for a while", 20)
