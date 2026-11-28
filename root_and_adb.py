"""Root DJI O4 Lite (za530) and enable ADB.

Usage:
    Linux:   sudo python3 root_and_adb.py
    Windows: python root_and_adb.py
"""
# Unbuffered stdout so progress stays visible when piped through tee.
import sys as _sys
_sys.stdout.reconfigure(line_buffering=True)

import base64
import subprocess
import sys
import os
import socket
import time
import re

DEVICE_SUBNET = "192.168.42.1/24"
DEVICE_IP = "192.168.42.2"
NC_PORT = 4444
USB_VID = "2ca3"
ADB_TIMEOUT = 90
USB_ADB_SCRIPT = "usb_adb.sh"

DIR = os.path.dirname(os.path.abspath(__file__))
IS_LINUX = sys.platform.startswith("linux")


def disable_usb_autosuspend():
    if not IS_LINUX:
        return
    for d in os.listdir("/sys/bus/usb/devices/"):
        vid_path = "/sys/bus/usb/devices/%s/idVendor" % d
        try:
            with open(vid_path) as f:
                if f.read().strip() != USB_VID:
                    continue
        except OSError:
            continue
        base = "/sys/bus/usb/devices/%s/power" % d
        try:
            with open(base + "/autosuspend_delay_ms", "w") as f:
                f.write("-1")
            with open(base + "/control", "w") as f:
                f.write("on")
            print("[*] disabled USB autosuspend for %s" % d)
        except OSError:
            pass


def find_rndis_iface():
    if not IS_LINUX:
        return None
    r = subprocess.run(["ip", "-o", "link", "show"], capture_output=True, text=True)
    for line in r.stdout.splitlines():
        m = re.search(r"\d+:\s+(enx\S+):", line)
        if m:
            return m.group(1)
    return None


def fix_rndis_ip(iface):
    if not iface:
        return
    subprocess.run(["nmcli", "device", "set", iface, "managed", "no"],
                   capture_output=True, timeout=5)
    subprocess.run(["ip", "addr", "flush", "dev", iface], capture_output=True, timeout=5)
    subprocess.run(["ip", "addr", "add", DEVICE_SUBNET, "dev", iface],
                   capture_output=True, timeout=5)
    subprocess.run(["ip", "link", "set", iface, "up"], capture_output=True, timeout=5)


def duml_cmd(args, timeout=20):
    py = sys.executable
    script = os.path.join(DIR, "spawn_o4.py")
    r = subprocess.run([py, script] + args, cwd=DIR,
                       capture_output=True, text=True, timeout=timeout)
    print(r.stdout.strip())
    if r.stderr.strip():
        print(r.stderr.strip(), file=sys.stderr)
    return r.returncode == 0


def push_and_run(script_path):
    """Upload script_path to /tmp/usb_adb.sh on the device via the nc
    listener and detach it. The script itself takes the USB down and
    back up, which kills our TCP connection, so we don't wait for its
    output here; the log on-device is /tmp/usb_adb.log.

    Heredoc through `nc -e sh` loses data on this build, so we base64
    the script into a single `echo | base64 -d > ...` line.
    """
    with open(script_path, "rb") as f:
        body = f.read()
    b64 = base64.b64encode(body).decode()
    payload = (
        "echo " + b64 + " | /system/bin/base64 -d > /tmp/usb_adb.sh && "
        "chmod +x /tmp/usb_adb.sh && "
        "(nohup /system/bin/sh /tmp/usb_adb.sh > /tmp/usb_adb.out 2>&1 &) && "
        "echo __USB_ADB_LAUNCHED__\n"
        "exit\n"
    )
    s = socket.create_connection((DEVICE_IP, NC_PORT), timeout=10)
    try:
        s.sendall(payload.encode())
        try:
            s.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        s.settimeout(5)
        buf = b""
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        except (socket.timeout, OSError):
            pass
    finally:
        s.close()
    return b"__USB_ADB_LAUNCHED__" in buf


def dji_usb_serial():
    """Pull the DJI device's USB iSerial so we can filter out other
    adb devices (phones, emulators) that happen to be attached."""
    if not IS_LINUX:
        return None
    for d in os.listdir("/sys/bus/usb/devices/"):
        try:
            with open("/sys/bus/usb/devices/%s/idVendor" % d) as f:
                if f.read().strip() != USB_VID:
                    continue
            with open("/sys/bus/usb/devices/%s/serial" % d) as f:
                return f.read().strip()
        except OSError:
            continue
    return None


def wait_adb(serial):
    deadline = time.time() + ADB_TIMEOUT
    while time.time() < deadline:
        time.sleep(1)
        r = subprocess.run(["adb", "devices"], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                if serial is None or parts[0] == serial:
                    return parts[0]
        sys.stdout.write(".")
        sys.stdout.flush()
    return None


def main():
    disable_usb_autosuspend()

    rndis = find_rndis_iface()
    if IS_LINUX and rndis:
        fix_rndis_ip(rndis)
        print("[*] rndis interface %s -> %s" % (rndis, DEVICE_SUBNET))

    print("[1/3] spawning root shell...")
    if not duml_cmd([]):
        print("spawn_o4 failed")
        sys.exit(1)

    print("[2/3] verifying shell (via DUML)...")
    duml_cmd(["--cmd", "id"])

    print("[3/3] enabling adb (pushing %s over nc)..." % USB_ADB_SCRIPT)
    script_path = os.path.join(DIR, USB_ADB_SCRIPT)
    launched = False
    for attempt in range(3):
        try:
            launched = push_and_run(script_path)
            break
        except OSError as e:
            print("[!] push attempt %d failed: %s" % (attempt + 1, e))
            time.sleep(2)
    if not launched:
        print("[!] couldn't confirm script launch, continuing anyway")

    # Give the device a brief moment to drop USB before we start polling;
    # wait_adb() itself tolerates a long absence up to ADB_TIMEOUT.
    print("[*] waiting for USB re-enumeration...")
    time.sleep(5)

    if IS_LINUX:
        rndis = find_rndis_iface()
        if rndis:
            fix_rndis_ip(rndis)

    serial = dji_usb_serial()
    if serial:
        print("[*] looking for adb serial %s" % serial)
    print("waiting for adb (up to %ds)..." % ADB_TIMEOUT)
    found = wait_adb(serial)
    if found:
        print("\nadb is up:")
        subprocess.run(["adb", "-s", found, "shell", "id"])
    else:
        print("\nadb didn't come up in %ds, check manually: adb devices" % ADB_TIMEOUT)
        sys.exit(1)


if __name__ == "__main__":
    main()
