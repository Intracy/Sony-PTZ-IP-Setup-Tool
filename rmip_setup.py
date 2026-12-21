#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RM-IP Setup Tool für macOS
==========================

Eigenständiger Nachbau der Funktionen von Sonys "RM-IP Setup Tool" (Windows,
Version 1.2.0.0) für Sony-Remote-Kameras mit VISCA over IP (z. B. SRG-X400,
SRG-X120, BRC-X400, SRG-A40/A12 …) und die IP-Controller RM-IP10 / RM-IP500.

Funktionen wie im Original:
  * Kameras und Controller im Netz finden (auch wenn sie in einem anderen
    IP-Subnetz liegen, solange sie am selben Switch / Netzwerksegment hängen)
  * Name, IP-Adresse, Subnetzmaske und Gateway ändern
  * Auto-IP-Vergabe für mehrere Geräte
  * Kameratabelle der Controller lesen, bearbeiten, automatisch belegen,
    kopieren, leeren und schreiben
  * CSV-Import und -Export für Kameraliste, Controllerliste und Kameratabelle

Braucht nur Python 3.8+ (bei macOS dabei bzw. über die Xcode-Kommandozeilen-
tools) – keine weiteren Pakete. Startet eine lokale Oberfläche im Browser.

  python3 rmip_setup.py               # Oberfläche starten
  python3 rmip_setup.py --scan        # nur suchen, Ergebnis im Terminal
  python3 rmip_setup.py --simulate    # Demo mit simulierten Geräten
  python3 rmip_setup.py --help

Das Protokoll wurde aus dem Original-Programm gelesen; dieses Skript enthält
keinen Code von Sony.
"""

import argparse
import concurrent.futures
import html as htmllib
import urllib.error
import urllib.request
import hmac
import secrets
import csv
import io
import ipaddress
import json
import os
import platform
import re
import select
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "1.2.0"
PORT_VISCA_NET = 52380          # 0xCC9C im Original
STX, ETX, SEP = 0x02, 0x03, 0xFF
CAMTABLE_PAGES = 4              # ENQ:camtable1 … camtable4
CAMTABLE_ENTRIES_PER_PACKET = 28

# Gerätetypen nach MODEL-Feld
MODEL_CONTROLLER_IP10 = "CONTROLLER"   # RM-IP10
MODEL_CONTROLLER_IP500 = "RM-IP500"
MODEL_CAMERA = "IPCARD"

CONTROLLER_LAYOUT = {
    # Modell: (Plätze gesamt, Kameras pro Gruppe)
    MODEL_CONTROLLER_IP10: (112, 7),
    MODEL_CONTROLLER_IP500: (100, 10),
}

NAME_MAX = 8
NAME_FORBIDDEN = set(':",')

# --------------------------------------------------------------------------
# Protokoll
# --------------------------------------------------------------------------


def build_packet(fields):
    """0x02 · Feld · 0xFF · Feld · 0xFF … · 0x03"""
    out = bytearray([STX])
    for f in fields:
        out += f.encode("latin-1")
        out.append(SEP)
    out.append(ETX)
    return bytes(out)


def parse_packet(data):
    """Liefert die Felder eines Pakets als Liste von Strings."""
    if not data:
        return []
    if data[0] == STX:
        data = data[1:]
    if data and data[-1] == ETX:
        data = data[:-1]
    fields = []
    for chunk in data.split(bytes([SEP])):
        chunk = chunk.strip(b"\x00\x02\x03")
        if chunk:
            fields.append(chunk.decode("latin-1", "replace"))
    return fields


def fields_to_dict(fields):
    d = {}
    for f in fields:
        if ":" in f:
            k, v = f.split(":", 1)
            d.setdefault(k.strip().upper(), v.strip())
        else:
            d.setdefault(f.strip().upper(), "")
    return d


def norm_mac(mac):
    m = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(m) != 12:
        return (mac or "").strip().upper()
    return "-".join(m[i:i + 2] for i in range(0, 12, 2)).upper()


def device_kind(model):
    m = (model or "").upper()
    if m in CONTROLLER_LAYOUT:
        return "controller"
    return "camera"


def msg_network_inquiry():
    return build_packet(["ENQ:network"])


def msg_network_set(mac, ip, mask, gateway, name):
    return build_packet([
        "MAC:" + mac,
        "IPADR:" + ip,
        "MASK:" + mask,
        "GATEWAY:" + gateway,
        "NAME:" + name,
    ])


def msg_camtable_inquiry(page):
    return build_packet(["ENQ:camtable%d" % page])


def msg_camtable_set(controller_mac, entries):
    """entries: Liste (nr, mac, ip, name); leere Plätze mit leeren Strings."""
    fields = ["MAC:" + controller_mac]
    for nr, mac, ip, name in entries:
        fields.append("CAM%03d:%s:%s:%s" % (nr, mac or "", ip or "", name or ""))
    return build_packet(fields)


# --------------------------------------------------------------------------
# Prüfungen (wie im Original)
# --------------------------------------------------------------------------


def check_name(name):
    if name is None or len(name) == 0:
        return "Name fehlt."
    if len(name) > NAME_MAX:
        return "Name ist zu lang (max. %d Zeichen)." % NAME_MAX
    for ch in name:
        if ord(ch) < 0x20 or ord(ch) > 0x7E:
            return "Name enthält ungültige Zeichen (nur ASCII)."
        if ch in NAME_FORBIDDEN:
            return 'Die Zeichen : " , sind im Namen nicht erlaubt.'
    return None


def check_ip(ip, what="IP-Adresse"):
    try:
        parts = ip.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            raise ValueError
    except Exception:
        return "%s ist ungültig." % what
    return None


def check_mask(mask):
    if check_ip(mask, "Subnetzmaske"):
        return "Subnetzmaske ist ungültig."
    n = int(ipaddress.IPv4Address(mask))
    inv = (~n) & 0xFFFFFFFF
    if (inv + 1) & inv:
        return "Subnetzmaske ist ungültig."
    return None


# --------------------------------------------------------------------------
# Netzwerk-Schnittstellen
# --------------------------------------------------------------------------

IP_BOUND_IF = 25  # macOS <netinet/in.h>
IS_MAC = platform.system() == "Darwin"
SKIP_IFACE = re.compile(r"^(lo|gif|stf|utun|awdl|llw|anpi|ap\d|bridge|vmenet|ipsec|ppp|docker|veth|virbr)")
SAFE_IFACE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")


def _hardware_ports():
    """macOS: Gerät → Anschlussname (z. B. en7 → 'USB 10/100/1000 LAN')."""
    ports = {}
    if not IS_MAC:
        return ports
    try:
        out = subprocess.run(["networksetup", "-listallhardwareports"], capture_output=True,
                             text=True, timeout=5).stdout
    except Exception:
        return ports
    port = None
    for line in out.splitlines():
        if line.startswith("Hardware Port:"):
            port = line.split(":", 1)[1].strip()
        elif line.startswith("Device:") and port:
            ports[line.split(":", 1)[1].strip()] = port
            port = None
    return ports


def _mask_from(nm):
    if nm.startswith("0x"):
        return str(ipaddress.IPv4Address(int(nm, 16)))
    return nm


def list_interfaces(all_ports=False):
    """Netzwerkkarten mit allen IPv4-Adressen.

    Liefert Liste von dicts: name, port (Anschlussname), up, active, ether,
    addrs [{ip, mask, broadcast, linklocal}].  all_ports=True liefert auch
    Ethernet-Karten ohne IPv4 (für die Netzwerk-Ansicht)."""
    ifaces = []
    out = ""
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        out = ""
    if out:
        cur = None
        for line in out.splitlines():
            m = re.match(r"^([A-Za-z0-9._-]+): flags=\d+<([^>]*)>", line)
            if m:
                cur = {"name": m.group(1), "flags": m.group(2).split(","), "ether": "",
                       "addrs": [], "status": "", "media": ""}
                ifaces.append(cur)
                continue
            if cur is None:
                continue
            s = line.strip()
            m = re.match(r"inet (\d+\.\d+\.\d+\.\d+)(?: --> \S+)? netmask (\S+)(?: broadcast (\S+))?", s)
            if m:
                cur["addrs"].append({"ip": m.group(1), "mask": _mask_from(m.group(2)),
                                     "broadcast": m.group(3) or ""})
            elif s.startswith("ether "):
                cur["ether"] = s.split()[1]
            elif s.startswith("status:"):
                cur["status"] = s.split(":", 1)[1].strip()
            elif s.startswith("media:"):
                cur["media"] = s.split(":", 1)[1].strip()
    else:
        # Linux-Fallback (nur für Tests): ip -o -4 addr
        try:
            o = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        except Exception:
            o = ""
        by = {}
        for line in o.splitlines():
            m = re.match(r"\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)(?: brd (\S+))?", line)
            if not m:
                continue
            name = m.group(1).split("@")[0]
            net = ipaddress.IPv4Network("%s/%s" % (m.group(2), m.group(3)), strict=False)
            cur = by.setdefault(name, {"name": name, "flags": ["UP", "BROADCAST", "RUNNING"], "ether": "x",
                                       "addrs": [], "status": "active", "media": ""})
            cur["addrs"].append({"ip": m.group(2), "mask": str(net.netmask), "broadcast": m.group(4) or ""})
        ifaces = list(by.values())
        if not ifaces:
            # letzter Ausweg: primäre Adresse über einen UDP-"connect" ermitteln
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("10.255.255.255", 1))
                ip = s.getsockname()[0]
                s.close()
                ifaces = [{"name": "default", "flags": ["UP", "BROADCAST", "RUNNING"], "ether": "x",
                           "addrs": [{"ip": ip, "mask": "255.255.255.0", "broadcast": ""}],
                           "status": "active", "media": ""}]
            except OSError:
                pass

    ports = _hardware_ports()
    result = []
    for i in ifaces:
        name = i["name"]
        if SKIP_IFACE.match(name) or "LOOPBACK" in i["flags"] or "POINTOPOINT" in i["flags"]:
            continue
        addrs = [a for a in i["addrs"] if not a["ip"].startswith("127.")]
        for a in addrs:
            a["linklocal"] = a["ip"].startswith("169.254.")
            if not a["broadcast"]:
                try:
                    a["broadcast"] = str(ipaddress.IPv4Network("%s/%s" % (a["ip"], a["mask"]), strict=False).broadcast_address)
                except ValueError:
                    a["broadcast"] = ""
        if not addrs and not (all_ports and i["ether"] and "BROADCAST" in i["flags"]):
            continue
        result.append({
            "name": name,
            "port": ports.get(name, ""),
            "up": "UP" in i["flags"],
            "active": (i["status"] in ("", "active")) and "RUNNING" in i["flags"],
            "ether": i["ether"],
            "media": i["media"],
            "addrs": addrs,
        })
    result.sort(key=lambda x: (not x["addrs"], x["name"]))
    return result


def ping(ip, timeout=1):
    """True, wenn die Adresse auf Ping antwortet."""
    args = ["ping", "-c", "1", "-t" if IS_MAC else "-W", str(timeout), ip]
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout + 2).returncode == 0
    except Exception:
        return False


def _run_admin(cmd):
    """Befehl mit Admin-Rechten ausführen. macOS: Passwortdialog von macOS."""
    for c in cmd:
        if not re.match(r"^[A-Za-z0-9./_-]+$", c):
            raise ValueError("Ungültiges Argument")
    if IS_MAC:
        script = 'do shell script "%s" with administrator privileges with prompt ' \
                 '"RM-IP Setup Tool möchte eine temporäre IP-Adresse am Netzwerkanschluss hinzufügen bzw. entfernen."' % " ".join(cmd)
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            err = (r.stderr or r.stdout).strip()
            if "-128" in err:
                raise RuntimeError("Abgebrochen (kein Passwort eingegeben).")
            raise RuntimeError(err or "Befehl fehlgeschlagen.")
        return
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip() or "Befehl fehlgeschlagen.")
        return
    raise RuntimeError("Dafür sind Administratorrechte nötig: sudo " + " ".join(cmd))


class AliasManager:
    """Zusätzliche (temporäre) IP-Adressen an einer Netzwerkkarte."""

    def __init__(self):
        self.added = []  # [{iface, ip, mask}]

    def add(self, iface, ip, mask):
        if not SAFE_IFACE.match(iface or ""):
            raise ValueError("Ungültiger Netzwerkanschluss.")
        err = check_ip(ip) or check_mask(mask)
        if err:
            raise ValueError(err)
        if IS_MAC:
            _run_admin(["/sbin/ifconfig", iface, "alias", ip, "netmask", mask])
        else:
            prefix = ipaddress.IPv4Network("0.0.0.0/%s" % mask).prefixlen
            _run_admin(["ip", "addr", "add", "%s/%d" % (ip, prefix), "dev", iface])
        self.added.append({"iface": iface, "ip": ip, "mask": mask})

    def remove(self, iface, ip):
        if not SAFE_IFACE.match(iface or "") or check_ip(ip):
            raise ValueError("Ungültige Angabe.")
        if IS_MAC:
            _run_admin(["/sbin/ifconfig", iface, "-alias", ip])
        else:
            mask = next((a["mask"] for a in self.added if a["iface"] == iface and a["ip"] == ip), "255.255.255.0")
            prefix = ipaddress.IPv4Network("0.0.0.0/%s" % mask).prefixlen
            _run_admin(["ip", "addr", "del", "%s/%d" % (ip, prefix), "dev", iface])
        self.added = [a for a in self.added if not (a["iface"] == iface and a["ip"] == ip)]


def expand_targets(text, limit=1024):
    """'10.10.10.16, 10.10.10.0/24, 10.10.10.1-50' → Liste von IPs."""
    out = []
    for tok in re.split(r"[\s,;]+", (text or "").strip()):
        if not tok:
            continue
        try:
            if "/" in tok:
                net = ipaddress.IPv4Network(tok, strict=False)
                if net.num_addresses > limit + 2:
                    raise ValueError("Netz %s ist zu groß (max. %d Adressen)." % (tok, limit))
                out += [str(h) for h in net.hosts()]
                if net.prefixlen < 31:
                    out.append(str(net.broadcast_address))
            elif "-" in tok:
                a, b = tok.split("-", 1)
                start = ipaddress.IPv4Address(a)
                if "." in b:
                    end = ipaddress.IPv4Address(b)
                else:
                    end = ipaddress.IPv4Address(".".join(a.split(".")[:3] + [b]))
                if int(end) < int(start) or int(end) - int(start) > limit:
                    raise ValueError("Bereich %s ist ungültig oder zu groß." % tok)
                out += [str(ipaddress.IPv4Address(n)) for n in range(int(start), int(end) + 1)]
            else:
                out.append(str(ipaddress.IPv4Address(tok)))
        except ipaddress.AddressValueError:
            raise ValueError("„%s“ ist keine gültige IP-Adresse." % tok)
        except ipaddress.NetmaskValueError:
            raise ValueError("„%s“ ist kein gültiges Netz." % tok)
    seen, res = set(), []
    for ip in out:
        if ip not in seen:
            seen.add(ip)
            res.append(ip)
    if len(res) > limit:
        raise ValueError("Zu viele Adressen (max. %d)." % limit)
    return res


# --------------------------------------------------------------------------
# Erkennung über die Web-Oberfläche (für Geräte ohne Sony-Suchprotokoll,
# z. B. PTZOptics SUPERJOY). Läuft per HTTP und damit auch über Router.
# --------------------------------------------------------------------------

_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
HTTP_PATHS = ("/", "/devices.html", "/index.html")
FINGERPRINTS = [
    # (Suchbegriff, Hersteller, Modell, Art)
    ("superjoy", "PTZOptics", "PT-SUPERJOY-G1", "controller"),
    ("pt-joy", "PTZOptics", "PT-JOY-G4", "controller"),
    ("ptzoptics", "PTZOptics", "PTZOptics-Gerät", "camera"),
    ("rm-ip500", "Sony", "RM-IP500", "controller"),
    ("rm-ip10", "Sony", "RM-IP10", "controller"),
    ("srg-", "Sony", None, "camera"),
    ("brc-", "Sony", None, "camera"),
    ("ilme-fr7", "Sony", "ILME-FR7", "camera"),
]


def _title(body):
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return htmllib.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:60] if m else ""


def identify_http(title, body, server):
    text = " ".join((title, server, body[:20000])).lower()
    for key, vendor, model, kind in FINGERPRINTS:
        if key in text:
            if model is None:
                m = re.search(r"\b((?:srg|brc)-[a-z0-9]+)", text)
                model = m.group(1).upper() if m else "Sony-Kamera"
            return {"vendor": vendor, "model": model, "kind": kind}
    return None


def http_probe(ip, timeout=1.0):
    """Fragt die Web-Oberfläche an. None = kein Webserver erreichbar."""
    info = None
    for path in HTTP_PATHS:
        url = "http://%s%s" % (ip, path)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "RM-IP-Setup-Mac/" + VERSION})
            with _HTTP.open(req, timeout=timeout) as r:
                body = r.read(65536).decode("utf-8", "replace")
                server, status = r.headers.get("Server", ""), r.status
        except urllib.error.HTTPError as e:
            try:
                body = (e.read(65536) or b"").decode("utf-8", "replace")
            except Exception:
                body = ""
            server, status = e.headers.get("Server", "") if e.headers else "", e.code
        except Exception:
            if path == "/":
                return None
            continue
        title = _title(body)
        if info is None:
            info = {"ip": ip, "title": title, "server": server, "status": status, "url": "http://%s/" % ip}
        elif title and not info["title"]:
            info["title"] = title
        ident = identify_http(title, body, server)
        if ident:
            info.update(ident)
            return info
    return info


def arp_mac(ip):
    """MAC aus dem ARP-Cache (nur im selben Netzsegment bekannt)."""
    try:
        out = subprocess.run(["arp", "-n", ip], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return ""
    m = re.search(r"\b([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b", out)
    if not m:
        return ""
    return "-".join(p.zfill(2) for p in m.group(1).split(":")).upper()


def http_sweep(ips, timeout=1.0, workers=64):
    res = []
    if not ips:
        return res
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(ips))) as ex:
        for info in ex.map(lambda i: http_probe(i, timeout), ips):
            if info:
                res.append(info)
    return res


def http_device(info, direct):
    mac = arp_mac(info["ip"])
    vendor = info.get("vendor", "")
    return {
        "mac": mac or "ip:" + info["ip"],
        "mac_raw": "",
        "model": info.get("model") or (info["server"][:24] if info.get("server") else "Web-Gerät"),
        "kind": info.get("kind", "other"),
        "vendor": vendor,
        "version": "",
        "ip": info["ip"],
        "mask": "",
        "gateway": "",
        "name": info.get("title") or info.get("model") or info["ip"],
        "writable": False,
        "source_ip": info["ip"],
        "iface": "web",
        "direct": direct,
        "foreign": True,
        "web": info["url"],
        "note": ("%s · nur über die Web-Oberfläche erkannt" % vendor) if vendor else "Web-Oberfläche antwortet",
    }


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------


class UdpTransport:
    """Sendet pro Netzwerkkarte und pro IP-Adresse eigene Pakete.

    Für jede IPv4-Adresse einer Karte gibt es einen Socket, der an genau diese
    Adresse (und auf macOS per IP_BOUND_IF an die Karte) gebunden ist – damit
    stimmt die Absenderadresse, und die Kamera antwortet ins richtige Netz.
    Ein zweiter Socket auf 0.0.0.0 mit demselben Port fängt Antworten ab, die
    als Broadcast zurückkommen."""

    def __init__(self, targets=None, iface=None, verbose=False):
        self.extra_targets = list(targets or [])
        self.only = [iface] if iface else None
        self.verbose = verbose
        self.socks = []          # [(sock, iface, ip, broadcast)]
        self.interfaces = []
        self.configure(self.only)

    def _log(self, msg):
        if self.verbose:
            print(msg, file=sys.stderr)

    def close(self):
        for s, *_ in self.socks:
            try:
                s.close()
            except OSError:
                pass
        self.socks = []

    def _mk_sock(self, iface):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        for opt, val in ((socket.SO_RCVBUF, 0x32000), (socket.SO_SNDBUF, 0x32000)):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, val)
            except OSError:
                pass
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
        except OSError:
            pass
        if IS_MAC and iface:
            s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(iface))
        s.setblocking(False)
        return s

    def configure(self, only=None):
        """Netzwerkkarten neu einlesen und Sockets aufbauen."""
        self.close()
        ifaces = list_interfaces()
        if only:
            ifaces = [i for i in ifaces if i["name"] in only]
        self.interfaces = ifaces
        for i in ifaces:
            if not i["up"]:
                continue
            for a in i["addrs"]:
                try:
                    s = self._mk_sock(i["name"])
                    s.bind((a["ip"], 0))
                    port = s.getsockname()[1]
                    self.socks.append((s, i["name"], a["ip"], a["broadcast"]))
                except OSError as e:
                    self._log("[warn] %s %s: %s" % (i["name"], a["ip"], e))
                    continue
                try:
                    b = self._mk_sock(i["name"])
                    b.bind(("0.0.0.0", port))
                    self.socks.append((b, i["name"], None, None))
                except OSError as e:
                    self._log("[warn] Broadcast-Empfang %s: %s" % (i["name"], e))
        if not self.socks and not only:
            s = self._mk_sock(None)
            s.bind(("0.0.0.0", 0))
            self.socks.append((s, "any", "0.0.0.0", None))
        self._log("[info] Suche über: " + ", ".join("%s/%s" % (n, ip) for _, n, ip, _ in self.socks if ip))
        return self.interfaces

    def drain(self):
        for s, *_ in self.socks:
            while True:
                try:
                    s.recvfrom(65535)
                except (BlockingIOError, OSError):
                    break

    def send(self, packet, unicast=None):
        """Broadcast (255.255.255.255 + Netz-Broadcast jeder Adresse) und
        optional Direktanfragen an einzelne IPs."""
        self._log("[SND] %r" % packet)
        targets_u = list(unicast or []) + self.extra_targets
        n = 0
        for s, name, ip, bcast in self.socks:
            if ip is None:
                continue
            dests = ["255.255.255.255"]
            if bcast and bcast != "255.255.255.255":
                dests.append(bcast)
            dests += targets_u
            for d in dests:
                try:
                    s.sendto(packet, (d, PORT_VISCA_NET))
                except OSError as e:
                    if d in ("255.255.255.255", bcast):
                        self._log("[warn] sendto %s über %s/%s: %s" % (d, name, ip, e))
                n += 1
                if n % 50 == 0:
                    time.sleep(0.005)

    def receive(self, timeout, stop=None):
        end = time.time() + timeout
        socks = [x[0] for x in self.socks]
        names = {x[0]: x[1] for x in self.socks}
        while True:
            remaining = end - time.time()
            if remaining <= 0 or not socks:
                return
            r, _, _ = select.select(socks, [], [], min(remaining, 0.2))
            for s in r:
                try:
                    data, addr = s.recvfrom(65535)
                except OSError:
                    continue
                self._log("[RCV %s über %s] %r" % (addr[0], names[s], data))
                yield parse_packet(data), addr, names[s]
            if stop and stop():
                return


class SimTransport:
    """Simulierte Geräte, angelehnt an den Debug-Modus des Originals."""

    def __init__(self):
        self.all_interfaces = [
            {"name": "en0", "port": "WLAN (Simulation)", "up": True, "active": True, "ether": "sim", "media": "",
             "addrs": [{"ip": "192.168.0.185", "mask": "255.255.255.0", "broadcast": "192.168.0.255", "linklocal": False}]},
            {"name": "en7", "port": "USB 10/100/1000 LAN (Simulation)", "up": True, "active": True, "ether": "sim",
             "media": "", "addrs": []},
        ]
        self.interfaces = self.all_interfaces
        self.web_devices = [http_device({"ip": "10.10.10.17", "title": "SUPERJOY", "server": "", "status": 200,
                                         "url": "http://10.10.10.17/", "vendor": "PTZOptics",
                                         "model": "PT-SUPERJOY-G1", "kind": "controller"}, False)]
        self.queue = []
        self.devices = []
        cams = [
            ("02-00-C0-A8-00-01", "SRG-X400", "192.168.0.100", "CAM1", "on"),
            ("02-00-C0-A8-00-02", "SRG-X400", "192.168.0.100", "CAM2", "on"),
            ("02-00-C0-A8-00-03", "SRG-X120", "100.168.100.210", "Buehne", "on"),
            ("02-00-C0-A8-00-04", "BRC-X400", "192.168.1.230", "Totale", "off"),
        ]
        for mac, model, ip, name, wr in cams:
            self.devices.append({"MAC": mac, "MODEL": MODEL_CAMERA, "SIM_MODEL": model,
                                 "SOFTVERSION": "3.10", "IPADR": ip, "MASK": "255.255.255.0",
                                 "GATEWAY": "192.168.0.1", "NAME": name, "WRITE": wr})
        self.devices.append({"MAC": "02-00-C0-A8-01-00", "MODEL": MODEL_CONTROLLER_IP10,
                             "SOFTVERSION": "2.10", "IPADR": "192.168.0.10", "MASK": "255.255.255.0",
                             "GATEWAY": "192.168.0.1", "NAME": "CTL001", "WRITE": "on"})
        self.devices.append({"MAC": "02-00-C0-A8-02-00", "MODEL": MODEL_CONTROLLER_IP500,
                             "SOFTVERSION": "1.00", "IPADR": "192.168.0.11", "MASK": "255.255.255.0",
                             "GATEWAY": "192.168.0.1", "NAME": "CTL002", "WRITE": "on"})
        self.tables = {}
        for d in self.devices:
            if device_kind(d["MODEL"]) == "controller":
                total = CONTROLLER_LAYOUT[d["MODEL"]][0]
                self.tables[d["MAC"]] = {n: ("", "", "") for n in range(1, total + 1)}
        self.tables["02-00-C0-A8-01-00"][1] = ("02-00-C0-A8-00-01", "192.168.0.100", "CAM1")

    def drain(self):
        self.queue.clear()

    def _reply(self, fields):
        via = self.interfaces[-1]["name"] if self.interfaces else "sim"
        self.queue.append((fields, ("192.168.0.%d" % (100 + len(self.queue)), PORT_VISCA_NET), via))

    def configure(self, only=None):
        self.interfaces = [i for i in self.all_interfaces if i["addrs"] and (not only or i["name"] in only)]
        return self.interfaces

    def send(self, packet, unicast=None):
        f = parse_packet(packet)
        d = fields_to_dict(f)
        if d.get("ENQ") == "network":
            for dev in self.devices:
                self._reply(["MAC:" + dev["MAC"], "INFO:network", "MODEL:" + dev["MODEL"],
                             "SOFTVERSION:" + dev["SOFTVERSION"], "IPADR:" + dev["IPADR"],
                             "MASK:" + dev["MASK"], "GATEWAY:" + dev["GATEWAY"],
                             "NAME:" + dev["NAME"], "WRITE:" + dev["WRITE"]])
        elif d.get("ENQ", "").startswith("camtable"):
            page = int(d["ENQ"][8:] or 1)
            for mac, tab in self.tables.items():
                lo = (page - 1) * CAMTABLE_ENTRIES_PER_PACKET + 1
                hi = min(page * CAMTABLE_ENTRIES_PER_PACKET, len(tab))
                if lo > len(tab):
                    continue
                fl = ["MAC:" + mac, "INFO:camtable%d" % page]
                for n in range(lo, hi + 1):
                    cm, ip, nm = tab[n]
                    fl.append("CAM%03d:%s:%s:%s" % (n, cm, ip, nm))
                self._reply(fl)
        elif "MAC" in d and "IPADR" in d:
            for dev in self.devices:
                if dev["MAC"] == d["MAC"]:
                    if dev["WRITE"] != "on":
                        self._reply(["NAK:" + dev["MAC"]])
                    else:
                        dev.update({"IPADR": d["IPADR"], "MASK": d.get("MASK", dev["MASK"]),
                                    "GATEWAY": d.get("GATEWAY", dev["GATEWAY"]),
                                    "NAME": d.get("NAME", dev["NAME"])})
                        self._reply(["ACK:" + dev["MAC"]])
        elif "MAC" in d and any(x.startswith("CAM") for x in f):
            tab = self.tables.get(d["MAC"])
            if tab is None:
                return
            for x in f:
                m = re.match(r"CAM(\d{3}):([^:]*):([^:]*):(.*)$", x)
                if m:
                    tab[int(m.group(1))] = (m.group(2), m.group(3), m.group(4))
            self._reply(["ACK:" + d["MAC"]])

    def receive(self, timeout, stop=None):
        time.sleep(0.15)
        while self.queue:
            yield self.queue.pop(0)
            if stop and stop():
                return

    def close(self):
        pass


class SimAliasManager:
    """Simulierte temporäre IP für den Demo-Modus."""

    def __init__(self, sim):
        self.sim = sim
        self.added = []

    def add(self, iface, ip, mask):
        err = check_ip(ip) or check_mask(mask)
        if err:
            raise ValueError(err)
        for i in self.sim.all_interfaces:
            if i["name"] == iface:
                bc = str(ipaddress.IPv4Network("%s/%s" % (ip, mask), strict=False).broadcast_address)
                i["addrs"].append({"ip": ip, "mask": mask, "broadcast": bc, "linklocal": False})
                self.added.append({"iface": iface, "ip": ip, "mask": mask})
                return
        raise ValueError("Unbekannter Anschluss.")

    def remove(self, iface, ip):
        for i in self.sim.all_interfaces:
            if i["name"] == iface:
                i["addrs"] = [a for a in i["addrs"] if a["ip"] != ip]
        self.added = [a for a in self.added if not (a["iface"] == iface and a["ip"] == ip)]


# --------------------------------------------------------------------------
# Operationen
# --------------------------------------------------------------------------


class RmIp:
    def __init__(self, transport, scan_time=3.0):
        self.t = transport
        self.scan_time = scan_time
        self.lock = threading.Lock()

    # ---- Netzwerk-Abfrage -------------------------------------------------
    @staticmethod
    def _device_from_reply(d, addr, iface):
        """Antwort auf ENQ:network → Gerät, sonst None."""
        if "MAC" not in d or "IPADR" not in d:
            return None
        if d.get("INFO", "network") != "network" or "ACK" in d or "NAK" in d or "ENQ" in d:
            return None
        model = d.get("MODEL", "")
        return {
            "mac": norm_mac(d["MAC"]),
            "mac_raw": d["MAC"],
            "model": model,
            "kind": device_kind(model),
            "version": d.get("SOFTVERSION", ""),
            "ip": d.get("IPADR", ""),
            "mask": d.get("MASK", ""),
            "gateway": d.get("GATEWAY", ""),
            "name": d.get("NAME", ""),
            "writable": d.get("WRITE", "on").lower() != "off",
            "source_ip": addr[0],
            "iface": iface,
        }

    def _http_candidates(self, unicast, sweep_local):
        """(IPs für die Web-Erkennung, Menge der gezielt angefragten IPs)."""
        targeted = [ip for ip in unicast if not ip.endswith(".255")]
        ips = list(targeted)
        if sweep_local:
            own = {a["ip"] for i in self.t.interfaces for a in i["addrs"]}
            for i in self.t.interfaces:
                for a in i["addrs"]:
                    if a.get("linklocal"):
                        continue
                    net = ipaddress.IPv4Network("%s/%s" % (a["ip"], a["mask"]), strict=False)
                    if net.prefixlen < 22:
                        continue
                    ips += [str(h) for h in net.hosts() if str(h) not in own]
        seen, out = set(), []
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
        return out, set(targeted)

    def scan(self, timeout=None, ifaces=None, targets=None, web=True):
        """ifaces: Liste von Kartennamen (None = alle), targets: Text mit
        IPs/Bereichen/Netzen für Direktanfragen, web: zusätzlich Geräte über
        ihre Web-Oberfläche erkennen (z. B. PTZOptics SUPERJOY)."""
        timeout = self.scan_time if timeout is None else timeout
        unicast = expand_targets(targets) if targets else []
        if unicast:
            timeout = max(timeout, 3.0)
        found = {}
        web_found = []
        with self.lock:
            self.t.configure(ifaces or None)
            self.t.drain()
            web_thread = None
            if web:
                if isinstance(self.t, SimTransport):
                    web_found = [dict(x, direct=False) for x in self.t.web_devices]
                else:
                    cands, targeted = self._http_candidates(unicast, sweep_local=True)

                    def run():
                        for info in http_sweep(cands):
                            # Im eigenen Netz nur bekannte Geräte, gezielt angefragt alles
                            if info["ip"] in targeted or info.get("vendor"):
                                web_found.append(http_device(info, info["ip"] in targeted))
                    web_thread = threading.Thread(target=run, daemon=True)
                    web_thread.start()
            # zweimal senden, falls ein Broadcast verloren geht
            for attempt, wait in ((1, timeout * 0.4), (2, timeout * 0.6)):
                self.t.send(msg_network_inquiry(), unicast)
                for fields, addr, iface in self.t.receive(wait):
                    dev = self._device_from_reply(fields_to_dict(fields), addr, iface)
                    if dev:
                        dev["direct"] = addr[0] in unicast
                        found[dev["mac"]] = dev
            if web_thread:
                web_thread.join(timeout=30)
        sony_ips = {d["ip"] for d in found.values()}
        for w in web_found:
            if w["ip"] in sony_ips or w["mac"] in found:
                continue
            found[w["mac"]] = w
        order = {"camera": 0, "controller": 1, "other": 2}
        return sorted(found.values(), key=lambda x: (order.get(x["kind"], 3), x.get("foreign", False),
                                                     x["name"].lower(), x["mac"]))

    # ---- Netzwerk setzen -------------------------------------------------
    def set_network(self, changes, timeout=5.0):
        """changes: Liste dicts (mac, mac_raw, ip, mask, gateway, name).
        Liefert {mac: 'ACK'|'NAK'|'TIMEOUT'|Fehlertext}."""
        result = {}
        with self.lock:
            for c in changes:
                mac = norm_mac(c["mac"])
                err = (check_name(c["name"]) or check_ip(c["ip"]) or check_mask(c["mask"])
                       or check_ip(c.get("gateway") or "0.0.0.0", "Gateway"))
                if err:
                    result[mac] = err
                    continue
                self.t.drain()
                self.t.send(msg_network_set(c.get("mac_raw") or mac, c["ip"], c["mask"],
                                            c.get("gateway") or "0.0.0.0", c["name"]))
                status = "TIMEOUT"
                for fields, addr, iface in self.t.receive(timeout, stop=lambda: status != "TIMEOUT"):
                    d = fields_to_dict(fields)
                    if "ACK" in d and norm_mac(d["ACK"][:17]) == mac:
                        status = "ACK"
                    elif "NAK" in d and norm_mac(d["NAK"][:17]) == mac:
                        status = "NAK"
                result[mac] = status
                time.sleep(0.2)
        return result

    # ---- Kameratabelle ---------------------------------------------------
    def camtable_get(self, controller_mac, model, timeout=2.0):
        controller_mac = norm_mac(controller_mac)
        total, _ = CONTROLLER_LAYOUT.get(model, (112, 7))
        slots = {n: {"nr": n, "mac": "", "ip": "", "name": ""} for n in range(1, total + 1)}
        got_pages = set()
        with self.lock:
            self.t.drain()
            for page in range(1, CAMTABLE_PAGES + 1):
                self.t.send(msg_camtable_inquiry(page))
                for fields, addr, iface in self.t.receive(timeout, stop=lambda: page in got_pages):
                    d = fields_to_dict(fields)
                    if norm_mac(d.get("MAC", "")) != controller_mac:
                        continue
                    info = d.get("INFO", "")
                    if not info.startswith("camtable"):
                        continue
                    try:
                        got_pages.add(int(info[8:] or page))
                    except ValueError:
                        got_pages.add(page)
                    for f in fields:
                        m = re.match(r"CAM(\d{3}):([^:]*):([^:]*):?(.*)$", f)
                        if m:
                            n = int(m.group(1))
                            if n in slots:
                                slots[n] = {"nr": n, "mac": norm_mac(m.group(2)) if m.group(2) else "",
                                            "ip": m.group(3), "name": m.group(4)}
        if not got_pages:
            raise RuntimeError("Der Controller hat nicht geantwortet.")
        return [slots[n] for n in sorted(slots)]

    def camtable_set(self, controller_mac, controller_mac_raw, slots, timeout=10.0):
        controller_mac = norm_mac(controller_mac)
        entries = []
        for s in slots:
            if s.get("mac"):
                err = check_name(s.get("name", "")) or check_ip(s.get("ip", ""))
                if err:
                    raise ValueError("Platz %d: %s" % (s["nr"], err))
            entries.append((int(s["nr"]), s.get("mac", ""), s.get("ip", ""), s.get("name", "")))
        entries.sort()
        results = []
        with self.lock:
            for i in range(0, len(entries), CAMTABLE_ENTRIES_PER_PACKET):
                chunk = entries[i:i + CAMTABLE_ENTRIES_PER_PACKET]
                self.t.drain()
                self.t.send(msg_camtable_set(controller_mac_raw or controller_mac, chunk))
                status = "TIMEOUT"
                for fields, addr, iface in self.t.receive(timeout, stop=lambda: status != "TIMEOUT"):
                    d = fields_to_dict(fields)
                    if "ACK" in d and norm_mac(d["ACK"][:17]) == controller_mac:
                        status = "ACK"
                    elif "NAK" in d and norm_mac(d["NAK"][:17]) == controller_mac:
                        status = "NAK"
                results.append(status)
                if status != "ACK":
                    break
                time.sleep(0.3)
        return results


# --------------------------------------------------------------------------
# Web-Oberfläche
# --------------------------------------------------------------------------

HTML = r"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8">
<title>RM-IP Setup Tool (Mac)</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#f5f5f7;--panel:#fff;--line:#d9d9de;--text:#1d1d1f;--muted:#6e6e73;--accent:#0a66d8;--ok:#1a7f37;--bad:#c62828;--chg:#fff4c2;--sel:#e8f0fe}
@media (prefers-color-scheme: dark){:root{--bg:#1c1c1e;--panel:#2c2c2e;--line:#3a3a3c;--text:#f2f2f7;--muted:#a1a1a6;--accent:#4c9bff;--ok:#4cc26a;--bad:#ff6b6b;--chg:#4a4220;--sel:#203350}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;font:13px/1.4 -apple-system,BlinkMacSystemFont,"Helvetica Neue",Arial,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;align-items:center;gap:16px;padding:10px 16px;background:var(--panel);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
header h1{font-size:15px;margin:0;font-weight:600}
header .net{color:var(--muted);font-size:12px}
nav{display:flex;gap:4px;margin-left:auto}
nav button{border:1px solid var(--line);background:transparent;color:var(--text);padding:5px 12px;border-radius:6px;cursor:pointer}
nav button.on{background:var(--accent);border-color:var(--accent);color:#fff}
main{padding:14px 16px}
.bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px}
.bar .sp{flex:1}
button.b{border:1px solid var(--line);background:var(--panel);color:var(--text);padding:5px 11px;border-radius:6px;cursor:pointer}
button.b:hover{border-color:var(--accent)}
button.p{background:var(--accent);border-color:var(--accent);color:#fff}
button:disabled{opacity:.45;cursor:default}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line)}
th,td{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;white-space:nowrap}
th{font-weight:600;color:var(--muted);font-size:12px;background:var(--panel);position:sticky;top:49px}
td input{font:inherit;color:inherit;background:transparent;border:1px solid transparent;border-radius:4px;padding:2px 4px;width:100%;min-width:90px}
td input[type=checkbox],th input[type=checkbox]{width:auto;min-width:0}
td input:focus{border-color:var(--accent);outline:none;background:var(--bg)}
td.chg input,td.chg{background:var(--chg)}
td.mono,.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}
tr.ro td{color:var(--muted)}
.st-ok{color:var(--ok);font-weight:600}.st-bad{color:var(--bad);font-weight:600}
.empty{padding:30px;text-align:center;color:var(--muted);background:var(--panel);border:1px solid var(--line)}
#msg{position:fixed;bottom:14px;left:50%;transform:translateX(-50%);background:#333;color:#fff;padding:8px 14px;border-radius:8px;display:none;z-index:20;max-width:80%}
dialog{border:1px solid var(--line);border-radius:10px;background:var(--panel);color:var(--text);min-width:360px}
dialog h3{margin:0 0 10px;font-size:14px}
dialog label{display:block;margin:6px 0 2px;color:var(--muted);font-size:12px}
dialog input[type=text],dialog select{font:inherit;width:100%;padding:5px;border:1px solid var(--line);border-radius:5px;background:var(--bg);color:var(--text)}
dialog .row{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
.ctl{display:flex;gap:8px;align-items:center}
select.s{font:inherit;padding:4px;border:1px solid var(--line);border-radius:5px;background:var(--panel);color:var(--text)}
td select{font:inherit;color:inherit;background:transparent;border:1px solid var(--line);border-radius:4px;padding:2px;max-width:260px}
.hint{color:var(--muted);font-size:12px;margin-top:8px}
a{color:var(--accent)}
.busy{cursor:progress}
.scanbar{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:6px 10px}
.scanbar .lbl{color:var(--muted);font-size:12px}
.chip{display:inline-flex;align-items:center;gap:4px;border:1px solid var(--line);border-radius:12px;padding:2px 8px;margin-right:4px;font-size:12px;cursor:pointer;user-select:none}
.chip.off{opacity:.45;text-decoration:line-through}
.chip.warn{border-color:#d9a400}
input.tgt{font:inherit;width:300px;padding:4px 6px;border:1px solid var(--line);border-radius:5px;background:var(--bg);color:var(--text)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:12px}
.card h2{font-size:14px;margin:0 0 6px}
.grid{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.grid label{display:flex;flex-direction:column;font-size:12px;color:var(--muted);gap:2px}
.grid input{font:inherit;padding:4px 6px;border:1px solid var(--line);border-radius:5px;background:var(--bg);color:var(--text);width:150px}
.tag{font-size:11px;border-radius:4px;padding:1px 5px;background:var(--sel)}
.tag.w{background:#fff0c2;color:#7a5b00}
@media (prefers-color-scheme: dark){.tag.w{background:#4a4220;color:#ffd866}}
</style></head>
<body>
<header>
  <h1>RM-IP Setup Tool <span style="color:var(--muted);font-weight:400">für Mac</span></h1>
  <span class="net" id="net"></span>
  <nav>
    <button data-tab="cam" class="on">Kameras</button>
    <button data-tab="ctl">Controller</button>
    <button data-tab="tab">Kameratabelle</button>
    <button data-tab="net">Netzwerk</button>
  </nav>
</header>
<main>
  <div id="scanbar" class="bar scanbar">
    <span class="lbl">Suchen über:</span><span id="ifChips"></span>
    <span class="sp"></span>
    <span class="lbl">Gezielt:</span>
    <input type="text" id="tgt" class="tgt" placeholder="z. B. 10.10.10.16 · 10.10.10.1-50 · 10.10.10.0/24" spellcheck="false">
    <button class="b" id="tgtGo">Gezielt suchen</button>
    <label class="lbl" title="Diese Adressen bei jedem „Aktualisieren“ mit anfragen"><input type="checkbox" id="tgtKeep"> immer mitsuchen</label>
  </div>
  <section id="tab-cam"></section>
  <section id="tab-ctl" hidden></section>
  <section id="tab-tab" hidden>
    <div class="bar">
      <span class="ctl">Controller: <select class="s" id="ctlSel"></select></span>
      <button class="b" id="tLoad">Tabelle laden</button>
      <button class="b" id="tAuto">Auto-Zuweisung…</button>
      <button class="b" id="tCopy">Kopieren nach…</button>
      <button class="b" id="tClear">Leeren</button>
      <label style="margin-left:8px"><input type="checkbox" id="tUnused"> nur unbenutzte Kameras anbieten</label>
      <span class="sp"></span>
      <button class="b" id="tImp">CSV-Import</button>
      <button class="b" id="tExp">CSV-Export</button>
      <button class="b p" id="tApply">Übernehmen</button>
    </div>
    <div id="tableWrap"><div class="empty">Erst unter „Kameras“ suchen, dann einen Controller wählen und „Tabelle laden“.</div></div>
  </section>
</main>
  <section id="tab-net" hidden>
    <div class="card">
      <h2>Netzwerkanschlüsse</h2>
      <div class="hint" style="margin:0 0 8px">Die Suche läuft über alle angehakten Anschlüsse gleichzeitig. Ein Anschluss braucht eine IP im Netz der Kameras, sonst kommen deren Antworten nicht zurück.</div>
      <div id="ifTable"></div>
      <div class="bar" style="margin-top:8px"><button class="b" id="ifReload">Neu einlesen</button>
        <label style="margin-left:12px"><input type="checkbox" id="webOn" checked> Auch Geräte über ihre Web-Oberfläche erkennen (z. B. PTZOptics SUPERJOY) – im eigenen Netz und bei „Gezielt“</label></div>
    </div>
    <div class="card">
      <h2>Mit dem Kamera-Netz verbinden</h2>
      <div class="hint" style="margin:0 0 8px">Gibt einem Anschluss (z. B. dem LAN-Kabel zum Kamera-Switch) eine <b>zusätzliche, temporäre</b> IP-Adresse – ohne Router, das WLAN bleibt fürs Internet zuständig. macOS fragt dafür nach deinem Mac-Passwort. Die Adresse verschwindet wieder beim Abziehen des Kabels, beim Neustart oder mit „Entfernen“.</div>
      <div class="grid">
        <label>Anschluss<select id="alIf" class="s"></select></label>
        <label>IP-Adresse<input type="text" id="alIp" value="10.10.10.250" spellcheck="false"></label>
        <label>Subnetzmaske<input type="text" id="alMask" value="255.255.255.0" spellcheck="false"></label>
        <button class="b p" id="alAdd">IP hinzufügen &amp; suchen</button>
      </div>
      <div class="hint" id="alHint"></div>
      <div id="alList"></div>
    </div>
  </section>
<div id="msg"></div>
<input type="file" id="fileIn" accept=".csv,text/csv" hidden>

<dialog id="dAuto">
  <h3>Auto-IP-Vergabe</h3>
  <div id="dAutoInfo" class="hint"></div>
  <label>IP-Adressbereich ab</label><input type="text" id="aFrom" value="192.168.0.101">
  <label>bis</label><input type="text" id="aTo" value="192.168.0.228">
  <label>Subnetzmaske (leer = unverändert)</label><input type="text" id="aMask" value="">
  <label>Gateway (leer = unverändert)</label><input type="text" id="aGw" value="">
  <label><input type="checkbox" id="aSel"> nur markierte Geräte</label>
  <div class="row"><button class="b" value="cancel" formmethod="dialog" onclick="this.closest('dialog').close()">Abbrechen</button><button class="b p" id="aOk">Zuweisen</button></div>
</dialog>

<dialog id="dTAuto">
  <h3>Automatische Kamerazuweisung</h3>
  <label><input type="radio" name="tm" value="name" checked> nach Kameraname sortiert</label>
  <label><input type="radio" name="tm" value="range"> IP-Adressbereich</label>
  <label>von</label><input type="text" id="tFrom" value="192.168.0.1">
  <label>bis</label><input type="text" id="tTo" value="192.168.0.254">
  <div class="row"><button class="b" onclick="this.closest('dialog').close()">Abbrechen</button><button class="b p" id="tAutoOk">Zuweisen</button></div>
</dialog>

<dialog id="dTCopy">
  <h3>Tabelle kopieren</h3>
  <div class="hint">Die aktuelle Tabelle wird in die markierten Controller übernommen (gleiches Modell) und dort geschrieben.</div>
  <div id="tCopyList"></div>
  <div class="row"><button class="b" onclick="this.closest('dialog').close()">Abbrechen</button><button class="b p" id="tCopyOk">Kopieren &amp; schreiben</button></div>
</dialog>

<script>
const $=s=>document.querySelector(s);
const TOKEN="__TOKEN__";
let ifaces=[], aliases=[], ifSel=null, lastUsed=[];
try{ifSel=JSON.parse(localStorage.getItem('rmip_ifsel')||'null')}catch(e){}
let devices=[], edits={}, status={}, table=null, tableCtl=null, tableDirty=false;
const NAME_RE=/^[\x20-\x7e]{1,8}$/;

function toast(t,ms=3500){const m=$('#msg');m.textContent=t;m.style.display='block';clearTimeout(m._t);m._t=setTimeout(()=>m.style.display='none',ms)}
async function api(path,body){document.body.classList.add('busy');try{const r=await fetch('/api/'+path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-RMIP-Token':TOKEN},body:body?JSON.stringify(body):undefined});const j=await r.json();if(!r.ok||j.error)throw new Error(j.error||r.statusText);return j}finally{document.body.classList.remove('busy')}}
function ip2n(ip){const p=ip.split('.').map(Number);if(p.length!==4||p.some(x=>!(x>=0&&x<=255)||isNaN(x)))return null;return((p[0]<<24)>>>0)+(p[1]<<16)+(p[2]<<8)+p[3]}
function n2ip(n){return[(n>>>24)&255,(n>>>16)&255,(n>>>8)&255,n&255].join('.')}
function validName(n){return NAME_RE.test(n)&&!/[:",]/.test(n)}
function validMask(m){const n=ip2n(m);if(n===null)return false;const inv=(~n)>>>0;return((inv+1)&inv)===0}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}

// ---------- Tabs
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('on',x===b));
  ['cam','ctl','tab','net'].forEach(t=>$('#tab-'+t).hidden=(t!==b.dataset.tab));
  $('#scanbar').hidden=!['cam','ctl'].includes(b.dataset.tab);
  if(b.dataset.tab==='tab')fillCtlSel();
  if(b.dataset.tab==='net')loadIfaces();
});

// ---------- Geräteliste (Kameras / Controller)
function cur(d){return Object.assign({},d,edits[d.mac]||{})}
function changed(d){const e=edits[d.mac];if(!e)return false;return['name','ip','mask','gateway'].some(k=>e[k]!==undefined&&e[k]!==d[k])}
function anyChanges(){return devices.some(changed)}

function renderList(kind){
  const el=$('#tab-'+(kind==='camera'?'cam':'ctl'));
  const list=devices.filter(d=>d.kind===kind||(kind==='controller'&&d.kind==='other'));
  const label=kind==='camera'?'Kamera':'Controller';
  let h=`<div class="bar">
   <button class="b" data-a="refresh">Aktualisieren</button>
   <button class="b" data-a="auto">Auto-IP…</button>
   <span class="sp"></span>
   <button class="b" data-a="imp">CSV-Import</button>
   <button class="b" data-a="exp">CSV-Export</button>
   <button class="b p" data-a="apply">Übernehmen</button></div>`;
  if(!list.length){h+=`<div class="empty">${devices.length||window._scanned?'Keine '+(kind==='camera'?'Kameras':'Controller')+' gefunden.':'Noch nicht gesucht – „Aktualisieren“ klicken.'}</div>`;
    if(kind==='camera'&&window._scanned&&!devices.length)h+=`<div class="hint">Tipps: Kamera und Mac müssen am selben Switch hängen (kein Router dazwischen). Die SRG-X400 braucht PoE+. Bei der ersten Suche fragt macOS evtl., ob Python eingehende Verbindungen annehmen darf – bitte erlauben. „VISCA over IP“ muss an der Kamera aktiv sein (Werkseinstellung).<br><b>Kameras in einem anderen Netz?</b> Unter <a href="#" onclick="document.querySelector('nav button[data-tab=net]').click();return false">Netzwerk</a> dem LAN-Anschluss eine IP im Kamera-Netz geben – oder oben „Gezielt“ eine IP bzw. ein Netz eintragen.</div>`;
    el.innerHTML=h;bindBar(el,kind);return}
  h+=`<table><thead><tr><th><input type="checkbox" class="all"></th><th>${label}name</th><th>MAC-Adresse</th><th>IP-Adresse</th><th>Subnetzmaske</th><th>Gateway</th><th>Modell</th><th>Version</th><th>über</th><th>Status</th><th></th></tr></thead><tbody>`;
  for(const d of list){const c=cur(d),e=edits[d.mac]||{};const st=status[d.mac];
    const cell=(k)=>`<td class="${e[k]!==undefined&&e[k]!==d[k]?'chg':''}"><input data-mac="${d.mac}" data-k="${k}" value="${esc(c[k])}" ${d.writable?'':'disabled'} spellcheck="false"></td>`;
    h+=`<tr class="${d.writable?'':'ro'}"><td><input type="checkbox" class="sel" data-mac="${d.mac}"></td>${cell('name')}<td class="mono">${d.mac.startsWith('ip:')?'–':esc(d.mac)}</td>${cell('ip')}${cell('mask')}${cell('gateway')}<td>${esc(d.model)}${d.vendor&&d.foreign?` <span class="tag">${esc(d.vendor)}</span>`:''}</td><td>${esc(d.version)}</td><td>${esc(d.iface||'')}${d.direct?' <span class="tag" title="per Direktanfrage gefunden">direkt</span>':''}</td><td>${st?`<span class="${st.ok?'st-ok':'st-bad'}">${esc(st.text)}</span>`:(d.foreign?`<span class="tag w" title="Antwortet nicht auf die Sony-Suche – Einstellungen nur über die eigene Web-Oberfläche">${esc(d.note||'nur Web-Oberfläche')}</span>`:(d.writable?'':'<span title="Konfiguration ist schreibgeschützt">🔒 schreibgeschützt</span>'))}</td><td>${d.ip?`<a href="${esc(d.web||'http://'+d.ip+'/')}" target="_blank">Web-Oberfläche</a>`:''}</td></tr>`}
  h+='</tbody></table><div class="hint">Gelb = geändert, noch nicht übernommen. Name max. 8 Zeichen, ohne : " ,</div>';
  el.innerHTML=h;bindBar(el,kind);
  el.querySelectorAll('td input[data-k]').forEach(inp=>inp.oninput=()=>{const m=inp.dataset.mac,k=inp.dataset.k;(edits[m]=edits[m]||{})[k]=inp.value.trim();inp.parentElement.classList.toggle('chg',inp.value.trim()!==devices.find(x=>x.mac===m)[k])});
  el.querySelector('.all').onchange=e=>el.querySelectorAll('.sel').forEach(c=>c.checked=e.target.checked);
}
function renderAll(){renderList('camera');renderList('controller');}
function bindBar(el,kind){el.querySelectorAll('[data-a]').forEach(b=>b.onclick=()=>({refresh:()=>doScan(),auto:()=>openAuto(kind,el),imp:()=>importList(kind),exp:()=>exportList(kind),apply:()=>applyList(kind)})[b.dataset.a]())}

function savedTargets(){try{return localStorage.getItem('rmip_targets')||''}catch(e){return''}}
function webOn(){try{return localStorage.getItem('rmip_web')!=='0'}catch(e){return true}}
async function doScan(targets){
  const explicit=!!targets;
  if(!targets&&$('#tgtKeep').checked)targets=savedTargets();
  if(anyChanges()&&!confirm('Die Liste enthält Änderungen, die noch nicht übernommen wurden. Trotzdem neu laden?'))return;
  const sel=selectedIfaces();
  if(ifaces.length&&!sel.length){toast('Kein Netzwerkanschluss für die Suche ausgewählt.',5000);return}
  toast(explicit?'Gezielte Suche läuft …':'Suche Geräte …',4000);
  try{const j=await api('scan',{ifaces:sel,targets:targets||'',web:webOn()});
    if(explicit){const old=new Map(devices.map(d=>[d.mac,d]));for(const d of j.devices)old.set(d.mac,d);devices=[...old.values()]}else devices=j.devices;
    edits={};status={};window._scanned=true;lastUsed=j.used||[];renderAll();fillCtlSel();renderChips();
    const nc=j.devices.filter(d=>d.kind==='camera').length,nt=j.devices.length-nc;
    if(explicit&&!j.devices.length)toast('Unter '+targets+' hat kein Gerät geantwortet – weder auf die Sony-Suche noch mit einer Web-Oberfläche.',7000);else
    toast(`${nc} Kamera(s), ${nt} Controller/Geräte gefunden${lastUsed.length?' (über '+lastUsed.map(u=>u.name).join(', ')+')':''}.`,5000)}
  catch(e){toast('Fehler: '+e.message,7000)}
}
$('#tgtGo').onclick=()=>{const t=$('#tgt').value.trim();if(!t){toast('Bitte IP, Bereich oder Netz eintragen.');return}if($('#tgtKeep').checked){try{localStorage.setItem('rmip_targets',t)}catch(e){}}doScan(t)};
$('#tgtKeep').onchange=()=>{const on=$('#tgtKeep').checked;try{localStorage.setItem('rmip_keep',on?'1':'0');if(on&&$('#tgt').value.trim())localStorage.setItem('rmip_targets',$('#tgt').value.trim())}catch(e){}};
try{if(localStorage.getItem('rmip_keep')==='1'){$('#tgtKeep').checked=true;$('#tgt').value=savedTargets()}}catch(e){}
$('#webOn').checked=webOn();$('#webOn').onchange=()=>{try{localStorage.setItem('rmip_web',$('#webOn').checked?'1':'0')}catch(e){}};
$('#tgt').onkeydown=e=>{if(e.key==='Enter')$('#tgtGo').click()};

// ---------- Netzwerk
function usable(i){return i.up&&i.addrs.length>0}
function selectedIfaces(){const u=ifaces.filter(usable).map(i=>i.name);if(!ifSel)return u;return u.filter(n=>ifSel.includes(n))}
function saveSel(){try{localStorage.setItem('rmip_ifsel',JSON.stringify(ifSel))}catch(e){}}
function toggleIf(n){const u=ifaces.filter(usable).map(i=>i.name);let s=ifSel?ifSel.slice():u.slice();s=s.includes(n)?s.filter(x=>x!==n):s.concat(n);ifSel=s;saveSel();renderChips();renderIfTable()}
function ifLabel(i){return(i.port?i.port+' ':'')+'('+i.name+')'}
function renderChips(){
  const el=$('#ifChips');const u=ifaces.filter(usable);
  if(!u.length){el.innerHTML='<span class="lbl">–</span>';return}
  const sel=selectedIfaces();
  el.innerHTML=u.map(i=>{const ll=i.addrs.every(a=>a.linklocal);return`<span class="chip ${sel.includes(i.name)?'':'off'} ${ll?'warn':''}" data-if="${esc(i.name)}" title="${esc(ifLabel(i))}${ll?' – nur selbst zugewiesene Adresse':''}">${esc(i.name)} ${esc(i.addrs.map(a=>a.ip).join(', '))}</span>`}).join('');
  el.querySelectorAll('.chip').forEach(c=>c.onclick=()=>toggleIf(c.dataset.if));
}
function renderIfTable(){
  const sel=selectedIfaces();
  let h='<table><thead><tr><th>Suche</th><th>Anschluss</th><th>Gerät</th><th>Status</th><th>IPv4-Adressen</th></tr></thead><tbody>';
  for(const i of ifaces){const ok=usable(i);
    const addrs=i.addrs.map(a=>`${esc(a.ip)}/${esc(a.mask)}${a.linklocal?' <span class="tag w">selbst zugewiesen</span>':''}${aliases.some(x=>x.iface===i.name&&x.ip===a.ip)?' <span class="tag">temporär</span>':''}`).join('<br>')||'<span class="tag w">keine IP</span>';
    h+=`<tr><td><input type="checkbox" data-if="${esc(i.name)}" ${ok?'':'disabled'} ${sel.includes(i.name)?'checked':''}></td><td>${esc(i.port||'–')}</td><td class="mono">${esc(i.name)}</td><td>${i.active?'verbunden':'<span style="color:var(--muted)">nicht verbunden</span>'}</td><td>${addrs}</td></tr>`}
  $('#ifTable').innerHTML=h+'</tbody></table>';
  $('#ifTable').querySelectorAll('input[data-if]').forEach(c=>c.onchange=()=>toggleIf(c.dataset.if));
  const s=$('#alIf'),v=s.value;
  const cand=ifaces.filter(i=>i.ether);
  s.innerHTML=cand.map(i=>`<option value="${esc(i.name)}">${esc(ifLabel(i))}${i.active?'':' – nicht verbunden'}</option>`).join('');
  const lan=cand.find(i=>i.active&&/lan|ethernet|thunderbolt|usb/i.test(i.port||'')&&!/wi-?fi|wlan|bluetooth/i.test(i.port||''));
  if(v&&cand.some(i=>i.name===v))s.value=v;else if(lan)s.value=lan.name;
  $('#alList').innerHTML=aliases.length?'<table style="margin-top:8px"><thead><tr><th>Temporäre Adresse</th><th>Anschluss</th><th></th></tr></thead><tbody>'+aliases.map(a=>`<tr><td class="mono">${esc(a.ip)}/${esc(a.mask)}</td><td>${esc(a.iface)}</td><td><button class="b" data-rm="${esc(a.iface)}|${esc(a.ip)}">Entfernen</button></td></tr>`).join('')+'</tbody></table>':'';
  $('#alList').querySelectorAll('[data-rm]').forEach(b=>b.onclick=()=>removeAlias(...b.dataset.rm.split('|')));
  const wl=ifaces.filter(i=>i.active&&i.ether&&(!i.addrs.length||i.addrs.every(a=>a.linklocal)));
  $('#alHint').innerHTML=wl.length?`Tipp: ${wl.map(i=>esc(ifLabel(i))).join(', ')} ist verbunden, hat aber keine richtige IP – vermutlich das Kabel zum Kamera-Switch.`:'';
}
async function loadIfaces(){try{const j=await api('interfaces');ifaces=j.interfaces;aliases=j.aliases;if(ifSel)ifSel=ifSel.filter(n=>ifaces.some(i=>i.name===n));renderChips();renderIfTable()}catch(e){toast('Fehler: '+e.message,6000)}}
$('#ifReload').onclick=loadIfaces;
$('#alAdd').onclick=async()=>{
  const iface=$('#alIf').value,ip=$('#alIp').value.trim(),mask=$('#alMask').value.trim();
  if(!iface){toast('Kein Anschluss ausgewählt.');return}
  if(ip2n(ip)===null){alert('IP-Adresse ist ungültig.');return}
  if(!validMask(mask)){alert('Subnetzmaske ist ungültig.');return}
  try{toast('Prüfe, ob '+ip+' frei ist …');const c=await api('alias_check',{ip});
    if(c.in_use&&!confirm(ip+' antwortet bereits im Netz – die Adresse ist vermutlich belegt. Trotzdem verwenden?'))return;
    toast('macOS fragt jetzt nach deinem Passwort …',8000);
    const j=await api('alias_add',{iface,ip,mask});ifaces=j.interfaces;aliases=j.aliases;
    if(ifSel&&!ifSel.includes(iface)){ifSel.push(iface);saveSel()}
    renderChips();renderIfTable();
    document.querySelector('nav button[data-tab=cam]').click();await doScan()}
  catch(e){toast('Fehler: '+e.message,8000)}};
async function removeAlias(iface,ip){try{const j=await api('alias_remove',{iface,ip});ifaces=j.interfaces;aliases=j.aliases;renderChips();renderIfTable();toast(ip+' entfernt.')}catch(e){toast('Fehler: '+e.message,8000)}}

let autoCtx=null;
function openAuto(kind,el){autoCtx={kind,el};const n=devices.filter(d=>d.kind===kind&&d.writable).length;$('#dAutoInfo').textContent=`${n} beschreibbare Geräte in der Liste.`;$('#dAuto').showModal()}
$('#aOk').onclick=()=>{
  const {kind,el}=autoCtx;const f=ip2n($('#aFrom').value.trim()),t=ip2n($('#aTo').value.trim());
  if(f===null||t===null||t<f){alert('Der IP-Adressbereich ist ungültig.');return}
  const mask=$('#aMask').value.trim(),gw=$('#aGw').value.trim();
  if(mask&&!validMask(mask)){alert('Subnetzmaske ist ungültig.');return}
  if(gw&&ip2n(gw)===null){alert('Gateway-Adresse ist ungültig.');return}
  let sel=[...el.querySelectorAll('.sel:checked')].map(c=>c.dataset.mac);
  let list=devices.filter(d=>d.kind===kind&&d.writable&&(!$('#aSel').checked||sel.includes(d.mac)));
  const used=new Set(devices.filter(d=>!list.includes(d)).map(d=>cur(d).ip));
  let n=f;const out=[];
  for(const d of list){while(n<=t&&used.has(n2ip(n)))n++;if(n>t){alert('Für die Auto-IP-Vergabe werden mehr IP-Adressen benötigt.');return}out.push([d,n2ip(n)]);n++}
  for(const [d,ip] of out){const e=(edits[d.mac]=edits[d.mac]||{});e.ip=ip;if(mask)e.mask=mask;if(gw)e.gateway=gw}
  $('#dAuto').close();renderAll();toast('Auto-IP-Vergabe vorbereitet – „Übernehmen“ klicken, um zu schreiben.');
};

async function applyList(kind){
  const list=devices.filter(d=>d.kind===kind&&changed(d));
  if(!list.length){toast('Keine Änderungen.');return}
  const ch=[];const seen={};
  for(const d of devices){seen[cur(d).ip]=(seen[cur(d).ip]||0)+1}
  for(const d of list){const c=cur(d);
    if(!validName(c.name)){alert(`${d.mac}: Name ist ungültig (max. 8 Zeichen, ohne : " ,).`);return}
    if(ip2n(c.ip)===null){alert(`${d.mac}: IP-Adresse ist ungültig.`);return}
    if(!validMask(c.mask)){alert(`${d.mac}: Subnetzmaske ist ungültig.`);return}
    if(c.gateway&&ip2n(c.gateway)===null){alert(`${d.mac}: Gateway-Adresse ist ungültig.`);return}
    if(seen[c.ip]>1){if(!confirm(`Die IP-Adresse ${c.ip} ist mehrfach vergeben. ${d.name} trotzdem setzen?`))continue}
    ch.push({mac:d.mac,mac_raw:d.mac_raw,ip:c.ip,mask:c.mask,gateway:c.gateway||'0.0.0.0',name:c.name})}
  if(!ch.length)return;
  toast('Einstellungen werden geschrieben, bitte warten …',8000);
  try{const j=await api('set_network',{changes:ch});let ok=0,bad=0;
    for(const [mac,r] of Object.entries(j.result)){const good=r==='ACK';good?ok++:bad++;
      status[mac]={ok:good,text:good?'✓ gesetzt':(r==='NAK'?'✗ abgelehnt (schreibgeschützt?)':(r==='TIMEOUT'?'✗ keine Antwort':'✗ '+r))};
      if(good){const d=devices.find(x=>x.mac===mac);Object.assign(d,edits[mac]);delete edits[mac]}}
    renderAll();toast(bad?`${ok} gesetzt, ${bad} fehlgeschlagen.`:'Einstellungen erfolgreich gesetzt. Die Geräte starten das Netzwerk ggf. neu.',6000)}
  catch(e){toast('Fehler: '+e.message,6000)}
}

// ---------- CSV
function download(name,text){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/csv'}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}
function stamp(){const d=new Date(),p=n=>String(n).padStart(2,'0');return`${d.getFullYear()}${p(d.getMonth()+1)}${p(d.getDate())}${p(d.getHours())}${p(d.getMinutes())}`}
function parseCsv(t){return t.replace(/\r/g,'').split('\n').filter(l=>l.trim()&&!l.startsWith(';')).map(l=>l.split(',').map(x=>x.trim()))}
function pickFile(cb){const f=$('#fileIn');f.value='';f.onchange=()=>{const r=new FileReader();r.onload=()=>cb(r.result);r.readAsText(f.files[0])};f.click()}
function exportList(kind){
  const head=(kind==='camera'?'Camera Name':'Controller Name')+',MAC Address,IP Address,Subnet Mask,Gateway address,Version';
  const rows=devices.filter(d=>d.kind===kind&&!d.foreign).map(d=>{const c=cur(d);return[c.name,d.mac,c.ip,c.mask,c.gateway,d.version].join(',')});
  download((kind==='camera'?'CameraList_':'ControllerList_')+stamp()+'.csv',head+'\n'+rows.join('\n')+'\n');toast('Export erfolgreich.')}
function importList(kind){pickFile(t=>{
  const rows=parseCsv(t);if(rows.length&&/name/i.test(rows[0][0]))rows.shift();
  let n=0,miss=0;const macs=new Set();
  for(const [i,r] of rows.entries()){if(r.length<4){alert(`Import fehlgeschlagen: Zeile ${i+1} hat ein ungültiges Format.`);return}
    const [name,mac,ip,mask,gw]=r;const M=mac.toUpperCase().replace(/:/g,'-');
    if(macs.has(M)){alert('Import fehlgeschlagen: Gleiche MAC-Adresse mehrfach in der CSV-Datei.');return}macs.add(M);
    if(!validName(name)){alert(`Import fehlgeschlagen: „Name“ in Zeile ${i+1} ist ungültig.`);return}
    if(ip2n(ip)===null){alert(`Import fehlgeschlagen: „IP-Adresse“ in Zeile ${i+1} ist ungültig.`);return}
    if(!validMask(mask)){alert(`Import fehlgeschlagen: „Subnetzmaske“ in Zeile ${i+1} ist ungültig.`);return}
    if(gw&&ip2n(gw)===null){alert(`Import fehlgeschlagen: „Gateway“ in Zeile ${i+1} ist ungültig.`);return}
    const d=devices.find(x=>x.mac===M&&x.kind===kind&&!x.foreign);if(!d){miss++;continue}
    edits[d.mac]={name,ip,mask,gateway:gw||d.gateway};n++}
  renderAll();toast(`Import erfolgreich: ${n} Gerät(e) übernommen${miss?`, ${miss} nicht im Netz gefunden`:''}. Zum Schreiben „Übernehmen“.`,6000)})}

// ---------- Kameratabelle
function controllers(){return devices.filter(d=>d.kind==='controller'&&!d.foreign)}
function layout(model){return model==='RM-IP500'?{total:100,gs:10}:{total:112,gs:7}}
function grp(nr,gs){return`Group${Math.floor((nr-1)/gs)+1}-${(nr-1)%gs+1}`}
function fillCtlSel(){const s=$('#ctlSel'),v=s.value;s.innerHTML=controllers().map(c=>`<option value="${c.mac}">${esc(c.name)} – ${esc(c.model==='CONTROLLER'?'RM-IP10':c.model)} (${esc(c.ip)})</option>`).join('')||'<option value="">(kein Sony-Controller RM-IP10/RM-IP500 gefunden)</option>';if(v)s.value=v}
$('#ctlSel').onchange=()=>{if(tableDirty&&!confirm('Die Tabelle enthält ungespeicherte Änderungen. Verwerfen?')){$('#ctlSel').value=tableCtl.mac;return}table=null;tableDirty=false;renderTable()};
$('#tLoad').onclick=async()=>{
  const mac=$('#ctlSel').value;if(!mac){toast('Kein Controller gefunden.');return}
  if(tableDirty&&!confirm('Ungespeicherte Änderungen verwerfen?'))return;
  tableCtl=devices.find(d=>d.mac===mac);toast('Lese Kameratabelle …');
  try{const j=await api('camtable_get',{mac,model:tableCtl.model});table=j.slots;tableDirty=false;renderTable();toast('Kameratabelle gelesen.')}catch(e){toast('Fehler: '+e.message,6000)}};
function renderTable(){
  const w=$('#tableWrap');if(!table){w.innerHTML='<div class="empty">„Tabelle laden“ klicken.</div>';return}
  const {gs}=layout(tableCtl.model);const cams=devices.filter(d=>d.kind==='camera'&&!d.foreign);
  const usedMacs=new Set(table.filter(s=>s.mac).map(s=>s.mac));const onlyUnused=$('#tUnused').checked;
  let h='<table><thead><tr><th>Gruppe – Nr.</th><th>Kamera</th><th>Kameraname</th><th>MAC-Adresse</th><th>IP-Adresse</th></tr></thead><tbody>';
  for(const s of table){
    const known=cams.find(c=>c.mac===s.mac);
    let opts='<option value="">—</option>';
    for(const c of cams){if(onlyUnused&&usedMacs.has(c.mac)&&c.mac!==s.mac)continue;const cc=cur(c);opts+=`<option value="${c.mac}" ${c.mac===s.mac?'selected':''}>${esc(cc.name)} (${esc(cc.ip)})</option>`}
    if(s.mac&&!known)opts+=`<option value="${s.mac}" selected>unbekannte Kamera ${esc(s.mac)}</option>`;
    h+=`<tr><td class="mono">${grp(s.nr,gs)}</td><td><select data-nr="${s.nr}">${opts}</select></td><td>${esc(s.name)}</td><td class="mono">${esc(s.mac)}</td><td>${esc(s.ip)}</td></tr>`}
  w.innerHTML=h+'</tbody></table>';
  w.querySelectorAll('select[data-nr]').forEach(sel=>sel.onchange=()=>{const s=table.find(x=>x.nr==sel.dataset.nr);const c=devices.find(d=>d.mac===sel.value);
    if(!sel.value){s.mac=s.ip=s.name=''}else if(c){const cc=cur(c);s.mac=c.mac;s.ip=cc.ip;s.name=cc.name}tableDirty=true;renderTable()});
}
$('#tUnused').onchange=renderTable;
$('#tClear').onclick=()=>{if(!table)return;if(!confirm('Alle Plätze der Tabelle leeren?'))return;table.forEach(s=>{s.mac=s.ip=s.name=''});tableDirty=true;renderTable()};
$('#tAuto').onclick=()=>{if(!table){toast('Erst Tabelle laden.');return}$('#dTAuto').showModal()};
$('#tAutoOk').onclick=()=>{
  let cams=devices.filter(d=>d.kind==='camera'&&!d.foreign).map(c=>Object.assign({mac:c.mac},cur(c)));
  if(document.querySelector('input[name=tm]:checked').value==='range'){const f=ip2n($('#tFrom').value.trim()),t=ip2n($('#tTo').value.trim());if(f===null||t===null||t<f){alert('Der IP-Adressbereich ist ungültig.');return}
    cams=cams.filter(c=>{const n=ip2n(c.ip);return n!==null&&n>=f&&n<=t}).sort((a,b)=>ip2n(a.ip)-ip2n(b.ip))}
  else cams.sort((a,b)=>a.name.localeCompare(b.name,undefined,{numeric:true}));
  if(cams.length>table.length)cams=cams.slice(0,table.length);
  table.forEach((s,i)=>{const c=cams[i];if(c){s.mac=c.mac;s.ip=c.ip;s.name=c.name}else{s.mac=s.ip=s.name=''}});
  tableDirty=true;$('#dTAuto').close();renderTable();toast(`Automatische Zuweisung: ${cams.length} Kamera(s). Zum Schreiben „Übernehmen“.`)};
async function writeTable(ctl,slots){const j=await api('camtable_set',{mac:ctl.mac,mac_raw:ctl.mac_raw,model:ctl.model,slots});return j.result.every(r=>r==='ACK')?null:j.result.join(', ')}
$('#tApply').onclick=async()=>{if(!table){toast('Erst Tabelle laden.');return}
  const unknown=table.filter(s=>s.mac&&!devices.find(d=>d.mac===s.mac));
  if(unknown.length&&!confirm(`${unknown.length} Platz/Plätze enthalten eine Kamera, die gerade nicht im Netz gefunden wurde. Trotzdem schreiben?`))return;
  toast('Kameratabelle wird geschrieben, bitte warten …',12000);
  try{const e=await writeTable(tableCtl,table);if(e)toast('Schreiben fehlgeschlagen: '+e,7000);else{tableDirty=false;toast('Kameratabelle erfolgreich geschrieben.')}}catch(e){toast('Fehler: '+e.message,7000)}};
$('#tCopy').onclick=()=>{if(!table){toast('Erst Tabelle laden.');return}
  const others=controllers().filter(c=>c.mac!==tableCtl.mac&&c.model===tableCtl.model);
  if(!others.length){toast('Kein weiterer Controller desselben Modells gefunden.');return}
  $('#tCopyList').innerHTML=others.map(c=>`<label><input type="checkbox" value="${c.mac}"> ${esc(c.name)} (${esc(c.ip)})</label>`).join('');$('#dTCopy').showModal()};
$('#tCopyOk').onclick=async()=>{const macs=[...$('#tCopyList').querySelectorAll('input:checked')].map(i=>i.value);$('#dTCopy').close();
  let ok=0,bad=[];for(const m of macs){const c=devices.find(d=>d.mac===m);try{const e=await writeTable(c,table);e?bad.push(c.name):ok++}catch(e){bad.push(c.name)}}
  toast(bad.length?`Kopiert: ${ok}, fehlgeschlagen: ${bad.join(', ')}`:`Tabelle in ${ok} Controller kopiert.`,6000)};
$('#tExp').onclick=()=>{if(!table){toast('Erst Tabelle laden.');return}const {gs}=layout(tableCtl.model);
  const rows=table.map(s=>{const c=devices.find(d=>d.mac===s.mac);return[grp(s.nr,gs),s.name,s.mac,s.ip,c?cur(c).mask:''].join(',')});
  download('CameraTable_'+tableCtl.name+'_'+stamp()+'.csv',';Group No-Camera No,Camera Name,MAC Address,IP Address,Subnet Mask\n'+rows.join('\n')+'\n');toast('Export erfolgreich.')};
$('#tImp').onclick=()=>{if(!table){toast('Erst Tabelle laden.');return}pickFile(t=>{
  const {gs,total}=layout(tableCtl.model);const rows=parseCsv(t);const seenG=new Set(),seenM=new Set();const next=table.map(s=>({nr:s.nr,mac:'',ip:'',name:''}));
  for(const [i,r] of rows.entries()){const m=/^(?:Group)?\s*(\d+)\s*-\s*(\d+)$/i.exec(r[0]||'');if(!m){alert(`Import fehlgeschlagen: „Gruppe“ in Zeile ${i+1} ist ungültig.`);return}
    const g=+m[1],n=+m[2],nr=(g-1)*gs+n;if(n<1||n>gs||nr<1||nr>total){alert(`Import fehlgeschlagen: Gruppe ${r[0]} liegt außerhalb des Bereichs.`);return}
    if(seenG.has(nr)){alert('Import fehlgeschlagen: Gleiche „Gruppe“ mehrfach in der CSV-Datei.');return}seenG.add(nr);
    const [_,name,mac,ip]=r;if(!mac)continue;const M=mac.toUpperCase().replace(/:/g,'-');
    if(seenM.has(M)){alert('Import fehlgeschlagen: Gleiche MAC-Adresse mehrfach in der CSV-Datei.');return}seenM.add(M);
    if(!validName(name||'')){alert(`Import fehlgeschlagen: „Kameraname“ in Zeile ${i+1} ist ungültig.`);return}
    if(ip2n(ip||'')===null){alert(`Import fehlgeschlagen: „IP-Adresse“ in Zeile ${i+1} ist ungültig.`);return}
    Object.assign(next[nr-1],{mac:M,ip,name})}
  table=next;tableDirty=true;renderTable();toast('Import erfolgreich. Zum Schreiben „Übernehmen“.')})};

window.addEventListener('beforeunload',e=>{if(anyChanges()||tableDirty){e.preventDefault();e.returnValue=''}});
(async()=>{try{const j=await api('info');$('#net').textContent=(j.simulate?'SIMULATION · ':'')+'v'+j.version}catch(e){}
  await loadIfaces();renderAll();doScan()})();
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    rmip = None
    info = None
    aliases = None
    sim = None
    token = ""
    server_version = "RMIPMac/" + VERSION

    def log_message(self, fmt, *args):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _check_host(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def _check_token(self):
        return hmac.compare_digest(self.headers.get("X-RMIP-Token", ""), self.token)

    def _interfaces(self):
        if self.sim is not None:
            ifs = self.sim.all_interfaces
        else:
            ifs = list_interfaces(all_ports=True)
        return {"interfaces": ifs, "aliases": self.aliases.added, "mac": IS_MAC or self.sim is not None}

    def do_GET(self):
        if not self._check_host():
            self.send_error(403)
            return
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            body = HTML.replace("__TOKEN__", self.token).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if not path.startswith("/api/") or not self._check_token():
            self.send_error(403 if path.startswith("/api/") else 404)
            return
        try:
            if path == "/api/info":
                self._json(self.info)
            elif path == "/api/interfaces":
                self._json(self._interfaces())
            else:
                self.send_error(404)
        except Exception as e:
            self._json({"error": str(e)}, 500)

    def do_POST(self):
        if (not self._check_host() or not self._check_token()
                or self.headers.get("Content-Type", "").split(";")[0] != "application/json"):
            self.send_error(403)
            return
        path = urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(n) or b"{}")
            if path == "/api/scan":
                devs = self.rmip.scan(ifaces=req.get("ifaces") or None, targets=req.get("targets") or None,
                                      web=bool(req.get("web", True)))
                used = [{"name": i["name"], "ips": [a["ip"] for a in i["addrs"]]} for i in self.rmip.t.interfaces]
                self._json({"devices": devs, "used": used})
            elif path == "/api/set_network":
                self._json({"result": self.rmip.set_network(req["changes"])})
            elif path == "/api/camtable_get":
                self._json({"slots": self.rmip.camtable_get(req["mac"], req.get("model", ""))})
            elif path == "/api/camtable_set":
                self._json({"result": self.rmip.camtable_set(req["mac"], req.get("mac_raw"), req["slots"])})
            elif path == "/api/alias_check":
                ip = req.get("ip", "")
                err = check_ip(ip)
                if err:
                    raise ValueError(err)
                in_use = False if self.sim is not None else ping(ip)
                self._json({"in_use": in_use})
            elif path == "/api/alias_add":
                with self.rmip.lock:
                    self.aliases.add(req.get("iface", ""), req.get("ip", ""), req.get("mask", ""))
                time.sleep(0.8)  # macOS braucht einen Moment, bis die Adresse aktiv ist
                self._json(self._interfaces())
            elif path == "/api/alias_remove":
                with self.rmip.lock:
                    self.aliases.remove(req.get("iface", ""), req.get("ip", ""))
                self._json(self._interfaces())
            else:
                self.send_error(404)
        except Exception as e:
            self._json({"error": str(e)}, 500)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def print_devices(devs):
    if not devs:
        print("Keine Geräte gefunden.")
        print("  · Mac und Kamera am selben Switch? (kein Router dazwischen)")
        print("  · Kamera mit Strom versorgt (SRG-X400: PoE+)?")
        print("  · macOS-Firewall: eingehende Verbindungen für Python erlauben.")
        return
    fmt = "%-10s %-9s %-17s %-15s %-15s %-15s %-10s %-6s %s"
    print(fmt % ("Typ", "Name", "MAC", "IP", "Maske", "Gateway", "Modell", "über", "Version"))
    for d in devs:
        print(fmt % ({"camera": "Kamera", "controller": "Controller"}.get(d["kind"], "Gerät"), d["name"][:9],
                     "–" if d["mac"].startswith("ip:") else d["mac"], d["ip"],
                     d["mask"], d["gateway"], d["model"], d.get("iface", ""),
                     d["version"] + (" (%s)" % d["note"] if d.get("foreign") else
                                     ("" if d["writable"] else " (schreibgeschützt)"))))


def print_interfaces(ifs):
    print("Netzwerkanschlüsse:")
    for i in ifs:
        ips = ", ".join("%s/%s%s" % (a["ip"], a["mask"], " (selbst zugewiesen)" if a["linklocal"] else "")
                        for a in i["addrs"]) or "keine IPv4-Adresse"
        print("  %-6s %-28s %-9s %s" % (i["name"], (i["port"] or "")[:28],
                                        "aktiv" if i["active"] else "inaktiv", ips))


def main():
    ap = argparse.ArgumentParser(description="RM-IP Setup Tool für macOS – Sony VISCA-over-IP-Kameras finden und einrichten.")
    ap.add_argument("--scan", action="store_true", help="Geräte suchen und im Terminal ausgeben")
    ap.add_argument("--find", metavar="ZIELE",
                    help="gezielt suchen: IP, Bereich oder Netz, z. B. \"10.10.10.16\", \"10.10.10.1-50\", \"10.10.10.0/24\"")
    ap.add_argument("--set", nargs=5, metavar=("MAC", "IP", "MASKE", "GATEWAY", "NAME"),
                    help="Netzwerk eines Geräts setzen, z. B. --set 02-00-C0-A8-00-01 192.168.1.50 255.255.255.0 192.168.1.1 CAM1")
    ap.add_argument("--list-interfaces", action="store_true", help="Netzwerkanschlüsse anzeigen")
    ap.add_argument("--add-ip", nargs=3, metavar=("ANSCHLUSS", "IP", "MASKE"),
                    help="temporäre zusätzliche IP setzen, z. B. --add-ip en7 10.10.10.250 255.255.255.0")
    ap.add_argument("--remove-ip", nargs=2, metavar=("ANSCHLUSS", "IP"), help="temporäre IP wieder entfernen")
    ap.add_argument("--no-web", action="store_true",
                    help="keine Erkennung über die Web-Oberfläche (z. B. für PTZOptics SUPERJOY)")
    ap.add_argument("--simulate", action="store_true", help="Simulierte Geräte statt echtem Netzwerk (Demo/Test)")
    ap.add_argument("--target", action="append", help="zusätzliche Direktanfrage an diese IP bei jeder Suche (mehrfach möglich)")
    ap.add_argument("--interface", help="nur diesen Anschluss verwenden, z. B. en7")
    ap.add_argument("--timeout", type=float, default=3.0, help="Wartezeit für die Suche in Sekunden (Standard 3)")
    ap.add_argument("--port", type=int, default=0, help="Port der lokalen Oberfläche (Standard: frei)")
    ap.add_argument("--no-browser", action="store_true", help="Browser nicht automatisch öffnen")
    ap.add_argument("-v", "--verbose", action="store_true", help="Gesendete/empfangene Pakete ausgeben")
    ap.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    a = ap.parse_args()

    if a.list_interfaces:
        print_interfaces(list_interfaces(all_ports=True))
        return
    if a.add_ip or a.remove_ip:
        am = AliasManager()
        try:
            if a.add_ip:
                iface, ip, mask = a.add_ip
                if ping(ip):
                    print("Achtung: %s antwortet bereits auf Ping – Adresse ist vermutlich belegt." % ip)
                    sys.exit(1)
                am.add(iface, ip, mask)
                print("%s hat jetzt zusätzlich %s/%s." % (iface, ip, mask))
            else:
                am.remove(*a.remove_ip)
                print("Entfernt.")
        except Exception as e:
            print("Fehler: %s" % e)
            sys.exit(1)
        return

    sim = SimTransport() if a.simulate else None
    transport = sim or UdpTransport(a.target, a.interface, a.verbose)
    rmip = RmIp(transport, a.timeout)
    only = [a.interface] if a.interface else None

    if a.set:
        mac, ip, mask, gw, name = a.set
        devs = {d["mac"]: d for d in rmip.scan(ifaces=only, targets=a.find)}
        raw = devs.get(norm_mac(mac), {}).get("mac_raw", norm_mac(mac))
        r = rmip.set_network([{"mac": mac, "mac_raw": raw, "ip": ip, "mask": mask, "gateway": gw, "name": name}])
        res = list(r.values())[0]
        print({"ACK": "Erfolgreich gesetzt.", "NAK": "Vom Gerät abgelehnt (schreibgeschützt?).",
               "TIMEOUT": "Keine Antwort vom Gerät."}.get(res, res))
        sys.exit(0 if res == "ACK" else 1)

    if a.scan or a.find:
        try:
            devs = rmip.scan(ifaces=only, targets=a.find, web=not a.no_web)
        except ValueError as e:
            print("Fehler: %s" % e)
            sys.exit(2)
        print("Suche über: " + (", ".join("%s (%s)" % (i["name"], ", ".join(x["ip"] for x in i["addrs"]))
                                          for i in transport.interfaces) or "–"))
        if a.find:
            print("Direktanfragen an: %s" % a.find)
        print_devices(devs)
        return
    Handler.rmip = rmip
    Handler.sim = sim
    Handler.aliases = SimAliasManager(sim) if sim else AliasManager()
    Handler.token = secrets.token_urlsafe(18)
    Handler.info = {"version": VERSION, "simulate": a.simulate, "platform": platform.system()}
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    url = "http://127.0.0.1:%d/" % srv.server_address[1]
    print("RM-IP Setup Tool für Mac %s%s" % (VERSION, "  [SIMULATION]" if a.simulate else ""))
    print("Oberfläche: " + url)
    print("Beenden mit Ctrl+C (oder dieses Fenster schließen).")
    if not a.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nBeendet.")
    finally:
        transport.close()
        for al in Handler.aliases.added:
            print("Hinweis: %s hat noch die temporäre IP %s. Sie verschwindet beim Abziehen des Kabels oder "
                  "Neustart. Sofort entfernen: python3 rmip_setup.py --remove-ip %s %s"
                  % (al["iface"], al["ip"], al["iface"], al["ip"]))


if __name__ == "__main__":
    main()
