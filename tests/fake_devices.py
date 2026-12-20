"""Echte UDP-Gegenstelle auf Port 52380 – simuliert Sony-Kameras und RM-IP-Controller.

    python3 tests/fake_devices.py          # antwortet direkt an den Absender
    BCAST=1 python3 tests/fake_devices.py  # antwortet per Broadcast
"""
import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import rmip_setup as r  # noqa: E402

sim = r.SimTransport()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.bind(("0.0.0.0", r.PORT_VISCA_NET))
print("Fake-Geräte hören auf UDP %d" % r.PORT_VISCA_NET, flush=True)
while True:
    data, addr = s.recvfrom(65535)
    print("RX", addr, data[:80], flush=True)
    sim.send(data)
    for fields, _, _ in list(sim.receive(0)):
        dest = ("255.255.255.255", addr[1]) if os.environ.get("BCAST") else addr
        s.sendto(r.build_packet(fields), dest)
