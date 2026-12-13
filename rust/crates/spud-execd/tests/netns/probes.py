"""Real namespace-local bridge probes shared by both binary profiles."""
import os
import select
import socket
import struct
import time

def packet_probe(interface, isolated=False, reverse=False):
    # Real bridge-forwarded IPv4 Ethernet frame. It is not a local IP-stack probe.
    # Neither endpoint needs another privileged network namespace or host access.
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    receiver.bind((interface if reverse else 'outside0', 0))
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sender.bind(('outside0' if reverse else interface, 0))
    marker = os.urandom(24)
    src = bytes.fromhex('020000000102' if interface == 'guest0' else '020000000202')
    dest = bytes.fromhex('020000000003')
    if reverse:
        dest, src = src, dest
    packet = dest + src + b'\x08\x00'
    packet += struct.pack('!BBHHHBBH4s4s', 0x45, 0, 44, 1, 0, 64, 253, 0,
                          socket.inet_aton('192.0.2.110' if interface == 'guest0' else '192.0.2.111'),
                          socket.inet_aton('192.0.2.123')) + marker
    if reverse:
        packet = packet[:26] + socket.inet_aton('192.0.2.123') + socket.inet_aton('192.0.2.110' if interface == 'guest0' else '192.0.2.111') + packet[34:]
    sender.send(packet)
    received = False
    until = time.monotonic() + 0.3
    while time.monotonic() < until:
        if select.select([receiver], [], [], max(0, until-time.monotonic()))[0]:
            if marker in receiver.recv(65535):
                received = True
                break
    sender.close()
    receiver.close()
    assert received != isolated, f'{interface}: received={received}, isolated={isolated}'

def probe(interface, isolated=False):
    packet_probe(interface, isolated)
    packet_probe(interface, isolated, reverse=True)

