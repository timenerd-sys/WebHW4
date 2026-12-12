import logging

logging.getLogger('scapy.runtime').setLevel(logging.ERROR) # без предупреждений scapy в выводе

from scapy.layers.inet import IP, ICMP, TCP, UDP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.packet import Packet
from scapy.sendrecv import sr


class Tracer:
    def __init__(self, ip: str, protocol: str, port: int, timeout: float):
        self.ip: str = ip
        self.protocol: str = protocol
        self.port: int = port
        self.timeout: float = timeout
        self.ipv6: bool = ':' in ip

    def build(self, ttl: int) -> Packet:
        if self.ipv6:
            packet: Packet = IPv6(dst=self.ip, hlim=ttl)
        else:
            packet: Packet = IP(dst=self.ip, ttl=ttl)

        if self.protocol == 'tcp':
            return packet / TCP(dport=self.port, flags='S')
        if self.protocol == 'udp':
            return packet / UDP(dport=self.port)
        if self.ipv6:
            return packet / ICMPv6EchoRequest()
        return packet / ICMP()

    def send(self, ttl: int) -> tuple[str, float] | None:
        answered, _ = sr(self.build(ttl), timeout=self.timeout, verbose=0)
        if len(answered) == 0:
            return None

        sent, reply = answered[0]
        return reply.src, (reply.time - sent.sent_time) * 1000
