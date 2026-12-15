"""Write a deterministic Ethernet capture for the day-one Wireshark lab."""

import argparse
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.utils import wrpcap

CLIENT_IP = "192.0.2.10"
DNS_IP = "192.0.2.53"
SERVER_IP = "192.0.2.20"
CLIENT_MAC = "02:00:00:00:00:10"
DNS_MAC = "02:00:00:00:00:53"
SERVER_MAC = "02:00:00:00:00:20"
HOSTNAME = b"sensor.example."


def dns_exchange() -> list[Packet]:
    """Resolve the sample server's IPv4 address."""
    transaction_id = 0x1234
    client_port = 53000
    question = DNSQR(qname=HOSTNAME, qtype="A")

    request = (
        Ether(src=CLIENT_MAC, dst=DNS_MAC)
        / IP(src=CLIENT_IP, dst=DNS_IP)
        / UDP(sport=client_port, dport=53)
        / DNS(id=transaction_id, rd=1, qd=question)
    )
    response = (
        Ether(src=DNS_MAC, dst=CLIENT_MAC)
        / IP(src=DNS_IP, dst=CLIENT_IP)
        / UDP(sport=53, dport=client_port)
        / DNS(
            id=transaction_id,
            qr=1,
            rd=1,
            ra=1,
            qd=question.copy(),
            an=DNSRR(rrname=HOSTNAME, type="A", ttl=60, rdata=SERVER_IP),
        )
    )
    return [request, response]


def tcp_connection() -> list[Packet]:
    """Open and gracefully close the sample TCP connection."""
    client_to_server = Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(
        src=CLIENT_IP, dst=SERVER_IP
    )
    server_to_client = Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(
        src=SERVER_IP, dst=CLIENT_IP
    )
    client_port = 49152
    server_port = 8080
    return [
        client_to_server
        / TCP(sport=client_port, dport=server_port, flags="S", seq=1000),
        server_to_client
        / TCP(sport=server_port, dport=client_port, flags="SA", seq=5000, ack=1001),
        client_to_server
        / TCP(sport=client_port, dport=server_port, flags="A", seq=1001, ack=5001),
        client_to_server
        / TCP(sport=client_port, dport=server_port, flags="FA", seq=1001, ack=5001),
        server_to_client
        / TCP(sport=server_port, dport=client_port, flags="FA", seq=5001, ack=1002),
        client_to_server
        / TCP(sport=client_port, dport=server_port, flags="A", seq=1002, ack=5002),
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path("examples/pcap/day01-tcp-dns.pcap"),
        help="destination PCAP path (default: %(default)s)",
    )
    args = parser.parse_args()

    packets = [*dns_exchange(), *tcp_connection()]
    start_time = 1_700_000_000
    for index, packet in enumerate(packets):
        packet.time = start_time + index * 0.125

    args.output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.output), packets, endianness="<")


if __name__ == "__main__":
    main()
