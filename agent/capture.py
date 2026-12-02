from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw

IGNORED_SUFFIXES = (".arpa", ".local", ".lan")


def extract_sni(payload: bytes):
    """Pull the website name out of a TLS ClientHello, or return None."""
    try:
        # 0x16 = TLS handshake record, payload[5] == 0x01 = ClientHello
        if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 43  # 5 (record hdr) + 4 (handshake hdr) + 2 (version) + 32 (random)
        pos += 1 + payload[pos]                                   # session id
        pos += 2 + int.from_bytes(payload[pos:pos + 2], "big")    # cipher suites
        pos += 1 + payload[pos]                                   # compression
        ext_total = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        end = min(pos + ext_total, len(payload))
        while pos + 4 <= end:
            ext_type = int.from_bytes(payload[pos:pos + 2], "big")
            ext_len = int.from_bytes(payload[pos + 2:pos + 4], "big")
            pos += 4
            if ext_type == 0:  # 0 = server_name extension
                name_len = int.from_bytes(payload[pos + 3:pos + 5], "big")
                return payload[pos + 5:pos + 5 + name_len].decode(errors="ignore").lower()
            pos += ext_len
    except Exception:
        return None
    return None


class Capture:
    def __init__(self, stats, on_domain, iface=None):
        self.stats = stats
        self.on_domain = on_domain
        self.sniffer = AsyncSniffer(iface=iface, prn=self.handle, store=False)

    def handle(self, pkt):
        if IP not in pkt:
            return

        if TCP in pkt:
            proto = "TCP"
        elif UDP in pkt:
            proto = "UDP"
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = "OTHER"

        self.stats.add_packet(pkt[IP].src, proto, len(pkt))

        domain = None

        # Source 1: plain DNS question
        if DNS in pkt and pkt[DNS].qr == 0 and DNSQR in pkt:
            domain = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".").lower()

        # Source 2: SNI in the first packet of an HTTPS connection
        elif TCP in pkt and pkt[TCP].dport == 443 and Raw in pkt:
            domain = extract_sni(bytes(pkt[Raw].load))

        if domain and not domain.endswith(IGNORED_SUFFIXES):
            self.stats.add_domain(domain)
            self.on_domain(domain)

    def start(self):
        self.sniffer.start()

    def stop(self):
        self.sniffer.stop()