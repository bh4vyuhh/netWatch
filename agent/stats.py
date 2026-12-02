import threading
import time
from collections import Counter


class Stats:
   

    def __init__(self):
        self.lock = threading.Lock()
        self.bytes_per_ip = Counter()
        self.packets_per_proto = Counter()
        self.domains = Counter()
        self.total_bytes = 0
        self._last_bytes = 0
        self._last_time = time.time()

    def add_packet(self, src, proto, size):
        with self.lock:
            self.bytes_per_ip[src] += size
            self.packets_per_proto[proto] += 1
            self.total_bytes += size

    def add_domain(self, domain):
        with self.lock:
            self.domains[domain] += 1

    def snapshot(self):
        with self.lock:
            now = time.time()
            elapsed = now - self._last_time
            bytes_per_sec = (self.total_bytes - self._last_bytes) / elapsed if elapsed > 0 else 0
            self._last_bytes = self.total_bytes
            self._last_time = now
            return {
                "bytes_per_sec": round(bytes_per_sec),
                "total_bytes": self.total_bytes,
                "protocols": dict(self.packets_per_proto),
                "top_talkers": self.bytes_per_ip.most_common(5),
                "top_domains": self.domains.most_common(5),
            }