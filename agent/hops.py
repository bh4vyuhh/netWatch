import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from scapy.all import IP, ICMP, sr1


def trace(dest_ip, max_hops=20, timeout=1.5):
  
    hops = []
    silent = 0
    for ttl in range(1, max_hops + 1):
        start = time.time()
        reply = sr1(IP(dst=dest_ip, ttl=ttl) / ICMP(), timeout=timeout, verbose=0)
        rtt = round((time.time() - start) * 1000, 1)

        if reply is None:  
            hops.append({"hop": ttl, "ip": None, "rtt_ms": None})
            silent += 1
            if silent >= 4:
                break
            continue

        silent = 0
        hops.append({"hop": ttl, "ip": reply.src, "rtt_ms": rtt})
        if reply.type == 0:  
            break
    return hops


class HopTracker:
    
    def __init__(self, cache_seconds=600, on_result=None):
        self.cache_seconds = cache_seconds
        self.on_result = on_result
        self.pending = set()
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=2)

    def request(self, domain):
        with self.lock:
            if domain in self.pending:
                return
            cached = self.results.get(domain)
            if cached and time.time() - cached["time"] < self.cache_seconds:
                return
            self.pending.add(domain)
        self.pool.submit(self._run, domain)

    def _run(self, domain):
        try:
            ip = socket.gethostbyname(domain)
            hops = trace(ip)
            result = {"domain": domain, "ip": ip, "hops": hops, "time": time.time()}
            with self.lock:
                self.results[domain] = result
            self._print(result)
            if self.on_result:
                self.on_result(result)
        except Exception as e:
            print(f"[trace failed] {domain}: {e}")
        finally:
            with self.lock:
                self.pending.discard(domain)

    @staticmethod
    def _print(result):
        print(f"\n=== Route to {result['domain']} ({result['ip']}) ===")
        for h in result["hops"]:
            if h["ip"]:
                print(f"  {h['hop']:>2}  {h['ip']:<16} {h['rtt_ms']} ms")
            else:
                print(f"  {h['hop']:>2}  *  (no reply)")