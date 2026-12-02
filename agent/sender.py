import requests


class Sender:
    def __init__(self, base_url, token):
        self.base = base_url.rstrip("/")
        self.headers = {"X-Agent-Token": token}

    def _post(self, path, body):
        try:
            r = requests.post(self.base + path, json=body, headers=self.headers, timeout=3)
            if r.status_code != 200:
                print(f"[server said {r.status_code}] {path}")
        except requests.RequestException as e:
            print(f"[send failed] {e}")  # server down? the agent keeps running

    def send_stats(self, snap):
        self._post("/api/ingest/stats", {
            "bytesPerSec": snap["bytes_per_sec"],
            "totalBytes": snap["total_bytes"],
            "protocols": snap["protocols"],
            "topTalkers": snap["top_talkers"],
            "topDomains": snap["top_domains"],
        })

    def send_route(self, result):
        self._post("/api/ingest/route", {
            "domain": result["domain"],
            "ip": result["ip"],
            "time": result["time"],
            "hops": [{"hop": h["hop"], "ip": h["ip"], "rttMs": h["rtt_ms"]}
                     for h in result["hops"]],
        })