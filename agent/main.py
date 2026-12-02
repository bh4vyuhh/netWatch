import argparse
import time
from stats import Stats
from capture import Capture
from hops import HopTracker
from sender import Sender

parser = argparse.ArgumentParser()
parser.add_argument("--iface", default=None, help='network adapter, e.g. "Wi-Fi"')
parser.add_argument("--server", default="http://localhost:8080")
parser.add_argument("--token", default="dev-token")
args = parser.parse_args()

stats = Stats()
sender = Sender(args.server, args.token)
tracker = HopTracker(on_result=sender.send_route)
capture = Capture(stats, on_domain=tracker.request, iface=args.iface)

if __name__ == "__main__":
    print(f"NetWatch agent running, sending to {args.server}. Ctrl+C to stop.")
    capture.start()
    try:
        while True:
            time.sleep(2)
            snap = stats.snapshot()
            sender.send_stats(snap)
            print(f"[{snap['bytes_per_sec']:,} B/s] domains={snap['top_domains']}")
    except KeyboardInterrupt:
        capture.stop()
        print("\nStopped.")