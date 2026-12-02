# NetWatch

A network traffic analyzer: a local Python agent captures traffic metadata
(protocols, bandwidth, domains, route hops) and streams it to a Node/Express
backend, which pushes live updates to a React dashboard.

## Architecture
agent (Python + Scapy) -> backend (Node/Express + Socket.io) -> frontend (React)

## Run locally
**Backend**
cd backend && npm install && cp .env.example .env && npm run dev

**Agent** (run terminal as Administrator, Npcap required on Windows)
cd agent && python -m venv venv && venv\Scripts\activate
pip install -r requirements.txt
python main.py --iface "Wi-Fi" --token change-me

## Privacy
The agent uploads metadata only (domains, IPs, byte counts, hops), never packet contents.
Only monitor networks you own or have permission to monitor.