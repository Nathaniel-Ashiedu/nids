# Network Intrusion Detection System (NIDS)

A Python-based Network Intrusion Detection System that captures live network 
packets and detects suspicious traffic patterns in real time.

## Features
- **Port Scan Detection** — flags IPs hitting multiple ports rapidly
- **SYN Flood Detection** — detects TCP SYN flood attacks
- **ICMP Flood Detection** — detects ping flood attacks
- **ARP Spoofing Detection** — detects MAC address changes indicating MITM attacks
- **Live Web Dashboard** — real-time alert table and chart, auto-refreshes every 5 seconds
- **SQLite Storage** — all alerts persisted to a local database

## Tech Stack
- Python 3.12
- Scapy (packet capture)
- Flask (web dashboard)
- SQLite (alert storage)
- Chart.js (live chart)

## Requirements
- Windows: [Npcap](https://npcap.com) must be installed
- Run as Administrator (required for packet capture)

## Setup

1. Create and activate a virtual environment:

## Attack Simulation Results

Tested against simulated attacks from an Ubuntu machine on the same network:

| Attack Type | Tool Used | Result |
|-------------|-----------|--------|
| Port Scan | Nmap (`nmap -sS`) | ✅ Detected |
| SYN Flood | hping3 (`hping3 -S --flood`) | ✅ Detected |
| ARP Spoofing | arpspoof (dsniff) | ✅ Detected |
| ICMP Flood | Scapy (local test) | ✅ Detected |

Also detected 1,300+ real port scans from external IPs during live monitoring.