What This Tool Does

✔ DDoS Detection

Tracks packet bursts per IP inside a 5‑second sliding window.

✔ IOC IP Monitoring
A
lerts on any packet sent to or from IPs listed in iocs.txt.

✔ XMAS Scan Detection

Catches FIN+PSH+URG stealth scan packets.

✔ Malicious DNS Query Detection

Alerts on DNS lookups of known malicious domains.

✔ Reconnaissance Detection

Detects:

SYN scans
ICMP ping sweeps

Required Files
iocs.txt
add text file of IP's on the network you want to test 

Installation
```
sudo apt install python3-pip
pip3 install scapy
python3 network_intrusion_dector.py
```
