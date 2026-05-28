import os
import time
import redis
import threading
from scapy.all import sniff, TCP, IP

# --- Configuration ---
NODE_ID = int(os.environ.get('NODE_ID', 1))
REDIS_HOST = os.environ.get('REDIS_HOST', 'redis')
SYN_THRESHOLD = 50
TIME_WINDOW = 5

# --- Global State ---
r = redis.Redis(host=REDIS_HOST, port=6379, decode_responses=True)
is_leader = False
leader_id = None
syn_counts = {}
sniffing = True

def bully_election():
    global is_leader, leader_id
    print(f"[Node {NODE_ID}] Initiating election...")
    r.publish('election', str(NODE_ID))
    time.sleep(2)

    current_leader = r.get('current_leader')
    if current_leader and int(current_leader) > NODE_ID:
        is_leader = False
        leader_id = int(current_leader)
        print(f"[Node {NODE_ID}] Acknowledged Node {leader_id} as LEADER.")
    else:
        is_leader = True
        leader_id = NODE_ID
        r.set('current_leader', str(NODE_ID))
        r.publish('leader_announcement', str(NODE_ID))
        print(f"[Node {NODE_ID}] I am the LEADER. Aggregating, stopping sniffing.")

def listen_redis():
    global is_leader, leader_id, sniffing
    pubsub = r.pubsub()
    pubsub.subscribe('election', 'leader_announcement', 'attack_alerts')

    for message in pubsub.listen():
        if message['type'] == 'message':
            channel = message['channel']
            data = message['data']

            if channel == 'election':
                try:
                    sender_id = int(data)
                    if sender_id < NODE_ID:
                        r.publish('election', str(NODE_ID))
                except ValueError:
                    pass # Ignores old cache messages

            elif channel == 'leader_announcement':
                try:
                    new_leader = int(data)
                    if new_leader > NODE_ID:
                        is_leader = False
                        leader_id = new_leader
                        print(f"[Node {NODE_ID}] Acknowledged Node {leader_id} as LEADER.")
                except ValueError:
                    pass

            elif channel == 'attack_alerts' and is_leader:
                print(f">>> [LEADER NODE {NODE_ID}] MASTER ALERT: {data} <<<")

def packet_callback(packet):
    global sniffing
    if is_leader or not sniffing:
        return

    if packet.haslayer(TCP) and packet.haslayer(IP):
        if packet[TCP].flags == 2:
            src_ip = packet[IP].src
            current_time = time.time()

            if src_ip not in syn_counts:
                syn_counts[src_ip] = []

            syn_counts[src_ip] = [t for t in syn_counts[src_ip] if current_time - t < TIME_WINDOW]
            syn_counts[src_ip].append(current_time)

            if len(syn_counts[src_ip]) > SYN_THRESHOLD:
                alert_msg = f"SYN Flood detected from {src_ip}! ({len(syn_counts[src_ip])} packets in {TIME_WINDOW}s)"
                print(f"[Node {NODE_ID}] WARNING: {alert_msg}")
                r.publish('attack_alerts', alert_msg)
                syn_counts[src_ip] = []

def start_sniffer():
    time.sleep(3)
    if not is_leader:
        print(f"[Node {NODE_ID}] Packet sniffer armed and listening...")
        try:
            sniff(iface="enp0s8", filter="tcp", prn=packet_callback, store=0)
        except Exception:
            pass # Prevents Kali node from crashing

if __name__ == '__main__':
    print(f"Starting Node {NODE_ID}...")

    threading.Thread(target=listen_redis, daemon=True).start()

    bully_election()

    sniff_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniff_thread.start()

    while True:
        time.sleep(10)
