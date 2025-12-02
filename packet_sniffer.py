from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw

INTERFACE_NAME = "eth0"
BPF_FILTER = ""
PACKET_COUNT = 0

def packet_analysis_callback(packet):
    if not packet.haslayer(IP):
        return
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    protocol = "Other IP"
    src_port = ""
    dst_port = ""

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        src_port = f"Type: {packet[ICMP].type}"
        dst_port = f"Code: {packet[ICMP].code}"

    payload_data = "No Payload"
    if packet.haslayer(Raw):
        raw_data = packet[Raw].load
        try:
            payload_data = raw_data.decode(errors='replace')
        except:
            payload_data = f"Raw Bytes: {len(raw_data)} bytes"

    print("\n" + "="*80)
    print(f"NEW PACKET CAPTURED | {packet.summary()}")
    print("="*80)
    print(f"Protocol: {protocol}")
    print(f"Source: {src_ip}:{src_port}")
    print(f"Destination: {dst_ip}:{dst_port}")
    print("-"*25)
    print("Payload Data:")
    for line in payload_data.splitlines():
        print(f"> {line.strip()}")
    print("-"*25)

def start_sniffer():
    print("="*80)
    print("Network Packet Analyzer Started")
    print(f"Interface: {INTERFACE_NAME} | Filter: {BPF_FILTER or 'None'} | Count: {PACKET_COUNT or 'Infinite'}")
    print("="*80)
    print("Listening for packets... Press Ctrl+C to stop.")

    try:
        sniff(
            iface=INTERFACE_NAME,
            filter=BPF_FILTER,
            prn=packet_analysis_callback,
            store=0,
            count=PACKET_COUNT
        )
    except OSError as e:
        print("\nERROR: Could not open interface.")
        print("Possible causes:")
        print("1. Missing admin/root privileges")
        print("2. Wrong interface name")
        print("3. Missing Npcap/libpcap")
        print(f"Details: {e}")
    except KeyboardInterrupt:
        print("\nSniffer stopped.")
    except Exception as e:
        print(f"\nUnexpected error: {e}")

if __name__ == "__main__":
    start_sniffer()
