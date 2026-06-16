from scapy.all import PcapReader, IP, TCP, UDP, ICMP
import matplotlib.pyplot as plt
from collections import Counter
from datetime import datetime

def analyze_pcap(file_path):
    print(f"Reading {file_path}... This might take a moment depending on the file size.")
    
    ip_counter = Counter()
    protocol_counter = Counter()
    time_bytes = Counter() 

    # Use PcapReader for memory efficiency (streams the file)
    try:
        with PcapReader(file_path) as pcap:
            for pkt in pcap:
                # 1. Bandwidth over time (Bytes per second)
                # Truncate the packet timestamp to the nearest second
                timestamp = int(pkt.time)
                time_bytes[timestamp] += len(pkt)

                if IP in pkt:
                    src_ip = pkt[IP].src
                    dst_ip = pkt[IP].dst
    
                    ip_counter[src_ip] += 1
                    ip_counter[dst_ip] += 1
                    
                    # Tally protocols based on the transport layer
                    if TCP in pkt:
                        protocol_counter["TCP"] += 1
                    elif UDP in pkt:
                        protocol_counter["UDP"] += 1
                    elif ICMP in pkt:
                        protocol_counter["ICMP"] += 1
                    else:
                        protocol_counter["Other IP"] += 1
                else:
                    protocol_counter["Non-IP"] += 1
                    
    except FileNotFoundError:
        print(f"Error: Could not find {file_path}. Ensure your C tool generated it.")
        return

    print("Analysis complete! Generating dashboard...")
    plot_dashboard(time_bytes, ip_counter, protocol_counter)

def plot_dashboard(time_bytes, ip_counter, protocol_counter):
    # Create a figure with 3 vertically stacked subplots
    fig, axs = plt.subplots(3, 1, figsize=(10, 15))
    fig.tight_layout(pad=6.0)

    times = sorted(time_bytes.keys())
    # Convert raw epoch timestamps to readable HH:MM:SS format
    formatted_times = [datetime.fromtimestamp(t).strftime('%H:%M:%S') for t in times]
    bytes_per_sec = [time_bytes[t] for t in times]

    axs[0].plot(formatted_times, bytes_per_sec, color='blue', marker='o', markersize=4)
    axs[0].set_title("Network Traffic Over Time", fontsize=14, fontweight='bold')
    axs[0].set_xlabel("Time (s)")
    axs[0].set_ylabel("Bytes / Second")
    axs[0].tick_params(axis='x', rotation=45)
    axs[0].grid(True, linestyle='--', alpha=0.7)

    top_ips = ip_counter.most_common(5) # Grab the top 5 most frequent IPs
    if top_ips:
        ips, counts = zip(*top_ips)
        axs[1].bar(ips, counts, color='darkorange', edgecolor='black')
        axs[1].set_title("Top 5 Active IPs (Top-Talkers)", fontsize=14, fontweight='bold')
        axs[1].set_ylabel("Total Packet Count")
        axs[1].grid(axis='y', linestyle='--', alpha=0.7)
    else:
        axs[1].text(0.5, 0.5, 'No IP packets found in capture', ha='center')

    if protocol_counter:
        labels = list(protocol_counter.keys())
        sizes = list(protocol_counter.values())
        # Highlight the largest slice slightly
        explode = [0.05 if size == max(sizes) else 0 for size in sizes] 
        
        axs[2].pie(sizes, labels=labels, autopct='%1.1f%%', startangle=140, explode=explode, shadow=True)
        axs[2].set_title("Protocol Distribution", fontsize=14, fontweight='bold')
    else:
        axs[2].text(0.5, 0.5, 'No protocol data', ha='center')

    # Render the UI
    plt.show()

if __name__ == "__main__":
    analyze_pcap("captured_traffic.pcap")