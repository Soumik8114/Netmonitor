#include "Include/pcap.h"
#include <stdio.h>
#include <stdlib.h>

// Callback function for every captured packet
void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    pcap_dumper_t *dumper = (pcap_dumper_t *)user_data;
    pcap_dump((u_char *)dumper, pkthdr, packet);
    pcap_dump_flush(dumper);
    printf("[+] Packet Captured | Length: %d bytes\n", pkthdr->len);
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t *alldevs, *device;
    int i = 0, inum;
    
    // Retrieve the list of available network devices on the machine
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        return 1;
    }
    
    for (device = alldevs; device != NULL; device = device->next) {
        printf("%d. %s\n", ++i, device->name);
        if (device->description) {
            printf("   Description: %s\n", device->description);
        } else {
            printf("   (No description available)\n");
        }
    }

    if (i == 0) {
        printf("\nNo interfaces found! Make sure Npcap is installed.\n");
        return -1;
    }

    // Ask the user to select an interface
    printf("\nEnter the interface number (1-%d): ", i);
    scanf_s("%d", &inum);

    if (inum < 1 || inum > i) {
        printf("\nInterface number out of range.\n");
        pcap_freealldevs(alldevs);
        return -1;
    }

    // Jump to the selected interface
    device = alldevs;
    for (i = 0; i < inum - 1; i++) {
        device = device->next;
    }

    printf("\nOpening interface: %s\n", device->description ? device->description : device->name);
    
    printf("Opening interface: %s\n", device->name);
    
    // Open the device for live capture in promiscuous mode (timeout: 1000ms)
    pcap_t *handle = pcap_open_live(device->name, 65536, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open device: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }
    
    // Open a pcap dumper to write packets directly to a file
    pcap_dumper_t *dumper = pcap_dump_open(handle, "captured_traffic.pcap");
    if (dumper == NULL) {
        fprintf(stderr, "Error opening output pcap file.\n");
        pcap_close(handle);
        pcap_freealldevs(alldevs);
        return 1;
    }
    
    // Optional: Set a BPF filter so you only capture IP traffic (or extend to TCP/UDP/ICMP/HTTP later)
    struct bpf_program fp;
    char filter_exp[] = "ip or icmp or udp or tcp";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Warning: Could not compile filter expression: %s\n", pcap_geterr(handle));
    } 
    else {
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Warning: Could not set filter.\n");
        }
    }
    
    printf("\nListening for network traffic... Press Ctrl+C to stop.\n\n");
    
    // Capture packets indefinitely (loop count 0 means infinite until error/break)
    pcap_loop(handle, 0, packet_handler, (u_char *)dumper);
    
    // Cleanup resources (Execution reaches here if pcap_loop breaks)
    pcap_dump_close(dumper);
    pcap_close(handle);
    pcap_freealldevs(alldevs);
    
    return 0;
}