#include <arpa/inet.h>
#include <pcap.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>

/* Global variables */
static volatile sig_atomic_t stop_capture = 0;
static unsigned int packet_count = 0;
static FILE *logfile = NULL;
static pcap_dumper_t *dumper = NULL;

/* Signal handler for Ctrl+C */
void signal_handler(int signum) {
    (void)signum;
    stop_capture = 1;
}

/* Print usage information */
void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Simple network packet sniffer using libpcap\n\n");
    printf("Options:\n");
    printf("  -i <interface>    Network interface to capture from (default: any)\n");
    printf("  -o <file>         Output basename (default: capture)\n");
    printf("  -c <count>        Stop after capturing <count> packets (default: unlimited)\n");
    printf("  -s <snaplen>      Snapshot length in bytes (default: 65535)\n");
    printf("  -p                Disable promiscuous mode (default: enabled)\n");
    printf("  -f <filter>       BPF filter expression (e.g., 'tcp port 80')\n");
    printf("  -h                Show this help message\n\n");
    printf("Examples:\n");
    printf("  sudo %s                          # Capture on any interface\n", prog);
    printf("  sudo %s -i eth0 -o mycapture     # Capture on eth0\n", prog);
    printf("  sudo %s -f 'tcp port 80'         # Capture HTTP traffic only\n\n", prog);
    printf("Output files:\n");
    printf("  <basename>.pcap    - PCAP file for Wireshark\n");
    printf("  <basename>.log     - Human-readable packet log\n\n");
    printf("Press Ctrl+C to stop capture.\n");
}

/* Print packet summary */
void print_packet_summary(const struct pcap_pkthdr *header, const u_char *packet) {
    struct ethhdr *eth = (struct ethhdr *)packet;
    struct iphdr *ip;
    struct tcphdr *tcp;
    struct udphdr *udp;
    struct icmphdr *icmp;
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    const char *protocol = "OTHER";
    unsigned short src_port = 0, dst_port = 0;
    
    packet_count++;
    
    /* Check if it's an IP packet */
    if (ntohs(eth->h_proto) != ETH_P_IP) {
        fprintf(logfile, "\n[Packet #%u] Non-IP packet (EtherType: 0x%04X)\n", 
                packet_count, ntohs(eth->h_proto));
        return;
    }
    
    ip = (struct iphdr *)(packet + sizeof(struct ethhdr));
    inet_ntop(AF_INET, &ip->saddr, src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &ip->daddr, dst_ip, INET_ADDRSTRLEN);
    
    fprintf(logfile, "\n========== Packet #%u ==========\n", packet_count);
    fprintf(logfile, "Time: %ld.%06ld\n", header->ts.tv_sec, header->ts.tv_usec);
    fprintf(logfile, "Length: %u bytes (captured: %u bytes)\n", header->len, header->caplen);
    
    /* Ethernet Layer */
    fprintf(logfile, "\nEthernet: %02X:%02X:%02X:%02X:%02X:%02X -> %02X:%02X:%02X:%02X:%02X:%02X\n",
            eth->h_source[0], eth->h_source[1], eth->h_source[2],
            eth->h_source[3], eth->h_source[4], eth->h_source[5],
            eth->h_dest[0], eth->h_dest[1], eth->h_dest[2],
            eth->h_dest[3], eth->h_dest[4], eth->h_dest[5]);
    
    /* IP Layer */
    fprintf(logfile, "IP: %s -> %s (TTL: %u, Protocol: %u)\n", 
            src_ip, dst_ip, ip->ttl, ip->protocol);
    
    /* Transport Layer */
    switch (ip->protocol) {
        case IPPROTO_TCP:
            tcp = (struct tcphdr *)(packet + sizeof(struct ethhdr) + (ip->ihl * 4));
            src_port = ntohs(tcp->source);
            dst_port = ntohs(tcp->dest);
            protocol = "TCP";
            fprintf(logfile, "TCP: %u -> %u [", src_port, dst_port);
            if (tcp->syn) fprintf(logfile, "SYN ");
            if (tcp->ack) fprintf(logfile, "ACK ");
            if (tcp->fin) fprintf(logfile, "FIN ");
            if (tcp->rst) fprintf(logfile, "RST ");
            if (tcp->psh) fprintf(logfile, "PSH ");
            fprintf(logfile, "Seq: %u, Ack: %u]\n", ntohl(tcp->seq), ntohl(tcp->ack_seq));
            break;
            
        case IPPROTO_UDP:
            udp = (struct udphdr *)(packet + sizeof(struct ethhdr) + (ip->ihl * 4));
            src_port = ntohs(udp->source);
            dst_port = ntohs(udp->dest);
            protocol = "UDP";
            fprintf(logfile, "UDP: %u -> %u (Length: %u)\n", src_port, dst_port, ntohs(udp->len));
            break;
            
        case IPPROTO_ICMP:
            icmp = (struct icmphdr *)(packet + sizeof(struct ethhdr) + (ip->ihl * 4));
            protocol = "ICMP";
            fprintf(logfile, "ICMP: Type %u, Code %u\n", icmp->type, icmp->code);
            break;
            
        default:
            fprintf(logfile, "Protocol: %u\n", ip->protocol);
    }
    
    /* Console output */
    if (src_port || dst_port) {
        printf("[%u] %s: %s:%u -> %s:%u (%u bytes)\n", 
               packet_count, protocol, src_ip, src_port, dst_ip, dst_port, header->len);
    } else {
        printf("[%u] %s: %s -> %s (%u bytes)\n", 
               packet_count, protocol, src_ip, dst_ip, header->len);
    }
}

/* Packet callback */
void packet_handler(u_char *user, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)user;
    
    if (stop_capture) {
        return;
    }
    
    /* Write to pcap file */
    if (dumper) {
        pcap_dump((u_char *)dumper, header, packet);
    }
    
    /* Write to log file */
    if (logfile) {
        print_packet_summary(header, packet);
    }
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    char *output_base = "capture";
    char *filter_exp = NULL;
    char logfile_name[256];
    char pcapfile_name[256];
    char errbuf[PCAP_ERRBUF_SIZE];
    int snaplen = 65535;
    int promisc = 1;
    int max_packets = -1;
    int opt;
    
    pcap_t *handle = NULL;
    struct bpf_program fp;
    bpf_u_int32 net = 0, mask = 0;
    
    /* Parse command line arguments */
    while ((opt = getopt(argc, argv, "i:o:c:s:pf:h")) != -1) {
        switch (opt) {
            case 'i':
                interface = optarg;
                break;
            case 'o':
                output_base = optarg;
                break;
            case 'c':
                max_packets = atoi(optarg);
                break;
            case 's':
                snaplen = atoi(optarg);
                if (snaplen <= 0 || snaplen > 65535) {
                    fprintf(stderr, "Error: Invalid snaplen (must be 1-65535)\n");
                    return 1;
                }
                break;
            case 'p':
                promisc = 0;
                break;
            case 'f':
                filter_exp = optarg;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }
    
    /* Setup signal handler */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    /* Create output filenames */
    snprintf(logfile_name, sizeof(logfile_name), "%s.log", output_base);
    snprintf(pcapfile_name, sizeof(pcapfile_name), "%s.pcap", output_base);
    
    /* Open log file */
    logfile = fopen(logfile_name, "w");
    if (!logfile) {
        perror("Failed to open log file");
        return 1;
    }
    
    printf("\n=== Simple Network Sniffer ===\n");
    printf("Interface: %s\n", interface ? interface : "any");
    printf("Promiscuous: %s\n", promisc ? "enabled" : "disabled");
    printf("Snapshot length: %d bytes\n", snaplen);
    if (filter_exp) {
        printf("Filter: %s\n", filter_exp);
    }
    if (max_packets > 0) {
        printf("Max packets: %d\n", max_packets);
    }
    printf("Output: %s, %s\n", pcapfile_name, logfile_name);
    printf("\nStarting capture... Press Ctrl+C to stop.\n\n");
    
    /* Open capture device */
    if (interface) {
        handle = pcap_open_live(interface, snaplen, promisc, 1000, errbuf);
        if (!handle) {
            fprintf(stderr, "Error opening device %s: %s\n", interface, errbuf);
            fprintf(stderr, "Try running with sudo or check interface name.\n");
            fclose(logfile);
            return 1;
        }
        
        /* Get network address and mask */
        if (pcap_lookupnet(interface, &net, &mask, errbuf) == -1) {
            fprintf(stderr, "Warning: Can't get netmask for device %s\n", interface);
            net = 0;
            mask = 0;
        }
    } else {
        /* Try to find a suitable device */
        pcap_if_t *alldevs, *device;
        if (pcap_findalldevs(&alldevs, errbuf) == -1) {
            fprintf(stderr, "Error finding devices: %s\n", errbuf);
            fclose(logfile);
            return 1;
        }
        
        if (alldevs == NULL) {
            fprintf(stderr, "No devices found. Try running with sudo.\n");
            fclose(logfile);
            return 1;
        }
        
        /* Use first available device */
        device = alldevs;
        interface = device->name;
        printf("Using device: %s\n", interface);
        
        handle = pcap_open_live(interface, snaplen, promisc, 1000, errbuf);
        pcap_freealldevs(alldevs);
        
        if (!handle) {
            fprintf(stderr, "Error opening device: %s\n", errbuf);
            fclose(logfile);
            return 1;
        }
    }
    
    /* Apply filter if specified */
    if (filter_exp) {
        if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
            fprintf(stderr, "Error compiling filter: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            fclose(logfile);
            return 1;
        }
        
        if (pcap_setfilter(handle, &fp) == -1) {
            fprintf(stderr, "Error setting filter: %s\n", pcap_geterr(handle));
            pcap_freecode(&fp);
            pcap_close(handle);
            fclose(logfile);
            return 1;
        }
        
        pcap_freecode(&fp);
    }
    
    /* Open pcap dump file */
    dumper = pcap_dump_open(handle, pcapfile_name);
    if (!dumper) {
        fprintf(stderr, "Error opening dump file: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        fclose(logfile);
        return 1;
    }
    
    /* Start capture */
    fprintf(logfile, "=== Packet Capture Started ===\n");
    fprintf(logfile, "Interface: %s\n", interface);
    fprintf(logfile, "Time: %s\n", ctime(&(time_t){time(NULL)}));
    
    /* Capture loop */
    pcap_loop(handle, max_packets, packet_handler, NULL);
    
    /* Cleanup */
    printf("\n\nCapture stopped. Total packets captured: %u\n", packet_count);
    fprintf(logfile, "\n=== Capture Stopped ===\n");
    fprintf(logfile, "Total packets: %u\n", packet_count);
    
    if (dumper) {
        pcap_dump_close(dumper);
    }
    if (handle) {
        pcap_close(handle);
    }
    if (logfile) {
        fclose(logfile);
    }
    
    printf("Files saved:\n");
    printf("  - %s (Wireshark format)\n", pcapfile_name);
    printf("  - %s (readable log)\n", logfile_name);
    
    return 0;
}
