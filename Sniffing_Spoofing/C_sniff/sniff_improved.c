#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <ctype.h>
#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;


    if (ntohs(eth->ether_type) == 0x0800) { // 0x0800 is IP type
        struct ipheader * ip = (struct ipheader *)(packet + sizeof(struct ethheader));

        // TCP 프로토콜만 캡처
        if (ip->iph_protocol == IPPROTO_TCP) {
            
            // 가변 IP 헤더 길이 계산
            int ip_header_len = ip->iph_ihl * 4;
            struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);

            printf("\n=================================================\n");

            // 1. Ethernet Header
            printf("Ethernet Header:\n");
            printf("   Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
                   eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
            printf("   Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
                   eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

            // 2. IP Header
            printf("IP Header:\n");
            printf("   Src IP: %s\n", inet_ntoa(ip->iph_sourceip));
            printf("   Dst IP: %s\n", inet_ntoa(ip->iph_destip));

            // 3. TCP Header
            printf("TCP Header:\n");
            printf("   Src Port: %d\n", ntohs(tcp->tcp_sport));
            printf("   Dst Port: %d\n", ntohs(tcp->tcp_dport));

            // 4. HTTP Message (Payload)
            // TH_OFF 매크로를 통해 TCP 헤더 길이 계산 및 Payload 위치 도출
            int tcp_header_len = TH_OFF(tcp) * 4;
            int total_headers_size = sizeof(struct ethheader) + ip_header_len + tcp_header_len;
            int payload_len = header->caplen - total_headers_size;
            const u_char *payload = packet + total_headers_size;

            printf("HTTP Message (Payload):\n");
            if (payload_len > 0) {
                for (int i = 0; i < payload_len; i++) {
                    if (isprint(payload[i]) || payload[i] == '\n' || payload[i] == '\r') {
                        printf("%c", payload[i]);
                    } else {
                        printf(".");
                    }
                }
                printf("\n");
            } else {
                printf("   (No data)\n");
            }
            printf("=================================================\n");
        }
    }
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    
    // HTTP 트래픽 스니핑을 위해 tcp 80 포트 필터링
    char filter_exp[] = "tcp port 80"; 
    bpf_u_int32 net;

    // Step 1: 네트워크 인터페이스 지정(ens33)
    handle = pcap_open_live("ens33", BUFSIZ, 1, 1000, errbuf);

    // Step 2: Compile filter_exp into BPF psuedo-code
    pcap_compile(handle, &fp, filter_exp, 0, net);
    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }
    
    // Step 3: Capture packets
    pcap_loop(handle, -1, got_packet, NULL); //Close the handle
    pcap_close(handle);
    return 0;
}
