/*
 * Experiment 18 : Program to analyze packet formats captured through Wireshark
 *                 1. Ethernet  2. IP  3. TCP  4. UDP
 *
 * The program reads a capture file saved from Wireshark in  .pcap  format
 * (File -> Save As -> "Wireshark/tcpdump/... - pcap") and decodes every header field.
 *
 * Compile : g++ PacketAnalyzer.cpp -o PacketAnalyzer
 * Run     : PacketAnalyzer capture.pcap          (decodes first 20 packets)
 *           PacketAnalyzer capture.pcap 50       (decodes first 50 packets)
 */
#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>
using namespace std;

typedef unsigned char byte_t;

int nEth = 0, nArp = 0, nIpv4 = 0, nIpv6 = 0, nTcp = 0, nUdp = 0, nIcmp = 0, nOther = 0;
vector<byte_t> pkt;                        // current packet bytes

void need(size_t end) { if (end > pkt.size()) throw out_of_range("truncated"); }
unsigned u8(size_t i)  { need(i + 1); return pkt[i]; }
unsigned u16(size_t i) { need(i + 2); return (pkt[i] << 8) | pkt[i + 1]; }
unsigned long u32(size_t i) { return ((unsigned long) u16(i) << 16) | u16(i + 2); }

string mac(size_t i) {
    need(i + 6);
    char b[32];
    snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x", pkt[i], pkt[i+1], pkt[i+2], pkt[i+3], pkt[i+4], pkt[i+5]);
    return b;
}
string ip4(size_t i) {
    need(i + 4);
    char b[32];
    snprintf(b, sizeof(b), "%u.%u.%u.%u", pkt[i], pkt[i+1], pkt[i+2], pkt[i+3]);
    return b;
}
string ip6(size_t i) {
    string s;
    char b[8];
    for (int k = 0; k < 16; k += 2) { snprintf(b, sizeof(b), "%x", u16(i + k)); if (k) s += ':'; s += b; }
    return s;
}

const char* etherTypeName(unsigned t) {
    switch (t) {
        case 0x0800: return "IPv4";
        case 0x0806: return "ARP";
        case 0x86DD: return "IPv6";
        case 0x8100: return "802.1Q VLAN";
        default: return "Other";
    }
}
const char* protoName(unsigned p) {
    switch (p) {
        case 1: return "ICMP";   case 2: return "IGMP";  case 6: return "TCP";
        case 17: return "UDP";   case 58: return "ICMPv6"; case 89: return "OSPF";
        default: return "Other";
    }
}
string port(unsigned p) {
    const char* n = NULL;
    switch (p) {
        case 20: case 21: n = "FTP"; break;   case 22: n = "SSH"; break;
        case 23: n = "Telnet"; break;          case 25: n = "SMTP"; break;
        case 53: n = "DNS"; break;             case 67: case 68: n = "DHCP"; break;
        case 80: n = "HTTP"; break;            case 123: n = "NTP"; break;
        case 137: case 138: case 139: n = "NetBIOS"; break;
        case 443: n = "HTTPS"; break;          case 520: n = "RIP"; break;
        case 1900: n = "SSDP"; break;          case 5353: n = "mDNS"; break;
    }
    return n ? to_string(p) + " (" + n + ")" : to_string(p);
}

void transport(size_t o, unsigned proto, size_t end) {
    if (proto == 6) {
        nTcp++;
        unsigned hl = (u8(o + 12) >> 4) * 4;
        unsigned f = u8(o + 13);
        const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
        string fl;
        for (int i = 7; i >= 0; i--) if (f & (1 << i)) { fl += names[i]; fl += ' '; }
        printf("  ---- TCP HEADER (%u bytes) ----\n", hl);
        printf("  Source port     : %s\n", port(u16(o)).c_str());
        printf("  Dest port       : %s\n", port(u16(o + 2)).c_str());
        printf("  Sequence number : %lu\n", u32(o + 4));
        printf("  Ack number      : %lu\n", u32(o + 8));
        printf("  Header length   : %u bytes\n", hl);
        printf("  Flags           : 0x%02x [ %s]\n", f, fl.c_str());
        printf("  Window size     : %u\n", u16(o + 14));
        printf("  Checksum        : 0x%04x\n", u16(o + 16));
        printf("  Urgent pointer  : %u\n", u16(o + 18));
        printf("  Payload (data)  : %ld bytes\n", (long) end - (long) (o + hl) > 0 ? (long) end - (long) (o + hl) : 0L);
    } else if (proto == 17) {
        nUdp++;
        printf("  ---- UDP HEADER (8 bytes) ----\n");
        printf("  Source port     : %s\n", port(u16(o)).c_str());
        printf("  Dest port       : %s\n", port(u16(o + 2)).c_str());
        printf("  Length          : %u bytes (header + data)\n", u16(o + 4));
        printf("  Checksum        : 0x%04x\n", u16(o + 6));
        printf("  Payload (data)  : %d bytes\n", (int) u16(o + 4) - 8);
    } else if (proto == 1 || proto == 58) {
        nIcmp++;
        unsigned t = u8(o);
        printf("  ---- ICMP ----  Type %u, Code %u%s\n", t, u8(o + 1),
               t == 8 ? " (Echo request)" : t == 0 ? " (Echo reply)" : "");
    } else {
        nOther++;
    }
}

void ipv4(size_t o) {
    nIpv4++;
    unsigned ver = u8(o) >> 4, ihl = (u8(o) & 0x0F) * 4;
    unsigned flags = u16(o + 6), proto = u8(o + 9), total = u16(o + 2);
    printf("  ---- IPv4 HEADER (%u bytes) ----\n", ihl);
    printf("  Version         : %u\n", ver);
    printf("  Header length   : %u bytes (IHL=%u)\n", ihl, ihl / 4);
    printf("  DSCP / ECN      : %u / %u\n", u8(o + 1) >> 2, u8(o + 1) & 3);
    printf("  Total length    : %u bytes\n", total);
    printf("  Identification  : 0x%04x (%u)\n", u16(o + 4), u16(o + 4));
    printf("  Flags           : DF=%u MF=%u\n", (flags >> 14) & 1, (flags >> 13) & 1);
    printf("  Fragment offset : %u\n", flags & 0x1FFF);
    printf("  TTL             : %u\n", u8(o + 8));
    printf("  Protocol        : %u (%s)\n", proto, protoName(proto));
    printf("  Header checksum : 0x%04x\n", u16(o + 10));
    printf("  Source IP       : %s\n", ip4(o + 12).c_str());
    printf("  Destination IP  : %s\n", ip4(o + 16).c_str());
    size_t end = o + total < pkt.size() ? o + total : pkt.size();
    transport(o + ihl, proto, end);
}

void ipv6(size_t o) {
    nIpv6++;
    unsigned long first = u32(o);
    unsigned next = u8(o + 6), plen = u16(o + 4);
    printf("  ---- IPv6 HEADER (40 bytes) ----\n");
    printf("  Version         : %lu\n", first >> 28);
    printf("  Traffic class   : %lu\n", (first >> 20) & 0xFF);
    printf("  Flow label      : %lu\n", first & 0xFFFFF);
    printf("  Payload length  : %u\n", plen);
    printf("  Next header     : %u (%s)\n", next, protoName(next));
    printf("  Hop limit       : %u\n", u8(o + 7));
    printf("  Source IP       : %s\n", ip6(o + 8).c_str());
    printf("  Destination IP  : %s\n", ip6(o + 24).c_str());
    size_t end = o + 40 + plen < pkt.size() ? o + 40 + plen : pkt.size();
    transport(o + 40, next, end);
}

void arp(size_t o) {
    nArp++;
    unsigned op = u16(o + 6);
    printf("  ---- ARP ----\n");
    printf("  Opcode          : %u%s\n", op, op == 1 ? " (Request)" : op == 2 ? " (Reply)" : "");
    printf("  Sender MAC / IP : %s / %s\n", mac(o + 8).c_str(), ip4(o + 14).c_str());
    printf("  Target MAC / IP : %s / %s\n", mac(o + 18).c_str(), ip4(o + 24).c_str());
}

void network(size_t off, unsigned type) {
    if (type == 0x0800) ipv4(off);
    else if (type == 0x86DD) ipv6(off);
    else if (type == 0x0806) arp(off);
    else { nOther++; printf("  (payload not decoded)\n"); }
}

void ethernet() {
    nEth++;
    printf("  ---- ETHERNET II HEADER (14 bytes) ----\n");
    printf("  Destination MAC : %s\n", mac(0).c_str());
    printf("  Source MAC      : %s\n", mac(6).c_str());
    unsigned type = u16(12);
    size_t off = 14;
    if (type == 0x8100) {
        printf("  802.1Q VLAN tag : VLAN ID %u\n", u16(14) & 0x0FFF);
        type = u16(16);
        off = 18;
    }
    printf("  EtherType       : 0x%04x (%s)\n", type, etherTypeName(type));
    network(off, type);
}

/* read 32-bit / 16-bit value from the pcap headers in the file's byte order */
unsigned long rd32(const byte_t* p, bool little) {
    return little ? (p[0] | (p[1] << 8) | (p[2] << 16) | ((unsigned long) p[3] << 24))
                  : (((unsigned long) p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]);
}
unsigned rd16(const byte_t* p, bool little) { return little ? (p[0] | (p[1] << 8)) : ((p[0] << 8) | p[1]); }

int main(int argc, char** argv) {
    if (argc < 2) { printf("Usage: PacketAnalyzer <capture.pcap> [maxPackets]\n"); return 0; }
    int maxPk = argc > 2 ? atoi(argv[2]) : 20;
    ifstream in(argv[1], ios::binary);
    if (!in) { printf("Cannot open %s\n", argv[1]); return 1; }

    byte_t gh[24];
    if (!in.read((char*) gh, 24)) { printf("File too small.\n"); return 1; }
    unsigned long magicBE = rd32(gh, false);
    bool little;
    if (magicBE == 0xa1b2c3d4UL || magicBE == 0xa1b23c4dUL) little = false;
    else if (magicBE == 0xd4c3b2a1UL || magicBE == 0x4d3cb2a1UL) little = true;
    else if (magicBE == 0x0a0d0d0aUL) {
        printf("This file is in PCAPNG format.\n");
        printf("In Wireshark use File -> Save As -> type 'Wireshark/tcpdump/... - pcap' and try again.\n");
        return 1;
    } else { printf("Not a pcap file.\n"); return 1; }
    unsigned long linkType = rd32(gh + 20, little);
    printf("PCAP file : %s\n", argv[1]);
    printf("Version   : %u.%u   Link type : %lu%s\n", rd16(gh + 4, little), rd16(gh + 6, little), linkType,
           linkType == 1 ? " (Ethernet)" : linkType == 0 ? " (Loopback/NULL)" : linkType == 101 ? " (Raw IP)" : "");

    byte_t rh[16];
    int count = 0, decoded = 0;
    while (in.read((char*) rh, 16)) {
        unsigned long sec = rd32(rh, little), frac = rd32(rh + 4, little);
        unsigned long incl = rd32(rh + 8, little), orig = rd32(rh + 12, little);
        pkt.assign(incl, 0);
        if (incl > 0 && !in.read((char*) &pkt[0], incl)) break;
        count++;
        if (decoded >= maxPk) continue;
        decoded++;
        time_t t = (time_t) sec;
        char ts[64];
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&t));
        printf("\n==================== PACKET %d ====================\n", count);
        printf("  Timestamp : %s (+%lu)   Captured %lu / on wire %lu bytes\n", ts, frac, incl, orig);
        try {
            if (linkType == 1) ethernet();
            else if (linkType == 0) {                       // Npcap loopback: 4-byte family
                unsigned long fam = rd32(&pkt.at(0), true);
                printf("  Loopback header : family %lu\n", fam);
                network(4, fam == 2 ? 0x0800 : 0x86DD);
            } else if (linkType == 101 || linkType == 12) {
                network(0, (u8(0) >> 4) == 4 ? 0x0800 : 0x86DD);
            } else printf("  Link type %lu not supported.\n", linkType);
        } catch (exception&) {
            printf("  (packet truncated - remaining fields not available)\n");
        }
    }
    printf("\n==================== SUMMARY ====================\n");
    printf("Total packets in file : %d   (decoded: %d)\n", count, decoded);
    printf("Ethernet frames : %d   ARP : %d\n", nEth, nArp);
    printf("IPv4 : %d   IPv6 : %d\n", nIpv4, nIpv6);
    printf("TCP  : %d   UDP : %d   ICMP : %d   Other : %d\n", nTcp, nUdp, nIcmp, nOther);
    return 0;
}
