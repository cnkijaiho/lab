/*
 * Experiment 14 : UDP Socket - File transfer (Script, Text, Audio, Video) - RECEIVER
 * UDP port 5015. Start this FIRST.
 *
 * Compile : g++ UdpFileReceiver.cpp -o UdpFileReceiver -lws2_32
 * Run     : UdpFileReceiver
 *
 * UDP itself is unreliable, so a small stop-and-wait scheme is added on top:
 * every packet carries a sequence number and is ACKed by the receiver.
 *
 * Packet formats (numbers in network byte order):
 *   START : [1][u16 nameLen][name][u32 sizeHigh][u32 sizeLow][u32 chunks]  -> ACK 0xFFFFFFFF
 *   DATA  : [2][u32 seq][u32 len][len bytes]                               -> ACK seq
 *   END   : [3][u32 crc32]                                                 -> ACK 0xFFFFFFFE
 *   ACK   : [4][u32 seq]
 */
#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <iostream>
#include <fstream>
/* ---------------- Socket set-up: Winsock on Windows, BSD sockets elsewhere ---------------- */
#ifdef _WIN32
  #ifndef NOMINMAX
    #define NOMINMAX                    /* keep std::min / std::max usable */
  #endif
  #if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0601
    #undef _WIN32_WINNT
    #define _WIN32_WINNT 0x0601          /* Windows 7 or newer */
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #pragma comment(lib, "ws2_32.lib")     /* Visual Studio links ws2_32 automatically */
  #ifndef SIO_UDP_CONNRESET
    #define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
  #endif
  #define CLOSESOCK closesocket
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <unistd.h>
  #include <sys/time.h>
  typedef int SOCKET;
  #define INVALID_SOCKET (-1)
  #define CLOSESOCK close
#endif
#include <chrono>
#include <algorithm>
#include <cctype>

static inline void netInit() {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { std::printf("WSAStartup failed\n"); std::exit(1); }
#endif
}
static inline void netCleanup() {
#ifdef _WIN32
    WSACleanup();
#endif
}
static inline void sleepMs(int ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    usleep(ms * 1000);
#endif
}
static inline long long nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
static inline void setRecvTimeout(SOCKET s, int ms) {
#ifdef _WIN32
    DWORD t = (DWORD) ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*) &t, sizeof(t));
#else
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*) &tv, sizeof(tv));
#endif
}
/* host name or dotted IP -> sockaddr_in */
static inline bool resolveIPv4(const std::string& host, int port, sockaddr_in& out) {
    addrinfo hints, *res = NULL;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    if (getaddrinfo(host.c_str(), NULL, &hints, &res) != 0 || res == NULL) return false;
    out = *(sockaddr_in*) res->ai_addr;
    out.sin_port = htons((unsigned short) port);
    freeaddrinfo(res);
    return true;
}
static inline std::string ipOf(const sockaddr_in& a) {
    char buf[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, (void*) &a.sin_addr, buf, sizeof(buf));
    return buf;
}
/* socket() + bind() + listen() */
static inline SOCKET tcpListen(int port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { std::printf("socket() failed\n"); std::exit(1); }
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*) &yes, sizeof(yes));
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((unsigned short) port);
    if (bind(s, (sockaddr*) &a, sizeof(a)) != 0) {
        std::printf("bind() failed on port %d - is another copy already running?\n", port); std::exit(1);
    }
    listen(s, 5);
    return s;
}
/* accept() - also returns the client's address */
static inline SOCKET tcpAccept(SOCKET server, sockaddr_in& client) {
    socklen_t len = sizeof(client);
    return accept(server, (sockaddr*) &client, &len);
}
/* socket() + connect() */
static inline SOCKET tcpConnect(const std::string& ip, int port) {
    sockaddr_in a;
    if (!resolveIPv4(ip, port, a)) { std::printf("Cannot resolve %s\n", ip.c_str()); std::exit(1); }
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, (sockaddr*) &a, sizeof(a)) != 0) {
        std::printf("connect() to %s:%d failed - is the server running? firewall?\n", ip.c_str(), port);
        std::exit(1);
    }
    return s;
}
/* UDP socket bound to port (0 = any free port) */
static inline SOCKET udpBind(int port) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a;
    std::memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((unsigned short) port);
    if (bind(s, (sockaddr*) &a, sizeof(a)) != 0) {
        std::printf("bind() failed on UDP port %d - is another copy already running?\n", port); std::exit(1);
    }
#ifdef _WIN32
    BOOL off = FALSE; DWORD ret = 0;   /* stop Windows reporting ICMP "port unreachable" as recv errors */
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0, &ret, NULL, NULL);
#endif
    return s;
}
static inline void udpSendStr(SOCKET s, const std::string& msg, const sockaddr_in& to) {
    sendto(s, msg.data(), (int) msg.size(), 0, (const sockaddr*) &to, sizeof(to));
}
/* returns false on timeout / error */
static inline bool udpRecvStr(SOCKET s, std::string& msg, sockaddr_in& from) {
    char buf[65536];
    socklen_t len = sizeof(from);
    int n = recvfrom(s, buf, sizeof(buf), 0, (sockaddr*) &from, &len);
    if (n < 0) return false;
    msg.assign(buf, (size_t) n);
    return true;
}
static inline bool sendAll(SOCKET s, const char* data, size_t n) {
    while (n > 0) {
        int k = send(s, data, (int) n, 0);
        if (k <= 0) return false;
        data += k; n -= (size_t) k;
    }
    return true;
}
static inline bool sendLine(SOCKET s, const std::string& line) {
    std::string t = line + "\n";
    return sendAll(s, t.c_str(), t.size());
}
static inline bool recvLine(SOCKET s, std::string& line) {
    line.clear();
    char c;
    while (true) {
        int k = recv(s, &c, 1, 0);
        if (k <= 0) return !line.empty();
        if (c == '\n') break;
        if (c != '\r') line += c;
    }
    return true;
}
static inline bool recvAll(SOCKET s, char* buf, size_t n) {
    while (n > 0) {
        int k = recv(s, buf, (int) n, 0);
        if (k <= 0) return false;
        buf += k; n -= (size_t) k;
    }
    return true;
}
static inline std::string askIP(int argc, char** argv, const char* who) {
    if (argc > 1) return argv[1];
    std::printf("Enter %s IP (press Enter for 127.0.0.1): ", who);
    std::fflush(stdout);
    std::string ip;
    std::getline(std::cin, ip);
    size_t a = ip.find_first_not_of(" \t"), b = ip.find_last_not_of(" \t\r");
    ip = (a == std::string::npos) ? "" : ip.substr(a, b - a + 1);
    return ip.empty() ? "127.0.0.1" : ip;
}
/* ------------------------------------------------------------------------------------------ */
#ifdef _WIN32
  #include <direct.h>
  #define MKDIR(d) _mkdir(d)
#else
  #include <sys/stat.h>
  #define MKDIR(d) mkdir(d, 0755)
#endif
using namespace std;

const int PORT = 5015;
const unsigned int ACK_START = 0xFFFFFFFFu, ACK_END = 0xFFFFFFFEu;

unsigned int crcTable[256];
void crcInit() {
    for (unsigned int i = 0; i < 256; i++) {
        unsigned int c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : (c >> 1);
        crcTable[i] = c;
    }
}
unsigned int crcUpdate(unsigned int crc, const char* buf, size_t n) {
    for (size_t i = 0; i < n; i++) crc = crcTable[(crc ^ (unsigned char) buf[i]) & 0xFF] ^ (crc >> 8);
    return crc;
}

unsigned int getU32(const string& p, size_t off) {
    unsigned int v;
    memcpy(&v, p.data() + off, 4);
    return ntohl(v);
}

void sendAck(SOCKET sock, const sockaddr_in& to, unsigned int seq) {
    string a(5, '\0');
    a[0] = 4;
    unsigned int n = htonl(seq);
    memcpy(&a[1], &n, 4);
    udpSendStr(sock, a, to);
}

int main() {
    netInit();
    crcInit();
    MKDIR("udp_received");
    SOCKET sock = udpBind(PORT);
    cout << "UDP File Receiver listening on UDP port " << PORT << endl;
    cout << "Saving to folder : udp_received" << endl;

    bool active = false;
    string name;
    long long size = 0, received = 0, t0 = 0;
    unsigned int chunks = 0, expected = 0, crc = 0;
    ofstream out;

    while (true) {
        string p;
        sockaddr_in from;
        if (!udpRecvStr(sock, p, from) || p.empty()) continue;
        int type = p[0];

        if (type == 1 && p.size() >= 3) {                        // START
            unsigned short nl;
            memcpy(&nl, p.data() + 1, 2);
            nl = ntohs(nl);
            string n = p.substr(3, nl);
            size_t slash = n.find_last_of("/\\");
            if (slash != string::npos) n = n.substr(slash + 1);
            long long sz = ((long long) getU32(p, 3 + nl) << 32) | getU32(p, 7 + nl);
            unsigned int ch = getU32(p, 11 + nl);
            if (!active) {
                name = n; size = sz; chunks = ch; expected = 0; received = 0;
                out.open(("udp_received/" + name).c_str(), ios::binary | ios::trunc);
                crc = 0xFFFFFFFFu;
                active = true;
                t0 = nowMs();
                cout << "\nReceiving \"" << name << "\" from " << ipOf(from) << " : "
                     << size << " bytes in " << chunks << " datagrams" << endl;
            }
            sendAck(sock, from, ACK_START);
        } else if (type == 2 && active && p.size() >= 9) {      // DATA
            unsigned int seq = getU32(p, 1);
            unsigned int len = getU32(p, 5);
            if (seq == expected && p.size() >= 9 + len) {
                out.write(p.data() + 9, len);
                crc = crcUpdate(crc, p.data() + 9, len);
                received += len;
                expected++;
                if (chunks >= 10 && expected % (chunks / 10) == 0)
                    cout << "  " << (expected * 100ULL / chunks) << "% (" << expected << "/" << chunks << " datagrams)" << endl;
            }
            sendAck(sock, from, seq);                            // ACK new or duplicate
        } else if (type == 3 && p.size() >= 5) {                // END
            if (active) {
                unsigned int senderCrc = getU32(p, 1);
                out.close();
                active = false;
                unsigned int myCrc = crc ^ 0xFFFFFFFFu;
                printf("Done: %lld bytes in %lld ms\n", received, nowMs() - t0);
                printf("Sender CRC-32   : %08x\n", senderCrc);
                printf("Receiver CRC-32 : %08x\n", myCrc);
                cout << (senderCrc == myCrc ? "File \"" + name + "\" received CORRECTLY."
                                            : "File \"" + name + "\" CORRUPTED!") << endl;
            }
            sendAck(sock, from, ACK_END);
        }
    }
}
