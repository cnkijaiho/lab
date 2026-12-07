/*
 * Experiment 14 : UDP Socket - File transfer (Script, Text, Audio, Video) - SENDER
 * Start AFTER UdpFileReceiver.
 *
 * Compile : g++ UdpFileSender.cpp -o UdpFileSender -lws2_32
 * Run     : UdpFileSender                (asks for IP, then file paths one by one)
 *           UdpFileSender 192.168.1.5
 *
 * Send one file of each kind, e.g.  script.bat / notes.txt / song.mp3 / clip.mp4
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
using namespace std;

const int PORT = 5015;
const int CHUNK = 1400;          // stays below Ethernet MTU -> no IP fragmentation
const int TIMEOUT_MS = 500;
const int MAX_RETRIES = 20;
const unsigned int ACK_START = 0xFFFFFFFFu, ACK_END = 0xFFFFFFFEu;

SOCKET sock;
sockaddr_in to;
int retransmissions = 0;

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

void putU32(string& p, unsigned int v) { v = htonl(v); p.append((const char*) &v, 4); }

bool endsWith(const string& s, const string& e) {
    return s.size() >= e.size() && s.compare(s.size() - e.size(), e.size(), e) == 0;
}

string category(string n) {
    for (char& c : n) c = (char) tolower((unsigned char) c);
    const char* script[] = {".bat", ".cmd", ".ps1", ".sh", ".py", ".js", ".java", ".c", ".cpp", ".html"};
    const char* text[]   = {".txt", ".csv", ".log", ".md", ".json", ".xml"};
    const char* audio[]  = {".mp3", ".wav", ".aac", ".m4a", ".ogg", ".flac", ".wma"};
    const char* video[]  = {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".3gp"};
    for (const char* e : script) if (endsWith(n, e)) return "SCRIPT";
    for (const char* e : text)   if (endsWith(n, e)) return "TEXT";
    for (const char* e : audio)  if (endsWith(n, e)) return "AUDIO";
    for (const char* e : video)  if (endsWith(n, e)) return "VIDEO";
    return "OTHER";
}

/* send packet and wait for ACK with the expected number (stop-and-wait) */
bool sendReliable(const string& pkt, unsigned int expectAck) {
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
        if (attempt > 0) retransmissions++;
        udpSendStr(sock, pkt, to);
        long long deadline = nowMs() + TIMEOUT_MS;
        while (true) {
            long long left = deadline - nowMs();
            if (left <= 0) break;
            setRecvTimeout(sock, (int) left);
            string a;
            sockaddr_in from;
            if (!udpRecvStr(sock, a, from)) break;               // timeout
            if (a.size() >= 5 && a[0] == 4) {
                unsigned int v;
                memcpy(&v, a.data() + 1, 4);
                if (ntohl(v) == expectAck) return true;          // got the right ACK
            }
        }
    }
    return false;
}

bool sendFile(const string& path) {
    ifstream in(path.c_str(), ios::binary);
    if (!in) { cout << "File not found: " << path << endl; return false; }
    in.seekg(0, ios::end);
    long long size = (long long) in.tellg();
    in.seekg(0, ios::beg);
    size_t slash = path.find_last_of("/\\");
    string name = (slash == string::npos) ? path : path.substr(slash + 1);
    unsigned int chunks = (unsigned int) ((size + CHUNK - 1) / CHUNK);

    cout << "Sending [" << category(name) << "] \"" << name << "\" : " << size << " bytes, "
         << chunks << " datagrams of up to " << CHUNK << " bytes" << endl;
    retransmissions = 0;
    long long t0 = nowMs();

    string p(1, (char) 1);                                        // START
    unsigned short nl = htons((unsigned short) name.size());
    p.append((const char*) &nl, 2);
    p += name;
    putU32(p, (unsigned int) (size >> 32));
    putU32(p, (unsigned int) (size & 0xFFFFFFFF));
    putU32(p, chunks);
    if (!sendReliable(p, ACK_START)) { cout << "ERROR: no ACK from receiver. Is it running?" << endl; return false; }

    unsigned int crc = 0xFFFFFFFFu;
    char chunk[CHUNK];
    for (unsigned int seq = 0; seq < chunks; seq++) {             // DATA
        in.read(chunk, CHUNK);
        unsigned int n = (unsigned int) in.gcount();
        crc = crcUpdate(crc, chunk, n);
        string d(1, (char) 2);
        putU32(d, seq);
        putU32(d, n);
        d.append(chunk, n);
        if (!sendReliable(d, seq)) { cout << "ERROR: receiver stopped answering." << endl; return false; }
        if (chunks >= 10 && (seq + 1) % (chunks / 10) == 0)
            cout << "  " << ((seq + 1) * 100ULL / chunks) << "% sent" << endl;
    }

    unsigned int finalCrc = crc ^ 0xFFFFFFFFu;                     // END
    string e(1, (char) 3);
    putU32(e, finalCrc);
    if (!sendReliable(e, ACK_END)) { cout << "ERROR: END not acknowledged." << endl; return false; }
    printf("Finished in %lld ms, retransmissions = %d, CRC-32 = %08x\n", nowMs() - t0, retransmissions, finalCrc);
    return true;
}

int main(int argc, char** argv) {
    netInit();
    crcInit();
    string ip = askIP(argc, argv, "receiver");
    if (!resolveIPv4(ip, PORT, to)) { cout << "Bad IP\n"; return 1; }
    sock = udpBind(0);

    while (true) {
        cout << "\nEnter file path to send (script/text/audio/video) or 'exit': ";
        string path;
        if (!getline(cin, path)) break;
        string clean;
        for (char c : path) if (c != '"' && c != '\r') clean += c;
        if (clean == "exit" || clean == "EXIT") break;
        if (clean.empty()) continue;
        sendFile(clean);
    }
    CLOSESOCK(sock);
    netCleanup();
    cout << "Sender closed." << endl;
    return 0;
}
