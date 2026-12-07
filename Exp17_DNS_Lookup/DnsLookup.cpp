/*
 * Experiment 17 : DNS Lookup
 *   Input a host name (URL) -> prints its IP address(es)       (forward lookup, A/AAAA)
 *   Input an IP address     -> prints its host name            (reverse lookup, PTR)
 *
 * Compile : g++ DnsLookup.cpp -o DnsLookup -lws2_32
 * Run     : DnsLookup
 *
 * Uses getaddrinfo() (name -> IP) and getnameinfo() (IP -> name).
 * Needs Internet access. Try: www.google.com, www.youtube.com, 8.8.8.8, 1.1.1.1
 */
#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <iostream>
#include <vector>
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

string trim(const string& s) {
    size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == string::npos ? "" : s.substr(a, b - a + 1);
}

/* "https://www.google.com/search?q=x" -> "www.google.com" */
string cleanHost(string s) {
    size_t p = s.find("://");
    if (p != string::npos) s = s.substr(p + 3);
    p = s.find('/');
    if (p != string::npos) s = s.substr(0, p);
    return s;
}

bool isIp(const string& s, int& family) {
    unsigned char buf[16];
    if (inet_pton(AF_INET, s.c_str(), buf) == 1) { family = AF_INET; return true; }
    if (inet_pton(AF_INET6, s.c_str(), buf) == 1) { family = AF_INET6; return true; }
    return false;
}

void reverseLookup(const string& ip, int family) {
    sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t len;
    if (family == AF_INET) {
        sockaddr_in* a = (sockaddr_in*) &ss;
        a->sin_family = AF_INET;
        inet_pton(AF_INET, ip.c_str(), &a->sin_addr);
        len = sizeof(sockaddr_in);
    } else {
        sockaddr_in6* a = (sockaddr_in6*) &ss;
        a->sin6_family = AF_INET6;
        inet_pton(AF_INET6, ip.c_str(), &a->sin6_addr);
        len = sizeof(sockaddr_in6);
    }
    char host[NI_MAXHOST];
    cout << "Reverse lookup (IP -> Name)\n";
    cout << "  IP address : " << ip << "\n";
    if (getnameinfo((sockaddr*) &ss, len, host, sizeof(host), NULL, 0, NI_NAMEREQD) == 0)
        cout << "  Host name  : " << host << endl;
    else
        cout << "  Host name  : <no PTR record found for this IP>" << endl;
}

void forwardLookup(const string& host) {
    addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;            // IPv4 and IPv6
    hints.ai_socktype = SOCK_STREAM;        // avoid duplicate entries
    hints.ai_flags = AI_CANONNAME;
    if (getaddrinfo(host.c_str(), NULL, &hints, &res) != 0 || res == NULL) {
        cout << "  Could not resolve \"" << host << "\" (unknown host / no internet)" << endl;
        return;
    }
    cout << "Forward lookup (Name -> IP)\n";
    cout << "  Host name      : " << host << "\n";
    if (res->ai_canonname && host != res->ai_canonname)
        cout << "  Canonical name : " << res->ai_canonname << "\n";
    vector<string> seen;
    for (addrinfo* p = res; p != NULL; p = p->ai_next) {
        char buf[INET6_ADDRSTRLEN];
        void* addr = (p->ai_family == AF_INET) ? (void*) &((sockaddr_in*) p->ai_addr)->sin_addr
                                               : (void*) &((sockaddr_in6*) p->ai_addr)->sin6_addr;
        inet_ntop(p->ai_family, addr, buf, sizeof(buf));
        bool dup = false;
        for (const string& s : seen) if (s == buf) dup = true;
        if (dup) continue;
        seen.push_back(buf);
        cout << "  " << (p->ai_family == AF_INET ? "IPv4 (A)   " : "IPv6 (AAAA)") << "    : " << buf << "\n";
    }
    cout.flush();
    freeaddrinfo(res);
}

int main() {
    netInit();
    cout << "===== DNS LOOKUP (URL <-> IP) =====\n";
    while (true) {
        cout << "\nEnter a URL/host name or an IP address ('exit' to quit): ";
        string input;
        if (!getline(cin, input)) break;
        input = trim(input);
        if (input == "exit" || input == "EXIT") break;
        if (input.empty()) continue;
        int family;
        if (isIp(input, family)) reverseLookup(input, family);
        else forwardLookup(cleanHost(input));
    }
    netCleanup();
    cout << "Bye." << endl;
    return 0;
}
