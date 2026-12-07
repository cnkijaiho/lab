/*
 * Experiment 20 : UDP Multithreaded Chat (peer to peer)
 * The SAME program runs on both machines - there is no server.
 *
 * Compile : g++ UdpChatPeer.cpp -o UdpChatPeer -lws2_32
 * Run     : UdpChatPeer <myPort> <otherIP> <otherPort>
 *
 * Two laptops (A = 192.168.1.10, B = 192.168.1.20):
 *     on A : UdpChatPeer 6000 192.168.1.20 6000
 *     on B : UdpChatPeer 6000 192.168.1.10 6000
 * One laptop, two Command Prompts:
 *     window 1 : UdpChatPeer 6001 127.0.0.1 6002
 *     window 2 : UdpChatPeer 6002 127.0.0.1 6001
 *
 * Thread 1 (receiver) waits for datagrams; Thread 2 (main) sends what you type.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <iostream>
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
/* ---------------- Threads + mutex: Win32 API on Windows, pthreads elsewhere ---------------- */
#ifdef _WIN32
  typedef DWORD THREAD_RESULT;
  #define THREAD_CALL WINAPI
  typedef CRITICAL_SECTION Mutex;
  static inline void mutexInit(Mutex* m)   { InitializeCriticalSection(m); }
  static inline void mutexLock(Mutex* m)   { EnterCriticalSection(m); }
  static inline void mutexUnlock(Mutex* m) { LeaveCriticalSection(m); }
#else
  #include <pthread.h>
  typedef void* THREAD_RESULT;
  #define THREAD_CALL
  typedef pthread_mutex_t Mutex;
  static inline void mutexInit(Mutex* m)   { pthread_mutex_init(m, NULL); }
  static inline void mutexLock(Mutex* m)   { pthread_mutex_lock(m); }
  static inline void mutexUnlock(Mutex* m) { pthread_mutex_unlock(m); }
#endif
typedef THREAD_RESULT (THREAD_CALL *ThreadFn)(void*);

/* starts fn(arg) in a new thread */
static inline bool startThread(ThreadFn fn, void* arg) {
#ifdef _WIN32
    HANDLE h = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE) fn, arg, 0, NULL);
    if (h == NULL) return false;
    CloseHandle(h);
    return true;
#else
    pthread_t t;
    if (pthread_create(&t, NULL, fn, arg) != 0) return false;
    pthread_detach(t);
    return true;
#endif
}
/* ------------------------------------------------------------------------------------------ */
using namespace std;

SOCKET sock;
volatile bool running = true;

/* receiver thread */
THREAD_RESULT THREAD_CALL receiver(void*) {
    while (running) {
        string msg;
        sockaddr_in from;
        if (!udpRecvStr(sock, msg, from)) { if (!running) break; continue; }
        cout << "[" << ipOf(from) << ":" << ntohs(from.sin_port) << "] " << msg << endl;
    }
    return 0;
}

string ask(const string& prompt) {
    cout << prompt;
    string t;
    getline(cin, t);
    if (!t.empty() && t.back() == '\r') t.pop_back();
    return t;
}

int main(int argc, char** argv) {
    netInit();
    int myPort, otherPort;
    string otherIp;
    if (argc == 4) {
        myPort = atoi(argv[1]);
        otherIp = argv[2];
        otherPort = atoi(argv[3]);
    } else {
        myPort = atoi(ask("My UDP port (e.g. 6001): ").c_str());
        otherIp = ask("Other peer IP (e.g. 127.0.0.1): ");
        otherPort = atoi(ask("Other peer UDP port (e.g. 6002): ").c_str());
    }
    string name = ask("Your name: ");

    sockaddr_in other;
    if (!resolveIPv4(otherIp, otherPort, other)) { cout << "Bad IP\n"; return 1; }
    sock = udpBind(myPort);
    cout << "UDP chat started. Listening on port " << myPort << ", sending to "
         << otherIp << ":" << otherPort << ". Type /quit to exit.\n" << endl;

    startThread(receiver, NULL);

    udpSendStr(sock, "*** " + name + " is online", other);
    string m;                                    // sender = main thread
    while (getline(cin, m)) {
        if (!m.empty() && m.back() == '\r') m.pop_back();
        if (m == "/quit") {
            udpSendStr(sock, "*** " + name + " left the chat", other);
            break;
        }
        udpSendStr(sock, name + ": " + m, other);
    }
    running = false;
    CLOSESOCK(sock);
    netCleanup();
    cout << "Chat closed." << endl;
    return 0;
}
