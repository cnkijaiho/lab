/*
 * Experiment 4 : Error Detection & Correction using HAMMING CODE (7/8 bit ASCII)
 * SENDER side (TCP client)  -> start this AFTER HammingReceiver
 *
 * Compile : g++ HammingSender.cpp -o HammingSender -lws2_32
 * Run     : HammingSender               (asks for receiver IP)
 *           HammingSender 192.168.1.5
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

const int PORT = 5001;

bool isPowerOfTwo(int x) { return (x & (x - 1)) == 0; }

/* Returns Hamming codeword (positions 1..n left to right, even parity) */
string encode(const string& data) {
    int m = (int) data.size();
    int r = 0;
    while ((1 << r) < m + r + 1) r++;
    int n = m + r;
    vector<int> code(n + 1, 0);

    int d = 0;                                     // place data bits
    for (int pos = 1; pos <= n; pos++)
        if (!isPowerOfTwo(pos)) code[pos] = data[d++] - '0';

    cout << "Number of parity bits r  : " << r << "   (2^r >= m + r + 1)\n";
    for (int p = 1; p <= n; p <<= 1) {             // compute parity bits
        int parity = 0;
        string covered;
        for (int pos = 1; pos <= n; pos++)
            if ((pos & p) && pos != p) { parity ^= code[pos]; covered += to_string(pos) + " "; }
        covered.pop_back();
        code[p] = parity;
        cout << "P" << p << " = XOR of positions " << covered << " = " << parity << "\n";
    }
    string out;
    for (int pos = 1; pos <= n; pos++) out += char('0' + code[pos]);
    return out;
}

string toBinary(int c, int bits) {
    string b;
    for (int i = bits - 1; i >= 0; i--) b += ((c >> i) & 1) ? '1' : '0';
    return b;
}

int readInt(const string& prompt) {
    cout << prompt;
    string t;
    getline(cin, t);
    try { return stoi(t); } catch (...) { return 0; }
}

int main(int argc, char** argv) {
    netInit();
    string ip = askIP(argc, argv, "receiver");
    SOCKET s = tcpConnect(ip, PORT);
    cout << "Connected to receiver " << ip << ":" << PORT << endl;

    int bits = 0;
    while (bits != 7 && bits != 8) bits = readInt("Use 7-bit or 8-bit ASCII? (7/8): ");

    while (true) {
        cout << "\nEnter a single character to send (or 'exit'): ";
        string input;
        if (!getline(cin, input)) break;
        if (!input.empty() && input.back() == '\r') input.pop_back();
        if (input == "exit" || input == "EXIT") break;
        if (input.size() != 1) { cout << "Please enter exactly ONE character.\n"; continue; }
        int c = (unsigned char) input[0];
        if (c >= (1 << bits)) { cout << "Character does not fit in " << bits << " bits.\n"; continue; }

        string data = toBinary(c, bits);
        cout << "Character '" << input[0] << "'  ASCII = " << c << "  Binary (" << bits << " bit) = " << data << "\n";
        string code = encode(data);
        cout << "Hamming codeword         : " << code << "  (" << code.size() << " bits)\n";

        int pos = readInt("Enter bit position (1-" + to_string(code.size()) + ") to introduce an error, 0 for no error: ");
        if (pos >= 1 && pos <= (int) code.size()) {
            code[pos - 1] = (code[pos - 1] == '0') ? '1' : '0';
            cout << "Bit " << pos << " flipped. Transmitted codeword: " << code << "\n";
        } else {
            cout << "No error introduced. Transmitted codeword: " << code << "\n";
        }
        sendLine(s, code);
        string reply;
        recvLine(s, reply);
        cout << "Receiver replied -> " << reply << endl;
    }
    sendLine(s, "EXIT");
    CLOSESOCK(s);
    netCleanup();
    cout << "Sender closed." << endl;
    return 0;
}
