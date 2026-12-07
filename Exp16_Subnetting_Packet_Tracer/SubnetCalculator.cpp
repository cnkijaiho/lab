/*
 * Experiment 16 (helper program) : Subnetting calculator
 * Use it to PLAN the IP addressing scheme before building it in Packet Tracer.
 *
 * Compile : g++ SubnetCalculator.cpp -o SubnetCalculator
 * Run     : SubnetCalculator
 *
 * Example : network 192.168.10.0/24, 4 subnets  ->  four /26 subnets
 */
#include <cstdio>
#include <cstdlib>
#include <string>
#include <iostream>
#include <sstream>
#include <stdexcept>
using namespace std;

typedef unsigned long long u64;

u64 ipToNum(const string& ip) {
    istringstream in(ip);
    string part;
    u64 v = 0;
    int count = 0;
    while (getline(in, part, '.')) {
        if (part.empty() || part.find_first_not_of("0123456789") != string::npos) throw runtime_error("Bad IP");
        int o = atoi(part.c_str());
        if (o < 0 || o > 255) throw runtime_error("Bad octet");
        v = (v << 8) | (u64) o;
        count++;
    }
    if (count != 4) throw runtime_error("Bad IP");
    return v;
}

string numToIp(u64 v) {
    return to_string((v >> 24) & 255) + "." + to_string((v >> 16) & 255) + "." +
           to_string((v >> 8) & 255) + "." + to_string(v & 255);
}

u64 maskOf(int prefix) {
    return prefix == 0 ? 0 : (0xFFFFFFFFULL << (32 - prefix)) & 0xFFFFFFFFULL;
}

string ipClass(u64 ip) {
    int first = (int) (ip >> 24);
    if (first < 128) return "A";
    if (first < 192) return "B";
    if (first < 224) return "C";
    if (first < 240) return "D (multicast)";
    return "E (reserved)";
}

int main() {
    cout << "===== SUBNET CALCULATOR =====\n";
    while (true) {
        try {
            cout << "\nEnter network address with prefix (e.g. 192.168.10.0/24) or 'exit': ";
            string in;
            if (!getline(cin, in)) break;
            if (!in.empty() && in.back() == '\r') in.pop_back();
            if (in == "exit" || in == "EXIT") break;
            size_t slash = in.find('/');
            u64 ip = ipToNum(in.substr(0, slash));
            int prefix = (slash == string::npos) ? 24 : atoi(in.substr(slash + 1).c_str());
            if (prefix < 0 || prefix > 32) throw runtime_error("Bad prefix");
            u64 net = ip & maskOf(prefix);
            cout << "Class " << ipClass(ip) << " address, network = " << numToIp(net) << "/" << prefix
                 << ", mask = " << numToIp(maskOf(prefix)) << "\n";

            cout << "1. Divide by NUMBER OF SUBNETS required\n";
            cout << "2. Divide by NUMBER OF HOSTS per subnet required\n";
            cout << "Choice: ";
            string t;
            getline(cin, t);
            int ch = atoi(t.c_str());
            cout << (ch == 1 ? "Number of subnets: " : "Hosts per subnet: ");
            getline(cin, t);
            long long need = atoll(t.c_str());

            int borrowed;
            if (ch == 1) {
                borrowed = 0;
                while ((1LL << borrowed) < need) borrowed++;
            } else {
                int hostBits = 2;
                while ((1LL << hostBits) - 2 < need) hostBits++;
                borrowed = (32 - prefix) - hostBits;
            }
            int newPrefix = prefix + borrowed;
            if (borrowed < 0 || newPrefix > 30) { cout << "Not possible with this network.\n"; continue; }

            u64 subnets = 1ULL << borrowed;
            u64 block = 1ULL << (32 - newPrefix);
            cout << "\nBits borrowed      : " << borrowed << "\n";
            cout << "New prefix / mask  : /" << newPrefix << "  =  " << numToIp(maskOf(newPrefix)) << "\n";
            cout << "Total subnets      : " << subnets << "\n";
            cout << "Hosts per subnet   : " << block - 2 << "  (2^" << 32 - newPrefix << " - 2)\n";
            cout << "Block size         : " << block << "\n\n";
            printf("%-4s %-18s %-16s %-16s %-16s\n", "No.", "Network", "First host", "Last host", "Broadcast");
            u64 show = subnets < 64 ? subnets : 64;
            for (u64 i = 0; i < show; i++) {
                u64 n = net + i * block;
                printf("%-4u %-18s %-16s %-16s %-16s\n", (unsigned) (i + 1), (numToIp(n) + "/" + to_string(newPrefix)).c_str(),
                       numToIp(n + 1).c_str(), numToIp(n + block - 2).c_str(), numToIp(n + block - 1).c_str());
            }
            if (subnets > show) cout << "... (" << subnets - show << " more subnets not shown)\n";
            fflush(stdout);
        } catch (exception& e) {
            cout << "Invalid input: " << e.what() << "\n";
        }
    }
    return 0;
}
