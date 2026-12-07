/*
 * Experiment 1 : Line Coding Techniques
 *   (a) Unipolar NRZ, Polar NRZ (NRZ-L), NRZ Inverted (NRZ-I), Bipolar (AMI)
 *   (b) Manchester and Differential Manchester
 *
 * Compile :  g++ LineEncoding.cpp -o LineEncoding
 * Run     :  LineEncoding
 *
 * Conventions used (write these in your journal):
 *   Unipolar NRZ  : 1 -> +V , 0 -> 0
 *   Polar NRZ-L   : 1 -> +V , 0 -> -V
 *   NRZ-I         : 1 -> invert the level, 0 -> no change (line assumed LOW (-V) before first bit)
 *   Bipolar AMI   : 0 -> 0 , 1 -> alternately +V and -V (first 1 is +V)
 *   Manchester    : IEEE 802.3  -> 1 = low-to-high (-V/+V) , 0 = high-to-low (+V/-V)
 *   Diff. Manch.  : always a transition in the middle of the bit;
 *                   0 -> transition at START of bit, 1 -> no transition at start
 *                   (line assumed HIGH (+V) before the first bit)
 */
#include <iostream>
#include <string>
#include <vector>
#include <algorithm>
#include <cctype>
using namespace std;

// Every bit is split into 2 half-bit cells. Level values: +1 = +V, 0 = 0V, -1 = -V

vector<int> unipolarNRZ(const string& b) {
    vector<int> s;
    for (char c : b) { int v = (c == '1') ? 1 : 0; s.push_back(v); s.push_back(v); }
    return s;
}

vector<int> polarNRZ(const string& b) {
    vector<int> s;
    for (char c : b) { int v = (c == '1') ? 1 : -1; s.push_back(v); s.push_back(v); }
    return s;
}

vector<int> nrzi(const string& b) {
    vector<int> s;
    int level = -1;                              // assumed initial level
    for (char c : b) {
        if (c == '1') level = -level;            // invert on 1
        s.push_back(level); s.push_back(level);
    }
    return s;
}

vector<int> bipolarAMI(const string& b) {
    vector<int> s;
    int lastOne = -1;                            // so that the first 1 becomes +V
    for (char c : b) {
        int v = 0;
        if (c == '1') { lastOne = -lastOne; v = lastOne; }
        s.push_back(v); s.push_back(v);
    }
    return s;
}

vector<int> manchester(const string& b) {
    vector<int> s;
    for (char c : b) {
        if (c == '1') { s.push_back(-1); s.push_back(1); }   // low -> high
        else          { s.push_back(1);  s.push_back(-1); }  // high -> low
    }
    return s;
}

vector<int> differentialManchester(const string& b) {
    vector<int> s;
    int prev = 1;                                // assumed level before first bit
    for (char c : b) {
        int first = (c == '0') ? -prev : prev;   // 0 -> transition at start
        int second = -first;                     // always mid-bit transition
        s.push_back(first); s.push_back(second);
        prev = second;
    }
    return s;
}

string lvl(int v) { return v == 1 ? "+V" : (v == 0 ? " 0" : "-V"); }
int row(int v)    { return v == 1 ? 0 : (v == 0 ? 1 : 2); }   // row 0 = +V, 1 = 0, 2 = -V

/* Prints the level table and an ASCII waveform for one scheme */
void show(const string& name, const vector<int>& s, const string& bits, bool twoLevelsPerBit) {
    cout << "\n==== " << name << " ====\n";

    cout << "Levels : ";
    for (size_t i = 0; i < bits.size(); i++) {
        if (twoLevelsPerBit) {
            string second = lvl(s[2 * i + 1]);
            if (second[0] == ' ') second = second.substr(1);
            cout << lvl(s[2 * i]) << "/" << second << "  ";
        } else {
            cout << lvl(s[2 * i]) << "  ";
        }
    }
    cout << "\n";

    string bitRow = "       ";
    for (char c : bits) { bitRow += "    "; bitRow += c; bitRow += "   "; }
    cout << bitRow << "\n";

    string rows[3] = {"  +V  |", "   0  |", "  -V  |"};
    for (size_t i = 0; i < s.size(); i++) {
        for (int r = 0; r < 3; r++) {
            char c = ' ';
            if (i % 2 == 0) c = ':';                         // bit boundary marker
            if (i > 0 && s[i] != s[i - 1]) {
                int a = row(s[i - 1]), b = row(s[i]);
                int lo = min(a, b) + 1, hi = max(a, b);
                if (r >= lo && r <= hi) c = '|';
            }
            rows[r] += c;
        }
        for (int r = 0; r < 3; r++) rows[r] += (r == row(s[i])) ? "___" : "   ";
    }
    for (int r = 0; r < 3; r++) cout << rows[r] << "\n";
}

int main() {
    cout << "===== LINE ENCODING TECHNIQUES =====\n";
    string bits;
    while (true) {
        cout << "\nEnter binary data (e.g. 10110010) or 'exit' : ";
        if (!getline(cin, bits)) break;
        bits.erase(remove_if(bits.begin(), bits.end(), ::isspace), bits.end());
        if (bits == "exit" || bits == "EXIT") break;
        if (bits.empty() || bits.find_first_not_of("01") != string::npos) {
            cout << "Invalid input! Use only 0 and 1.\n";
            continue;
        }
        cout << "\nInput data : " << bits << "\n";
        cout << "(':' marks the start of each bit, '|' is a transition)\n";

        show("1. UNIPOLAR NRZ   (1=+V, 0=0)", unipolarNRZ(bits), bits, false);
        show("2. POLAR NRZ-L    (1=+V, 0=-V)", polarNRZ(bits), bits, false);
        show("3. NRZ-INVERTED   (1=invert, 0=no change)", nrzi(bits), bits, false);
        show("4. BIPOLAR AMI    (0=0, 1=alternate +V/-V)", bipolarAMI(bits), bits, false);
        show("5. MANCHESTER     (1=low->high, 0=high->low)", manchester(bits), bits, true);
        show("6. DIFFERENTIAL MANCHESTER (0=transition at start, 1=none)",
             differentialManchester(bits), bits, true);
    }
    cout << "Program ended.\n";
    return 0;
}
