# Computer Networks Lab Experiments (C++)

C++ programs and step-by-step guides for 20 Computer Networks lab experiments.
The programs use Winsock2 on Windows and BSD sockets on Linux/macOS.

- Start with `00_READ_FIRST_Windows_Setup.txt` (compiler, Wireshark and Packet Tracer setup).
- Each `ExpNN_*` folder has the source code and a `Steps.txt` explaining how to run it.
- `ALL_STEPS.txt` contains every experiment's steps in one file.
- `Theory_For_Exam/` has one theory file per question (`Q01`-`Q20`: aim, theory,
  algorithm, conclusion and viva questions) and `ALL_THEORY.txt` with all of them.
- Experiment 2's Packet Tracer network is in `Exp02_Network_Setup_and_Commands/Exp2_Network.pkt`
  (open with Cisco Packet Tracer 9.0 or newer).

Compile example (Windows, MinGW):

```
g++ HammingReceiver.cpp -o HammingReceiver -lws2_32
```
