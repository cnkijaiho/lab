# Computer Networks Lab Experiments (C++)

C++ programs and step-by-step guides for 20 Computer Networks lab experiments.
The programs use Winsock2 on Windows and BSD sockets on Linux/macOS.

- Start with `00_READ_FIRST_Windows_Setup.txt` (compiler, Wireshark and Packet Tracer setup).
- Each `ExpNN_*` folder has the source code and a `Steps.txt` explaining how to run it.
- `ALL_STEPS.txt` contains every experiment's steps in one file.
- Each `ExpNN_*` folder also has a `Theory.txt` for the exam (aim, theory, algorithm,
  conclusion and viva questions). `ALL_THEORY.txt` contains all of them in one file.
- Experiment 2's Packet Tracer network is in `Exp02_Network_Setup_and_Commands/Exp2_Network.pkt`
  (open with Cisco Packet Tracer 9.0 or newer).

Compile example (Windows, MinGW):

```
g++ HammingReceiver.cpp -o HammingReceiver -lws2_32
```
