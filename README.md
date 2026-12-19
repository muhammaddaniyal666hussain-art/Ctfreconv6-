# Ctfreconv6-
# CTFRecon v6.0 - CTF + Forensics + AI Agent

Automated Digital Forensics, CTF Reconnaissance & Heuristic AI Threat Triage for Kali Linux.

## Features
- Magic-byte signature check - detects spoofed / renamed files
- MAC Timeline + Chain of Custody (Case ID, Examiner, Hashes)
- Shannon entropy analysis
- YARA-style scan (9 rules)
- PE header + PDF JS / EmbeddedFile check
- Auto-decoder: Base64, Hex, Caesar ROT 1-25, Reversed, URL, Binary, Single-byte XOR
- AI Agent: Risk Score 0-100 + Verdict + Reasoning + Next Steps
- Interactive dark-mode HTML report

## Install (Kali)
sudo apt update
sudo apt install -y binwalk exiftool steghide file xxd
chmod +x ctfreconv6.py

## Usage
./ctfreconv6.py <file>
./ctfreconv6.py suspicious.png --case-id "CASE-2026-001" --examiner "Daniyal Hussain" --ai
./ctfreconv6.py challenge.bin --custom-flag "KFUEIT{.*}" --tool "binwalk:binwalk {file}"

## Demo - AI catching fake file
cp /bin/ls fake.jpg
./ctfreconv6.py fake.jpg --case-id "CASE-2026-002" --examiner "Daniyal Hussain" --ai

## Author
M. Daniyal Hussain - BS Cyber Security (BS-CSEC 3A) - CSEC251102027
Project Group: Mahrukh Khan, Hajra Farooq, Areeha Noor

