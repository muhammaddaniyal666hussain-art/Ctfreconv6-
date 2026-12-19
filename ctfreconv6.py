#!/usr/bin/env python3
"""
CTFRecon v6.0 - CTF + Digital Forensics + AI Agent Edition
By: Daniyal Hussain - BS Cyber Security Final Project

What it does:
  Takes ANY file -> Runs forensics + CTF checks -> AI Agent gives verdict -> Creates 1 HTML report

Usage:
  ./ctfreconv4.py <file>
  ./ctfreconv4.py <file> --case-id "CASE-001" --examiner "Daniyal Hussain" --ai
  ./ctfreconv4.py <file> --custom-flag "KFUEIT{.*}" --tool "binwalk:binwalk {file}"
"""
import subprocess, os, re, hashlib, math, sys, base64, argparse, shutil, urllib.parse, html, datetime
from pathlib import Path

# Colors for terminal
R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"; C = "\033[96m"; W = "\033[0m"

def run_cmd(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        return result.stdout.strip() + result.stderr.strip()
    except Exception as e:
        return f"Error: {e}"

def tool_exists(tool):
    return shutil.which(tool) is not None

def calculate_entropy(data):
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

# ================= FORENSIC MODULES =================

def get_forensic_timeline(filepath):
    try:
        st = os.stat(filepath)
        def fmt(ts):
            return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
        return {"created": fmt(st.st_ctime), "modified": fmt(st.st_mtime), "accessed": fmt(st.st_atime),
                "size": st.st_size, "inode": str(st.st_ino), "mode": oct(st.st_mode)}
    except Exception as e:
        return {"error": str(e)}

def check_signature(filepath, data):
    sigs = {
        b'\x89PNG': ('.png', 'PNG Image'),
        b'\xff\xd8\xff': ('.jpg', 'JPEG Image'),
        b'GIF8': ('.gif', 'GIF Image'),
        b'%PDF': ('.pdf', 'PDF Document'),
        b'PK\x03\x04': ('.zip', 'ZIP Archive'),
        b'MZ': ('.exe', 'Windows Executable'),
        b'\x7fELF': ('', 'Linux ELF'),
        b'RIFF': ('.webp', 'RIFF/WebP/AVI'),
    }
    ext = Path(filepath).suffix.lower()
    detected = "Unknown"; expected_ext = ""
    for magic, (e, name) in sigs.items():
        if data.startswith(magic):
            detected = name; expected_ext = e; break
    zip_alias = ['.zip','.docx','.xlsx','.pptx','.apk','.jar','.epub']
    if detected == 'ZIP Archive' and ext in zip_alias:
        status = "OK"; verdict = f"OK - ZIP-based format ({ext}) matches signature"
    elif expected_ext and expected_ext != ext and expected_ext != "":
        if not (expected_ext == '.jpg' and ext == '.jpeg'):
            status = "MISMATCH"; verdict = f"ALERT: Extension is {ext} but magic bytes say {detected} (expected {expected_ext}) - POSSIBLE RENAMED / SPOOFED FILE"
        else:
            status = "OK"; verdict = "OK - JPEG extension matches"
    elif detected == "Unknown":
        status = "UNKNOWN"; verdict = "Unknown signature - check hex header manually"
    else:
        status = "OK"; verdict = f"OK - Extension {ext} matches {detected}"
    return {"detected": detected, "expected_ext": expected_ext, "actual_ext": ext, "status": status, "verdict": verdict}

def yara_style_scan(data, strings_out):
    rules = []
    checks = [
        ("Hidden_EXE", "MZ executable hidden inside file", [b'MZ', b'This program cannot be run in DOS']),
        ("Private_Key", "Private SSH / PGP Key found", [b'BEGIN PRIVATE KEY', b'BEGIN RSA PRIVATE KEY', b'BEGIN OPENSSH PRIVATE KEY']),
        ("Crypto_Wallet", "Crypto wallet / seed phrase indicator", [b'bitcoin', b'ethereum', b'mnemonic', b'wallet.dat']),
        ("Ransomware_Note", "Ransomware / extortion note pattern", [b'Your files have been encrypted', b'pay bitcoin', b'decrypt your files']),
        ("Reverse_Shell", "Reverse shell / PowerShell payload", [b'nc -e', b'/bin/bash -i', b'powershell -enc', b'reverse shell']),
        ("SQL_Dump", "Database dump found", [b'CREATE TABLE', b'INSERT INTO', b'DROP TABLE']),
        ("Password_File", "Password / credential dump", [b'password=', b'passwd:', b'shadow']),
        ("Embedded_PDF", "Embedded PDF inside file", [b'%PDF-']),
        ("Embedded_ZIP", "Embedded ZIP archive", [b'PK\x03\x04']),
    ]
    for name, desc, pats in checks:
        hits = sum(1 for p in pats if p in data)
        if hits > 0:
            rules.append(f"[HIT] {name} - {desc} ({hits} pattern(s) matched)")
    if not rules:
        rules.append("No YARA hits - No known malicious patterns detected")
    return rules

def analyze_pe(data):
    if not data.startswith(b'MZ'): return None
    try:
        e_lfanew = int.from_bytes(data[0x3c:0x40], 'little')
        pe_sig = data[e_lfanew:e_lfanew+4]
        if pe_sig != b'PE\x00\x00': return "MZ found but PE header invalid / corrupted"
        num_sections = int.from_bytes(data[e_lfanew+6:e_lfanew+8], 'little')
        timestamp = int.from_bytes(data[e_lfanew+8:e_lfanew+12], 'little')
        dt = datetime.datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S") if timestamp < 4102444800 else "Invalid"
        suspicious = [s.decode() for s in [b'VirtualAlloc', b'CreateRemoteThread', b'WriteProcessMemory', b'InternetOpen', b'URLDownloadToFile', b'WinExec', b'ShellExecute'] if s in data]
        return f"PE Valid - Sections: {num_sections}, Compile Time: {dt}\nSuspicious Imports: {', '.join(suspicious) if suspicious else 'None'}\nNote: High suspicious imports = possible packed / malware"
    except Exception as e:
        return f"PE parse error: {e}"

def analyze_pdf(data, strings_out):
    if not data.startswith(b'%PDF'): return None
    findings = []
    checks = {b'/JavaScript': 'JavaScript inside PDF - HIGH RISK', b'/JS': 'JS object found', b'/EmbeddedFile': 'Embedded file inside PDF', b'/OpenAction': 'Auto-action on open - suspicious', b'/Encrypt': 'PDF is encrypted', b'/Launch': 'Launch action - can execute programs', b'/URI': 'External URL in PDF'}
    for pat, msg in checks.items():
        if pat in data: findings.append(f"[!] {msg}")
    if not findings: findings.append("Clean PDF - No JS, no embedded files, no auto-action")
    findings.append(f"Approx Pages: {strings_out.count('/Type /Page') if strings_out else 0}")
    return "\n".join(findings)

# ================= AI AGENT v6.0 =================

def ai_agent_analyze(meta):
    score = 0; reasons = []; actions = []
    sig = meta.get('signature', {}); yara = meta.get('yara', []); ent = meta.get('entropy', 0)
    flags = meta.get('flags', []); enc = meta.get('encrypted_status', '')
    if sig.get('status') == 'MISMATCH':
        score += 35; reasons.append(f"File is spoofed: extension {sig.get('actual_ext')} but real type is {sig.get('detected')} - attackers rename malware to look like images")
        actions.append("Do NOT open this file. Treat as malicious sample.")
    if ent > 7.8:
        score += 25; reasons.append(f"Entropy {ent:.2f} is very high - file is likely encrypted, packed, or compressed to hide content")
        actions.append("Try to unpack / decrypt. Check for password in strings.")
    elif ent > 7.5:
        score += 10; reasons.append(f"Entropy {ent:.2f} is high - possibly compressed")
    yara_hits = [y for y in yara if '[HIT]' in y]
    if yara_hits:
        score += len(yara_hits) * 15
        for h in yara_hits: reasons.append(f"YARA hit: {h}")
        actions.append("Isolate file and check YARA hits manually with strings command.")
    if 'Yes' in enc:
        score += 15; reasons.append("File appears encrypted - normal files are readable"); actions.append("Look for password in metadata or try common passwords.")
    if flags:
        reasons.append(f"Found {len(flags)} flag/secret pattern(s) - likely a CTF challenge file, not real malware")
        actions.append(f"Copy flag: {flags[0]}")
    score = min(score, 100)
    if score >= 70:
        verdict = "🔴 HIGH RISK - Likely Malicious / Spoofed"; summary = "This file shows multiple malicious indicators. Do not execute or open it on your main system."
    elif score >= 40:
        verdict = "🟡 SUSPICIOUS - Needs Manual Review"; summary = "This file has some suspicious indicators but could be a CTF challenge or compressed file."
    elif score >= 15:
        verdict = "🟢 LOW RISK - Probably Safe CTF File"; summary = "Minor indicators found, likely a normal CTF challenge file."
    else:
        verdict = "🟢 SAFE - No Malicious Indicators"; summary = "File looks clean. No spoofing, no YARA hits, normal entropy."
    if not actions: actions.append("No further action needed. File appears clean.")
    ai_text = f"Risk Score: {score}/100\nVerdict: {verdict}\nSummary: {summary}\n\nReasoning:\n"
    for r in reasons: ai_text += f"- {r}\n"
    ai_text += "\nRecommended Next Steps (AI Agent):\n"
    for i, a in enumerate(actions, 1): ai_text += f"{i}. {a}\n"
    return {"score": score, "verdict": verdict, "summary": summary, "text": ai_text}

# ================= DECODERS =================

def find_and_decode_b64(text):
    pattern = r'(?:[A-Za-z0-9+/]{20,}={0,2})'; found = []
    for match in re.findall(pattern, text):
        try:
            if len(set(match)) < 10: continue
            decoded = base64.b64decode(match, validate=True).decode('utf-8', errors='ignore')
            if len(decoded) > 4 and all(32 <= ord(c) <= 126 or c in '\n\r' for c in decoded):
                if re.search(r'flag|ctf|pass|key|http', decoded, re.I) or '{' in decoded:
                    found.append(f"{match[:80]}... -> {decoded}")
        except: pass
    return found

def try_xor_single_byte(data_bytes):
    results = []
    for key in range(256):
        try:
            decoded = bytes([b ^ key for b in data_bytes]); text = decoded.decode('utf-8', errors='ignore')
            if len(text) > 4 and sum(32 <= ord(c) <= 126 for c in text) / len(text) > 0.9:
                if re.search(r'flag|ctf|key|pass|the|and|{', text, re.I):
                    results.append(f"XOR key {key} (0x{key:02x}): {text[:200]}")
        except: pass
    return results

def auto_decode_text(text, report):
    print(f"\n{Y}[3.5] Auto-Decoder - Trying Encodings...{W}"); found_any = False
    candidates = [t.strip() for t in re.findall(r'[A-Za-z0-9+/=_%\-]{8,}', text)]
    for token in set(candidates):
        decodings = []
        try:
            padded = token + '=' * (-len(token) % 4); d = base64.b64decode(padded, validate=False).decode('utf-8', errors='ignore')
            if len(d) > 4 and all(32 <= ord(c) <= 126 for c in d): decodings.append(f"Base64 -> {d}")
        except: pass
        try:
            if re.fullmatch(r'[0-9a-fA-F]{10,}', token) and len(token) % 2 == 0:
                d = bytes.fromhex(token).decode('utf-8', errors='ignore')
                if len(d) > 4 and all(32 <= ord(c) <= 126 for c in d): decodings.append(f"Hex -> {d}")
        except: pass
        for shift in range(1, 26):
            d = ''.join(chr((ord(c) - 97 + shift) % 26 + 97) if 'a' <= c <= 'z' else chr((ord(c) - 65 + shift) % 26 + 65) if 'A' <= c <= 'Z' else c for c in token)
            if re.search(r'flag|ctf|key|pass|the', d, re.I): decodings.append(f"Caesar ROT-{shift} -> {d}"); break
        rev = token[::-1]
        if re.search(r'flag|ctf|key|pass', rev, re.I): decodings.append(f"Reversed -> {rev}")
        try:
            d = urllib.parse.unquote(token)
            if d != token and re.search(r'flag|ctf|{', d, re.I): decodings.append(f"URL Decode -> {d}")
        except: pass
        if decodings:
            found_any = True; print(f"{G}[+] {token[:60]}...{W}")
            for d in decodings: print(f"    -> {d}"); report.append(f"Auto-Decoded {token[:60]}: {d}")
        for r in try_xor_single_byte(token.encode())[:2]: print(f"    -> {r}"); report.append(r)
    if not found_any: print(" No decodable encoding found.")

