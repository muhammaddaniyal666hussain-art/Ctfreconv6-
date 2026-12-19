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

# ================= HTML REPORT =================

def save_html_report(filename, report_lines, meta):
    base = Path(filename).stem; html_path = f"report_{base}.html"
    sections = []; current_title = "Overview"; current_body = []
    for line in report_lines:
        m = re.match(r'^\n?--- \[(.+?)\] ---\n?', line)
        if m:
            if current_body: sections.append((current_title, "\n".join(current_body)))
            current_title = m.group(1).strip(); rest = line[m.end():] if m.end() < len(line) else ""; current_body = [rest] if rest.strip() else []
        else: current_body.append(line)
    if current_body: sections.append((current_title, "\n".join(current_body)))
    ent = meta.get('entropy', 0)
    if ent > 7.8: ent_color = "#ff4757"; ent_label = "HIGH - Likely Encrypted / Packed"; ent_bg = "rgba(255,71,87,0.12)"
    elif ent > 7.5: ent_color = "#ffa502"; ent_label = "MEDIUM - Possibly Compressed"; ent_bg = "rgba(255,165,2,0.12)"
    else: ent_color = "#2ed573"; ent_label = "NORMAL - Readable File"; ent_bg = "rgba(46,213,115,0.12)"
    enc_status = meta.get('encrypted_status', 'Unknown')
    if 'Yes' in enc_status: enc_color = "#ff4757"; enc_icon = "🔒 ENCRYPTED"
    elif 'Suspicious' in enc_status: enc_color = "#ffa502"; enc_icon = "⚠️ SUSPICIOUS"
    else: enc_color = "#2ed573"; enc_icon = "✅ NOT ENCRYPTED"
    sig = meta.get('signature', {})
    if sig.get('status') == 'MISMATCH': sig_color = "#ff4757"; sig_icon = "🚨 MISMATCH"
    elif sig.get('status') == 'OK': sig_color = "#2ed573"; sig_icon = "✅ MATCH"
    else: sig_color = "#ffa502"; sig_icon = "⚠️ UNKNOWN"
    flags = meta.get('flags', [])
    if flags:
        flags_items = "".join([f'<div class="flag-box">🏁 {html.escape(str(f))} <button onclick="copyText(this)" data-copy="{html.escape(str(f), quote=True)}">Copy</button></div>' for f in flags])
        flags_html = f'<div class="alert success"><h3>🎉 FLAG FOUND - {len(flags)} Found</h3>{flags_items}</div>'
    else:
        flags_html = '<div class="alert info"><h3>🔍 No Direct Flag Found</h3><p>Check Auto-Decoder and Strings sections below.</p></div>'
    yara_hits = meta.get('yara', []); yara_has_hit = any('[HIT]' in str(x) for x in yara_hits)
    if yara_has_hit: yara_html = f'<div class="alert" style="background:rgba(255,71,87,0.12);border-color:#ff4757"><h3>🚨 YARA HIT</h3><p>{"<br>".join([html.escape(str(x)) for x in yara_hits])}</p></div>'
    else: yara_html = f'<div class="alert" style="background:rgba(46,213,115,0.08);border-color:#2ed573"><h3>✅ YARA Scan Clean</h3><p>No known malicious patterns.</p></div>'
    # AI HTML
    ai = meta.get('ai')
    if ai:
        ai_color = "#ff4757" if ai['score'] >= 70 else "#ffa502" if ai['score'] >= 40 else "#2ed573"
        ai_html = f'<div class="alert" style="background:rgba(88,166,255,0.08);border-color:{ai_color}"><h3>🤖 AI AGENT ANALYSIS - Risk Score: {ai["score"]}/100</h3><h4 style="color:{ai_color}">{html.escape(ai["verdict"])}</h4><p>{html.escape(ai["summary"])}</p><pre style="white-space:pre-wrap;font-size:13px">{html.escape(ai["text"])}</pre></div>'
    else:
        ai_html = '<div class="alert info"><h3>🤖 AI Agent Not Enabled</h3><p>Run with --ai to enable AI Agent analysis.</p></div>'
    section_icons = {"file": "📄", "Hashes": "🔑", "Possible Flags": "🏁", "Base64": "🔓", "exiftool": "🖼️", "xxd": "🧬", "binwalk": "📦", "zsteg": "👻", "steghide": "👻", "Encryption": "🔒", "Custom Tool": "🛠️", "Auto-Decoded": "🤖", "Forensic": "🔬", "Timeline": "🕒", "Signature": "🧬", "YARA": "🛡️", "PE": "💻", "PDF": "📕", "AI": "🤖"}
    def icon_for(title):
        for k,v in section_icons.items():
            if k.lower() in title.lower(): return v
        return "📋"
    sections_html = ""
    for idx, (title, body) in enumerate(sections):
        body_esc = html.escape(body.strip()); card_class = "card highlight" if "Flag" in title else "card"
        sections_html += f"""<div class="{card_class}"><div class="card-header" onclick="toggleCard({idx})"><span>{icon_for(title)} {html.escape(title)}</span><span class="toggle" id="toggle-{idx}">▼</span></div><div class="card-body" id="body-{idx}"><button class="copy-btn" onclick="copySection({idx})">📋 Copy Section</button><pre id="pre-{idx}">{body_esc if body_esc else "(No data / Tool not installed)"}</pre></div></div>"""
    tl = meta.get('timeline', {}); case_id = meta.get('case_id', 'CASE-001'); examiner = meta.get('examiner', 'Forensic Examiner')
    html_data = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CTFRecon Forensic Report - {html.escape(filename)}</title>
<style>*{{box-sizing:border-box}} body{{margin:0;background:#0b0f14;color:#e6edf3;font-family:'Segoe UI',system-ui,Roboto,monospace}} .topbar{{background:linear-gradient(90deg,#0f2027,#203a43,#2c5364);padding:22px 28px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:3px solid #00ff88}} .topbar h1{{margin:0;font-size:28px}} .topbar h1 span{{color:#00ff88}} .badge{{background:#00ff88;color:#000;padding:6px 12px;border-radius:20px;font-weight:800;font-size:12px}} .wrap{{max-width:1080px;margin:0 auto;padding:20px}} .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin:18px 0}} .stat{{background:#151b23;border:1px solid #26303d;border-radius:14px;padding:16px}} .stat small{{color:#8b98a9;text-transform:uppercase;letter-spacing:1px;font-size:11px}} .stat b{{display:block;margin-top:6px;font-size:15px;word-break:break-all}} .stat .mono{{font-family:monospace;font-size:12px}} .alert{{border-radius:14px;padding:16px 18px;margin:16px 0;border:1px solid #26303d}} .alert.success{{background:rgba(46,213,115,0.12);border-color:#2ed573}} .alert.info{{background:rgba(88,166,255,0.10);border-color:#58a6ff}} .flag-box{{background:#0b0f14;border:1px dashed #2ed573;border-radius:10px;padding:12px;margin:8px 0;font-family:monospace;font-size:15px;display:flex;justify-content:space-between;gap:10px;align-items:center;word-break:break-all}} .flag-box button,.copy-btn{{background:#2ed573;border:none;color:#000;padding:6px 10px;border-radius:8px;cursor:pointer;font-weight:700}} .copy-btn{{background:#21262d;color:#e6edf3;border:1px solid #30363d;margin-bottom:8px}} .search-box{{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #30363d;background:#151b23;color:#fff;font-size:15px;outline:none;margin:10px 0}} .card{{background:#151b23;border:1px solid #26303d;border-radius:14px;margin:12px 0;overflow:hidden}} .card.highlight{{border-color:#2ed573;box-shadow:0 0 0 1px #2ed573}} .card-header{{padding:14px 16px;display:flex;justify-content:space-between;cursor:pointer;background:#1a222e;font-weight:700}} .card-body{{padding:0 16px 16px}} .card-body pre{{background:#0b0f14;border:1px solid #26303d;border-radius:10px;padding:14px;white-space:pre-wrap;word-wrap:break-word;font-size:13px;line-height:1.5;max-height:420px;overflow:auto}} .coc{{background:#151b23;border:1px solid #00ff88;border-radius:14px;padding:16px;margin:14px 0}} .coc table{{width:100%;border-collapse:collapse}} .coc td{{padding:6px 8px;border-bottom:1px solid #26303d;font-size:13px}} .coc td:first-child{{color:#8b98a9;width:180px}} .footer{{text-align:center;color:#6b7a8a;font-size:12px;padding:20px}}</style></head><body>
<div class="topbar"><div><h1>🕵️ CTFRecon <span>v6.0 AI + FORENSICS</span></h1><p>File Forensics + CTF Recon + AI Agent Report</p></div><div class="badge">AI FORENSIC REPORT</div></div>
<div class="wrap"><h2>📁 {html.escape(filename)}</h2>
<div class="coc"><h3 style="margin:0 0 10px">🔗 Chain of Custody</h3><table>
<tr><td>Case ID</td><td><b>{html.escape(case_id)}</b></td></tr><tr><td>Examiner</td><td><b>{html.escape(examiner)}</b></td></tr><tr><td>Evidence File</td><td>{html.escape(filename)}</td></tr><tr><td>File Size</td><td>{meta.get('size',0)} bytes</td></tr><tr><td>Acquisition Time</td><td>{html.escape(meta.get('acquired',''))}</td></tr><tr><td>MD5</td><td style="font-family:monospace">{html.escape(meta.get('md5','-'))}</td></tr><tr><td>SHA256</td><td style="font-family:monospace">{html.escape(meta.get('sha256','-'))}</td></tr><tr><td>Created (MAC)</td><td>{html.escape(str(tl.get('created','-')))}</td></tr><tr><td>Modified (MAC)</td><td>{html.escape(str(tl.get('modified','-')))}</td></tr><tr><td>Accessed (MAC)</td><td>{html.escape(str(tl.get('accessed','-')))}</td></tr>
</table></div>
{ai_html}
{flags_html}
{yara_html}
<div class="grid"><div class="stat"><small>MD5</small><b class="mono">{html.escape(meta.get('md5','-'))}</b></div><div class="stat"><small>SHA256</small><b class="mono">{html.escape(meta.get('sha256','-')[:32])}...</b></div><div class="stat" style="background:{ent_bg};border-color:{ent_color}"><small>Entropy</small><b style="color:{ent_color};font-size:22px">{ent:.2f} / 8.0</b><span style="font-size:12px;color:{ent_color}">{ent_label}</span></div><div class="stat"><small>Encryption</small><b style="color:{enc_color}">{enc_icon}</b><span style="font-size:12px;color:#aebac8">{html.escape(enc_status)}</span></div><div class="stat" style="border-color:{sig_color}"><small>Signature Verification</small><b style="color:{sig_color}">{sig_icon}</b><span style="font-size:12px;color:#aebac8">{html.escape(sig.get('verdict',''))}</span></div><div class="stat"><small>AI Risk Score</small><b style="color:#58a6ff;font-size:22px">{meta.get('ai',{}).get('score','-')} / 100</b><span style="font-size:12px">{html.escape(meta.get('ai',{}).get('verdict','AI not enabled'))}</span></div></div>
<input class="search-box" placeholder="🔍 Search in report..." oninput="filterCards(this.value)">
<h3>📑 Detailed Sections</h3>{sections_html}
<div class="footer">CTFRecon v6.0 • BS Cyber Security Final Project • AI Agent + Forensics</div></div>
<script>function toggleCard(i){{var b=document.getElementById('body-'+i);var t=document.getElementById('toggle-'+i);if(b.style.display==='none'){{b.style.display='block';t.textContent='▼';}}else{{b.style.display='none';t.textContent='▶';}}}} function copySection(i){{var t=document.getElementById('pre-'+i).innerText;navigator.clipboard.writeText(t).then(()=>alert('Section copied!'));}} function copyText(btn){{navigator.clipboard.writeText(btn.getAttribute('data-copy')).then(()=>alert('Flag copied!'));}} function filterCards(q){{q=q.toLowerCase();document.querySelectorAll('.card').forEach(c=>{{c.style.display=c.innerText.toLowerCase().includes(q)?'block':'none';}});}}</script>
</body></html>"""
    with open(html_path, "w", encoding="utf-8", errors="ignore") as f: f.write(html_data)
    print(f"{G}[+] Report saved to: {html_path}{W}"); return html_path

def check_encryption_status(filepath, data, entropy, strings_out):
    print(f"\n{Y}[9] Encryption Check...{W}"); report_log=[]; score=0; reasons=[]
    if entropy > 7.8: reasons.append(f"Very High Entropy ({entropy:.2f})"); score+=2
    elif entropy > 7.5: reasons.append(f"High Entropy ({entropy:.2f})"); score+=1
    if len(strings_out)/(len(data)+1) < 0.05 and len(data)>500: reasons.append("Low printable ratio"); score+=1
    if b'Salted__' in data[:100]: reasons.append("OpenSSL Salted__ header"); score+=2
    if score>=2: return True, f"ENCRYPTED: Yes\nReasons: {'; '.join(reasons)}", "Yes - "+'; '.join(reasons)
    elif score==1: return False, f"ENCRYPTED: Suspicious\nReasons: {'; '.join(reasons)}", "Suspicious - "+'; '.join(reasons)
    else: return False, f"ENCRYPTED: No (Entropy {entropy:.2f})", f"No (Entropy {entropy:.2f})"

def analyze_file(filepath, custom_patterns, extra_tools, case_id="CASE-001", examiner="Daniyal Hussain", use_ai=False):
    filepath=str(filepath)
    if not os.path.isfile(filepath): print(f"{R}[-] File not found: {filepath}{W}"); return
    filename=os.path.basename(filepath)
    print(f"\n{B}{'='*70}{W}\n{G}[+] ANALYZING: {filename}{W} ({os.path.getsize(filepath)} bytes) | Case: {case_id} | AI: {'ON' if use_ai else 'OFF'}\n{B}{'='*70}{W}")
    report=[]; report.append(f"File: {filepath}\nSize: {os.path.getsize(filepath)} bytes\nCase: {case_id}\nExaminer: {examiner}\n")
    meta={"size":os.path.getsize(filepath),"entropy":0,"flags":[],"encrypted_status":"Unknown","filetype":"","md5":"","sha1":"","sha256":"","case_id":case_id,"examiner":examiner,"acquired":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"timeline":{},"signature":{},"yara":[],"ai":None}
    print(f"{Y}[1] File Type...{W}"); out=run_cmd(f"file \"{filepath}\""); print(out); report.append(f"\n--- [file] ---\n{out}"); meta['filetype']=out
    print(f"\n{Y}[2] Hashes & Entropy...{W}")
    with open(filepath,"rb") as f:
        data=f.read(); md5=hashlib.md5(data).hexdigest(); sha1=hashlib.sha1(data).hexdigest(); sha256=hashlib.sha256(data).hexdigest(); ent=calculate_entropy(data)
        meta.update({"md5":md5,"sha1":sha1,"sha256":sha256,"entropy":ent}); hi=f"MD5: {md5}\nSHA1: {sha1}\nSHA256: {sha256}\nEntropy: {ent:.4f}"; print(hi); report.append(f"\n--- [Hashes & Entropy] ---\n{hi}")
    print(f"\n{Y}[F1] Timeline (MAC)...{W}"); tl=get_forensic_timeline(filepath); meta['timeline']=tl; tl_str=f"Created: {tl.get('created')}\nModified: {tl.get('modified')}\nAccessed: {tl.get('accessed')}\nInode: {tl.get('inode')}\nPermissions: {tl.get('mode')}"; print(tl_str); report.append(f"\n--- [Forensic Timeline] ---\n{tl_str}")
    print(f"\n{Y}[F2] Signature Verification...{W}"); sig=check_signature(filepath,data); meta['signature']=sig; print(sig['verdict']); report.append(f"\n--- [Signature Verification] ---\nDetected: {sig['detected']}\nActual Ext: {sig['actual_ext']}\nExpected: {sig['expected_ext']}\nStatus: {sig['status']}\nVerdict: {sig['verdict']}")
    print(f"\n{Y}[F3] YARA Scan...{W}"); strings_out=run_cmd(f"strings \"{filepath}\""); yara=yara_style_scan(data,strings_out); meta['yara']=yara
    for y in yara: print(f" {y}")
    report.append(f"\n--- [YARA Scan] ---\n"+"\n".join(yara))
    pe=analyze_pe(data)
    if pe: print(f"\n{Y}[F4] PE Analysis...{W}\n{pe}"); report.append(f"\n--- [PE Analysis] ---\n{pe}")
    pdf=analyze_pdf(data,strings_out)
    if pdf: print(f"\n{Y}[F5] PDF Forensic...{W}\n{pdf}"); report.append(f"\n--- [PDF Forensic] ---\n{pdf}")
    print(f"\n{Y}[3] Strings & Flags...{W}"); base_pattern=r'flag\{[^}]+\}|CTF\{[^}]+\}|FLAG\{[^}]+\}|picoCTF\{[^}]+\}|thm\{[^}]+\}|key\{[^}]+\}|password\s*[:=]\s*\S+|BEGIN.*PRIVATE KEY|https?://\S+'
    combined="|".join(f"({p})" for p in [base_pattern]+custom_patterns); flags=re.findall(combined,strings_out,re.IGNORECASE); flat=[]
    for tup in flags:
        for item in tup:
            if item: flat.append(item)
    if flat: print(f"{G}[!!!] FLAG FOUND:{W}"); [print(f" {G}{x}{W}") for x in set(flat)]
    else: print(" No direct flag found.")
    meta['flags']=list(set(flat)); report.append(f"\n--- [Possible Flags] ---\n{set(flat)}\n")
    b64=find_and_decode_b64(strings_out)
    if b64: print(f"\n{G}[+] Base64:{W}"); [print(f" {d}") for d in b64]; report.append(f"\n--- [Base64 Decoded] ---\n"+"\n".join(b64))
    auto_decode_text(strings_out, report)
    if tool_exists("exiftool"):
        print(f"\n{Y}[4] ExifTool...{W}"); out=run_cmd(f"exiftool \"{filepath}\""); print(out[:2000]); report.append(f"\n--- [exiftool] ---\n{out}")
    print(f"\n{Y}[5] Hex Header...{W}"); out=run_cmd(f"xxd \"{filepath}\" | head -n 16"); print(out); report.append(f"\n--- [xxd header] ---\n{out}")
    if tool_exists("binwalk"):
        print(f"\n{Y}[6] Binwalk...{W}"); out=run_cmd(f"binwalk \"{filepath}\""); print(out); report.append(f"\n--- [binwalk] ---\n{out}")
    if filepath.lower().endswith(('.jpg','.jpeg','.png','.bmp','.gif','.tiff')):
        print(f"\n{Y}[7] Steganography...{W}")
        if tool_exists("zsteg"): out=run_cmd(f"zsteg \"{filepath}\""); print(f"[zsteg]\n{out[:1500]}"); report.append(f"\n--- [zsteg] ---\n{out}")
        if tool_exists("steghide"): out=run_cmd(f"steghide info \"{filepath}\" -p \"\" 2>&1"); print(f"[steghide]\n{out}"); report.append(f"\n--- [steghide] ---\n{out}")
    is_enc, enc_rep, enc_str = check_encryption_status(filepath, data, ent, strings_out); meta['encrypted_status']=enc_str; report.append(f"\n--- [Encryption Check] ---\n{enc_rep}")
    if extra_tools:
        print(f"\n{Y}[10] Custom Tools...{W}")
        for entry in extra_tools:
            if ":" in entry and "{file}" in entry: name,cmd_t=entry.split(":",1); cmd=cmd_t.replace("{file}",f'"{filepath}"'); tb=name.strip().split()[0]
            else: tb=entry.strip().split()[0]; name=tb; cmd=f'{entry} "{filepath}"'
            if not tool_exists(tb): print(f"{R}[-] Tool '{tb}' not found{W}"); continue
            print(f"\n{C}[*] Running: {name} -> {cmd}{W}"); out=run_cmd(cmd); print(out[:3000]); report.append(f"\n--- [Custom Tool: {name}] ---\nCMD: {cmd}\nOUT:\n{out[:5000]}")
    # AI AGENT - runs LAST because it needs all results above
    if use_ai:
        print(f"\n{Y}[AI] AI Agent Analyzing All Results...{W}"); ai=ai_agent_analyze(meta); meta['ai']=ai; print(ai['text']); report.append(f"\n--- [AI Agent Analysis] ---\n{ai['text']}")
    else:
        print(f"\n{Y}[AI] Skipped - use --ai to enable AI Agent{W}")
    save_html_report(filename, report, meta)
    print(f"\n{G}[+] Done.{W}")

def main():
    parser=argparse.ArgumentParser(description="CTFRecon v6.0 - CTF + Forensics + AI Agent")
    parser.add_argument("path", help="File or folder to analyze")
    parser.add_argument("--custom-flag", action="append", default=[], dest="custom_flags", help="Custom flag regex, e.g. KFUEIT{.*}")
    parser.add_argument("--tool", action="append", default=[], dest="extra_tools", help="Custom Kali tool, e.g. binwalk:binwalk {file}")
    parser.add_argument("--case-id", default="CASE-001", help="Forensic Case ID")
    parser.add_argument("--examiner", default="Daniyal Hussain", help="Examiner name for Chain of Custody")
    parser.add_argument("--ai", action="store_true", help="Enable AI Agent analysis (risk score + verdict + next steps)")
    args=parser.parse_args()
    p=Path(args.path)
    if p.is_dir():
        for f in p.iterdir():
            if f.is_file(): analyze_file(f, args.custom_flags, args.extra_tools, args.case_id, args.examiner, args.ai)
    else:
        analyze_file(p, args.custom_flags, args.extra_tools, args.case_id, args.examiner, args.ai)

if __name__=="__main__":
    if len(sys.argv)<2:
        print(f"Usage: {sys.argv[0]} <file_or_folder> [--case-id ID] [--examiner NAME] [--ai] [--custom-flag PATTERN] [--tool TOOL]"); sys.exit(1)
    main()

