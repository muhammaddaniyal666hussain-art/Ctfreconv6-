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

