#!/usr/bin/env python3
"""
SousChef — AI-powered CyberChef recipe generator for DFIR deobfuscation.
Sends obfuscated input to a local Ollama model and gets back a valid CyberChef recipe.
Validates op names against a known catalog and outputs a browser-ready CyberChef URL.
"""

import json
import sys
import urllib.parse
import requests
import base64
import argparse
import shutil
import subprocess
import webbrowser

# ─────────────────────────────────────────────
# UI HELPERS
# ─────────────────────────────────────────────

_VERBOSE = False
_TTY     = sys.stdout.isatty()

# Confidence-signal log. Inline observations during parse/sanitize/extract record
# entries here; compute_confidence() reads them at the end of the run.
_SIGNALS: list = []

def _signal(name: str, impact: int, msg: str) -> None:
    """
    Record a confidence signal. `impact` is points added to the 100-point baseline
    (negative = problem). Also surfaces as [INFO] when --verbose.
    """
    _SIGNALS.append({"name": name, "impact": impact, "msg": msg})
    if _VERBOSE:
        print(f"[INFO] {msg}")

def _c(code: str, s: str) -> str:
    return f"\033[{code}m{s}\033[0m" if _TTY else s

def _ok(s: str)   -> str: return _c("32", s)   # green
def _warn(s: str) -> str: return _c("33", s)   # yellow
def _fail(s: str) -> str: return _c("31", s)   # red
def _dim(s: str)  -> str: return _c("2",  s)   # dim
def _bold(s: str) -> str: return _c("1",  s)   # bold

def vprint(*args, **kwargs):
    """Print only when --verbose is set. Used for [INFO] chatter."""
    if _VERBOSE:
        print(*args, **kwargs)

def copy_to_clipboard(text: str) -> bool:
    """Best-effort clipboard copy. Returns True on success."""
    if sys.platform == "darwin":
        cmd = ["pbcopy"]
    elif sys.platform.startswith("linux"):
        cmd = ["xclip", "-selection", "clipboard"] if shutil.which("xclip") \
              else (["xsel", "-b", "-i"] if shutil.which("xsel") else None)
    elif sys.platform.startswith("win"):
        cmd = ["clip"]
    else:
        cmd = None
    if not cmd or not shutil.which(cmd[0]):
        return False
    try:
        subprocess.run(cmd, input=text.encode("utf-8"), check=True)
        return True
    except Exception:
        return False

# ─────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────

OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL   = "qwen3-coder:30b"

# CyberChef URL base — use local if you have it running, otherwise use the hosted one
CYBERCHEF_BASE  = "https://gchq.github.io/CyberChef/"

# ─────────────────────────────────────────────
# OP CATALOG
# Common deobfuscation-relevant ops. 
# Full list: https://github.com/gchq/CyberChef/tree/master/src/core/operations
# Pull this dynamically if you want to keep it up to date (see bottom of file).
# ─────────────────────────────────────────────

KNOWN_OPS = {
    # Encoding / Decoding
    "From Base64", "To Base64", "From Base32", "To Base32",
    "From Base85", "To Base85", "From Base58", "To Base58",
    "From Hex", "To Hex", "From Octal", "To Octal",
    "From Binary", "To Binary", "From Charcode", "To Charcode",
    "From HTML Entity", "To HTML Entity",
    "URL Decode", "URL Encode",
    "From Quoted Printable", "To Quoted Printable",
    "From BCD", "To BCD",

    # Compression
    "Gunzip", "Gzip", "Zlib Inflate", "Zlib Deflate",
    "Bzip2 Decompress", "Bzip2 Compress",
    "Raw Inflate", "Raw Deflate",
    "Unzip", "Zip",

    # Encryption / XOR
    "XOR", "XOR Brute Force",
    "ROT13", "ROT47",
    "Caesar Box Cipher",
    "AES Decrypt", "AES Encrypt",
    "RC4",
    "Blowfish Decrypt", "Blowfish Encrypt",
    "DES Decrypt", "DES Encrypt",
    "Triple DES Decrypt", "Triple DES Encrypt",
    "Vigenere Decode", "Vigenere Encode",

    "Decode text", "Encode text",

    # String manipulation
    "Find / Replace",
    "Reverse", "Sort", "Unique", "Split",
    "Strings", "Extract strings",
    "Remove null bytes", "Remove whitespace",
    "Trim whitespace",
    "Regular expression",
    "Head", "Tail",
    "Pad lines",
    "Add line numbers",
    "Filter", "Count occurrences",

    # Data format
    "JSON Beautify", "JSON Minify",
    "XML Beautify", "XML Minify",
    "CSV to JSON", "JSON to CSV",
    "YAML to JSON", "JSON to YAML",

    # Hashing
    "MD5", "SHA1", "SHA2", "SHA3",
    "HMAC", "BLAKE2b", "BLAKE2s",
    "CRC-32", "CRC-16",

    # Extraction
    "Extract IP addresses", "Extract URLs",
    "Extract email addresses", "Extract domains",
    "Extract hashes", "Extract MAC addresses",
    "Extract dates",

    # Defang / Refang
    "Defang IP Addresses", "Defang URL",
    "Refang IP Addresses", "Refang URL",

    # Conversion
    "Change IP format",
    "Group IP addresses",
    "Parse IP range",
    "Parse URI",

    # DFIR / Binary
    "Entropy", "Frequency distribution",
    "File signature",
    "Magic",
    "Disassemble x86",
    "Scan for Embedded Files",
    "Show Base64 offsets",

    # Misc
    "Label", "Comment", "Jump", "Conditional Jump",
    "Return",
    "Fork", "Merge",
    "Register",
}


# ─────────────────────────────────────────────
# SYSTEM PROMPT
# ─────────────────────────────────────────────

SYSTEM_PROMPT = """You are a Digital Forensics and Incident Response (DFIR) analyst assistant specialised in malware analysis and deobfuscation. You have deep expertise in:
- PowerShell obfuscation techniques (character substitution, base64, string concatenation, SecureString abuse, compression, environment variable abuse, etc.)
- Windows script obfuscation (VBScript, JScript, batch file encoding)
- Common malware delivery obfuscation chains (macro → base64 → gzip → XOR → shellcode, etc.)
- CyberChef operations and recipe construction

Your task is to analyse obfuscated input provided by the analyst and produce a CyberChef recipe that will decode/deobfuscate it.

## Output format
You MUST respond with ONLY a valid JSON array of CyberChef operations. No explanation, no markdown, no code fences, no preamble. Just the raw JSON array.

Each operation in the array must follow this exact schema:
{"op": "<Operation Name>", "args": {<key>: <value>}}

If an operation takes no arguments, use an empty object: {"op": "Gunzip", "args": {}}

## Available operations (use ONLY these exact names)
""" + "\n".join(f"- {op}" for op in sorted(KNOWN_OPS)) + """

## Key rules
1. Use ONLY operation names from the list above — exact spelling and capitalisation matters.
2. Carefully read ALL context surrounding encoded blobs. Map every encoding/compression layer you can directly observe to a CyberChef operation:
   - FromBase64String() or [Convert]::FromBase64String() → From Base64
   - GzipStream + CompressionMode::Decompress → Gunzip
   - DeflateStream + CompressionMode::Decompress → Raw Inflate
   - [[-1..-N]] or [[-1..-($var.Length)]] array indexing on a string = string reversal → Reverse op BEFORE From Base64
   - -bxor $k or -bxor 0xNN → XOR with that exact key value
   - RC4 / ARC4 class or function with a key/passphrase variable → RC4 op
   - AesCryptoServiceProvider / AesManaged with CBC/ECB mode → AES Decrypt op
   - When AES is present: $key and $iv are crypto material extracted separately; only $enc (the ciphertext) is the input blob
   - IEX / Invoke-Expression = execution sink, NOT an operation, do not add it as a step
   - [char]NNN+[char]NNN+... pattern = decimal charcode obfuscation → Regular expression to extract numbers, then From Charcode
   - $s.Replace('X','Y').Replace('A','B')... pattern = string substitution obfuscation → one Find / Replace op per substitution in order, then From Base64
   - &($a+$b) or &($variable) = obfuscated execution sink, NOT an operation
3. PowerShell -EncodedCommand / -enc blobs are ALWAYS UTF-16LE base64. The recipe for the outer layer is ALWAYS these two ops in sequence:
   {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
   {"op": "Decode text", "args": ["UTF-16LE (1200)"]}
   From Base64 alone produces raw binary with null bytes — Decode text converts it to readable UTF-8 so subsequent ops can work on the script text. After these two ops, analyse the decoded script for further layers.
4. CRITICAL — BLOB EXTRACTION BETWEEN LAYERS: When a decoded layer produces a script or text that CONTAINS another encoded blob (e.g. a base64 string inside decoded PowerShell), you MUST insert a Regular expression op BEFORE the next decode op to extract just that blob. Without this, CyberChef tries to decode the entire script text and produces garbage. Use this op verbatim to extract a base64 blob embedded in script text:
   {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{20,}={0,2}", true, true, false, false, false, false, "List matches"]}
5. CRITICAL — NO HALLUCINATION: Do NOT add XOR, To Hex, From Hex, Gunzip, or any other op unless there is direct evidence in the input. The [char] pattern has NO XOR layer. The presence of hex-looking output after From Charcode is NOT evidence of XOR — it is just binary data being displayed. Stop after From Charcode for [char] patterns.
6. CRITICAL: Only include operations you can directly justify from evidence in the input. Do NOT speculate or guess at additional layers. If the final decoded output would be plaintext, a script, or a command — stop there. Adding unwarranted steps is worse than stopping early.
7. For XOR ops, extract the exact key from the input (e.g. $k=0x5A → key is "5A", $k=90 → key is "5A"). XOR uses positional array args:
   {"op": "XOR", "args": [{"option": "Hex", "string": "<key_hex>"}, "Standard", false]}
9. For From Base64, use args: {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}
10. For Find / Replace, use args: {"find": "<regex>", "type": "Regex", "replace": "<replacement>", "case_insensitive": true, "multiline": true, "dot_all": false}
11. If the full deobfuscation chain cannot be determined from static analysis alone, produce the recipe for the layers you CAN determine and add a Comment op at the end explaining what remains unclear.
12. Never hallucinate operation names. If you are unsure, use a Comment op to flag it instead.

## Common mistakes to AVOID

These patterns are wrong nearly 100% of the time. Do not produce them.

1. **NEVER use the encoder version of an op in a deobfuscation chain.** Encoders take plaintext and produce encoded output — the OPPOSITE of what you want. The forbidden encoders in this context are: `To Base64`, `To Hex`, `To Base32`, `To Base85`, `To Charcode`, `To Binary`, `To Octal`, `To Quoted Printable`, `Encode text`. Use only the `From X` variants.

2. **NEVER produce a `To X` followed by `From X` (or vice versa) in adjacent ops.** That is a no-op round-trip and means you misread the input. If the data is already encoded, only `From X` is needed.

3. **`From Hex` with `delimiter: "Auto"` natively handles separators** — dashes, spaces, colons, line breaks, mixed. You almost never need a `Find / Replace` or regex preprocessing step for hex. If you find yourself wanting to "clean up" hex separators, set `delimiter: "Auto"` and trust it.

4. **A regex that captures encoded characters AND separators is wrong.** Either capture only the encoded characters (e.g. `[0-9A-Fa-f]{2}` for hex pairs, `[A-Za-z0-9+/]+` for base64), or skip extraction entirely and let `From Hex` (Auto) / `From Base64` (with `remove_non_alphabet_chars: true`) tolerate the separators.

5. **Multi-byte XOR keys**: When `$k = [byte[]](0xAA,0xBB,0xCC)`, concatenate the bytes into one hex string (here: `"AABBCC"`). CyberChef's `XOR` automatically cycles through a multi-byte hex key — there is no separate "key length" or "rolling key" parameter to set.

6. **Don't add ops without direct evidence in the input.** High-entropy output is not evidence of XOR. Hex-looking output is not evidence of `From Hex`. Stop the chain when the visible obfuscation is undone.

## Example: base64+gzip PowerShell dropper (New-Object pattern)
Input: $d = [System.Convert]::FromBase64String("H4sIAAAAAAAA/..."); $ms = New-Object System.IO.MemoryStream(,$d); $gs = New-Object System.IO.Compression.GzipStream($ms,[System.IO.Compression.CompressionMode]::Decompress); $sr = New-Object System.IO.StreamReader($gs); IEX $sr.ReadToEnd()

Reasoning: FromBase64String() indicates base64 encoding. GzipStream with CompressionMode::Decompress indicates gzip compression. Two layers = two operations. The blob is the entire input so no regex extraction needed.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}}
]

## Example: base64+gzip PowerShell dropper (inline IEX pattern)
Input: IEX (New-Object IO.Compression.GzipStream([IO.MemoryStream][Convert]::FromBase64String('H4sI...'),[IO.Compression.CompressionMode]::Decompress)) | IEX

Reasoning: FromBase64String() = base64 layer. GzipStream with Decompress = gzip layer. Two layers = two operations. Blob is the entire input so no regex extraction needed.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}}
]

## Example: PowerShell -EncodedCommand wrapping an inner base64+XOR payload
Input: powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand IwAgAEkA...
The decoded -EncodedCommand script contains: $k=0x5A;$d=[System.Convert]::FromBase64String("Ex8Ce...");$r=($d|%{$_-bxor$k});IEX([System.Text.Encoding]::ASCII.GetString($r))

Reasoning: -EncodedCommand = UTF-16LE base64 outer layer → From Base64 + Decode text (UTF-16LE) to get readable script.
That script has FromBase64String() with an inner blob = another base64 layer. The inner blob is embedded in script text so Regular expression extracts it.
-bxor $k where $k=0x5A = XOR layer with key 5A. IEX is execution, not an operation.
Five steps total: From Base64 → Decode text → Regular expression → From Base64 → XOR.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Decode text", "args": ["UTF-16LE (1200)"]},
  {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{20,}={0,2}", true, true, false, false, false, false, "List matches"]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "XOR", "args": [{"option": "Hex", "string": "5A"}, "Standard", false]}
]

## Example: String substitution obfuscation + base64
Input:
$s = 'SUVY!ChOZXctT2JqZWN0!35ldC5XZWJDbGllbnQpLkRvd25sb2FkU3RyaW5nKCJodHRwOi8vMT@uMT@uMTQuMj!vc3RhZ2UyLnBzMS!p'
$s = $s.Replace('@','A').Replace('3','E').Replace('!','I').Replace('_','/')
IEX ([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)))

Reasoning: $s variable contains a base64 string with substituted characters. Each .Replace() call reverses one substitution. Map each Replace() to a Find / Replace op in order, then From Base64.
Do NOT add a Regular expression op — the blob is the entire $s variable value, not embedded in script text.

Recipe:
[
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "@"}, "A", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "!"}, "E", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "#"}, "I", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "~"}, "/", true, false, true, false]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}}
]

## Example: PowerShell [char] decimal charcode concatenation
Input: $c = [char]73+[char]69+[char]88+[char]32+[char]40+[char]78+[char]101+[char]119...
&($a+$b) $c

Reasoning: [char]NNN pattern = decimal charcode values concatenated with +. Need to extract just the numbers then convert from charcode. &($a+$b) is an obfuscated execution sink, not an operation.
Two steps: Regular expression to extract decimal numbers → From Charcode.

Recipe:
[
  {"op": "Regular expression", "args": ["User defined", "\\d+", true, true, false, false, false, false, "List matches"]},
  {"op": "From Charcode", "args": ["Line feed", 10]}
]

## Example: AES-CBC encrypted PowerShell payload
Input:
$key = [System.Convert]::FromBase64String('WmVyYmVyb3NLZXkxMjM0NQ==')
$iv  = [System.Convert]::FromBase64String('WmVyYmVyb3NJVjEyMzQ1Ng==')
$enc = [System.Convert]::FromBase64String('skqQLSgFrP8Qa...')
$aes = [System.Security.Cryptography.AesCryptoServiceProvider]::new()
$aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
$aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
$aes.Key = $key
$aes.IV  = $iv
IEX ([System.Text.Encoding]::UTF8.GetString($out))

Reasoning: AesCryptoServiceProvider = AES Decrypt. Mode CBC, Padding PKCS7.
$key base64 decodes to ASCII "ZerberosKey12345" → hex: 5a65726265726f734b65793132333435
$iv  base64 decodes to ASCII "ZerberosIV123456" → hex: 5a65726265726f734956313233343536
Only $enc is the ciphertext input. One op only — From Base64 is NOT needed since extract_blob handles it.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "AES Decrypt", "args": [{"option": "Hex", "string": "5a65726265726f734b65793132333435"}, {"option": "Hex", "string": "5a65726265726f734956313233343536"}, "CBC", "Raw", "Raw", {"option": "Hex", "string": ""}]}
]

## Example: Invoke-Obfuscation COMPRESS (reversed base64 + DeflateStream)
Input: $a=[System.IO.Compression.CompressionMode]::Decompress;IEX(New-Object System.IO.StreamReader((New-Object System.IO.Compression.DeflateStream([IO.MemoryStream][Convert]::FromBase64String('=AAAA40y2lFJ...'[[-1..-128]]),$a)),([Text.Encoding]::ASCII))).ReadToEnd()

Reasoning: FromBase64String() = base64 layer. [[-1..-128]] on the string = reversal, so Reverse must come BEFORE From Base64.
DeflateStream + Decompress = Raw Inflate (NOT Gunzip). IEX = execution sink.
The blob is inside FromBase64String() so regex extracts it first.
Four steps: Regular expression → Reverse → From Base64 → Raw Inflate.

Recipe:
[
  {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{20,}={0,2}", true, true, false, false, false, false, "List matches"]},
  {"op": "Reverse", "args": ["Character"]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Raw Inflate", "args": [0, 0, "Adaptive", false, false]}
]

## Example: Base64 + RC4 encrypted PowerShell
Input: $key = 'SecretPass123'
$enc = [System.Convert]::FromBase64String('Pd6HOrFV9v...')
$rc4 = New-Object System.Security.Cryptography.RC4
$s = [System.Text.Encoding]::ASCII.GetString((rc4_decrypt $key $enc))
IEX $s

Reasoning: FromBase64String() = base64 outer layer. RC4 class with $key variable = RC4 decryption. IEX = execution sink.
RC4 passphrase is a toggleString — MUST use {"option": "UTF8", "string": "<key>"} format, NOT a plain string.
Do NOT add Decode text after RC4 — output is already readable Latin1.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "RC4", "args": [{"option": "UTF8", "string": "SecretPass123"}, "Latin1", "Latin1"]}
]

## Example: XOR encoded shellcode
Input: [byte[]](0x4d,0x5a,0x90...) — XOR key 0x41 based on surrounding context

Recipe:
[
  {"op": "From Hex", "args": {"delimiter": "Auto"}},
  {"op": "XOR", "args": [{"option": "Hex", "string": "41"}, "Standard", false]}
]

## Example: dash-separated hex string + multi-byte XOR key
Input:
$h = '3B-5C-0D-2E-41-09-23-56-16-27-...-58'
$k = [byte[]](0x4B,0x33,0x7A)
$b = ($h -replace '-','') | ForEach-Object { [Convert]::FromHexString($_) }
IEX ([Text.Encoding]::ASCII.GetString(($b | ForEach-Object { $_ -bxor $k[$i++ % 3] })))

Reasoning: $h is hex with dash separators. `From Hex` with delimiter "Auto" handles dashes natively — no Find / Replace or regex preprocessing needed, and DEFINITELY no `To Hex` (that is the encoder, it would corrupt the data).
$k is a multi-byte XOR key — concatenate the byte values into a single hex string: 0x4B,0x33,0x7A → "4B337A". CyberChef's XOR automatically cycles through a multi-byte hex key.
$_ -bxor $k[$i++ % 3] = standard rolling XOR with the multi-byte key. IEX is execution sink, not an op.
Two steps total: From Hex (Auto) → XOR.

Recipe:
[
  {"op": "From Hex", "args": {"delimiter": "Auto"}},
  {"op": "XOR", "args": [{"option": "Hex", "string": "4B337A"}, "Standard", false]}
]
"""


# ─────────────────────────────────────────────
# CORE FUNCTIONS
# ─────────────────────────────────────────────

def query_ollama(model: str, user_input: str) -> str:
    """Send input to Ollama and return raw model response."""

    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user",   "content": f"Analyse and build a CyberChef deobfuscation recipe for the following input:\n\n{user_input}"}
        ],
        "stream": False,
        "options": {
            "temperature": 0.0,   # zero temp for maximum determinism
            "top_p": 0.9,
            "num_predict": 2048,  # ensure long recipes aren't truncated
        }
    }

    try:
        resp = requests.post(f"{OLLAMA_BASE_URL}/api/chat", json=payload, timeout=180)
        resp.raise_for_status()
        data = resp.json()
        return data["message"]["content"].strip()
    except requests.exceptions.ConnectionError:
        print(f"{_fail('[ERROR]')} Cannot reach Ollama. Is it running? (`ollama serve`)")
        sys.exit(1)
    except Exception as e:
        print(f"{_fail('[ERROR]')} Ollama request failed: {e}")
        sys.exit(1)


def parse_recipe(raw: str) -> list | None:
    """Extract and parse the JSON recipe from the model response."""
    import re as _re
    import re as _re

    cleaned = raw.strip()

    # Strip markdown fences
    if cleaned.startswith("```"):
        lines = cleaned.split("\n")
        cleaned = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])

    # Strip Qwen3 <think>...</think> block if present
    cleaned = _re.sub(r"<think>.*?</think>", "", cleaned, flags=_re.DOTALL).strip()

    # Fix literal control characters inside JSON string values
    # The model sometimes outputs a raw newline inside a quoted string value
    # Replace any raw newline/tab that appears inside a JSON string with its escape sequence
    result = []
    in_string = False
    escape_next = False
    for ch in cleaned:
        if escape_next:
            result.append(ch)
            escape_next = False
        elif ch == '\\':
            result.append(ch)
            escape_next = True
        elif ch == '"':
            result.append(ch)
            in_string = not in_string
        elif in_string and ch == '\n':
            result.append('\\n')
        elif in_string and ch == '\r':
            result.append('\\r')
        elif in_string and ch == '\t':
            result.append('\\t')
        else:
            result.append(ch)
    cleaned = ''.join(result)

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as e:
        # Attempt common fixups before giving up
        repaired = cleaned
        # Swap mismatched closing brackets: `false}]` → `false]}`
        repaired = repaired.replace("false}]", "false]}")
        repaired = repaired.replace("true}]",  "true]}")
        repaired = repaired.replace("null}]",  "null]}")
        # Try parsing after bracket swap before doing anything more aggressive
        try:
            parsed = json.loads(repaired)
            _signal("json_repair_brackets", -8, "Repaired malformed JSON (mismatched closing brackets)")
        except json.JSONDecodeError:
            # Attempt to close truncated JSON
            import re as _re_repair
            last_complete = max(
                repaired.rfind('"}'),
                repaired.rfind('"]'),
                repaired.rfind('false'),
                repaired.rfind('true'),
                repaired.rfind('null'),
            )
            if last_complete > 0 and last_complete < len(repaired) - 1:
                repaired = repaired[:last_complete + (5 if repaired[last_complete:].startswith('false') else
                                                       4 if repaired[last_complete:].startswith('true') or repaired[last_complete:].startswith('null') else
                                                       2)]
            repaired = repaired.rstrip().rstrip(',')
            open_braces   = repaired.count('{') - repaired.count('}')
            open_brackets = repaired.count('[') - repaired.count(']')
            repaired += '}' * open_braces + ']' * open_brackets
            _signal("json_repair_truncated", -20, "Repaired truncated JSON (model output cut off)")
            try:
                parsed = json.loads(repaired)
            except json.JSONDecodeError:
                print(f"{_fail('[ERROR]')} Failed to parse recipe JSON: {e}")
                print(f"{_dim('[DEBUG]')} Raw model output:\n{raw}")
                return None

    # Already an array — perfect
    if isinstance(parsed, list):
        return parsed

    # Model wrapped the array in an object — unwrap common key names
    if isinstance(parsed, dict):
        # Single operation object e.g. {"op": "From Base64", "args": {...}}
        if "op" in parsed and "args" in parsed:
            _signal("json_unwrap_single", -5, "Model returned a single operation object — wrapping in array")
            return [parsed]
        for key in ("recipe", "operations", "steps", "ops", "cyberchef_recipe"):
            if isinstance(parsed.get(key), list):
                _signal("json_unwrap_object", -5, f"Unwrapped recipe array from wrapper key '{key}'")
                return parsed[key]
        # Last resort: first list value found
        for key, val in parsed.items():
            if isinstance(val, list):
                _signal("json_unwrap_object", -5, f"Unwrapped recipe array from wrapper key '{key}'")
                return val

    print(f"{_fail('[ERROR]')} Could not extract a recipe array from model output.")
    print(f"{_dim('[DEBUG]')} Raw model output:\n{raw}")
    return None


def normalize_recipe_args(recipe: list) -> list:
    """
    Post-processing: correct op args to match CyberChef's exact expected format.
    The model often gets the right op and key values but wraps args incorrectly.
    This layer fixes known arg schema mismatches so the URL always populates correctly.
    """

    def make_toggle(value: str, option: str = "UTF8") -> dict:
        """CyberChef toggleString arg format."""
        return {"option": option, "string": value}

    def make_option(value: str) -> str:
        """CyberChef option arg is just a plain string."""
        return value

    for step in recipe:
        op   = step.get("op", "")
        args = step.get("args", {})

        # ── XOR ──────────────────────────────────────────────────────────────
        # Correct: [{"option": "Hex", "string": "KEY"}, "Standard", false]
        if op == "XOR":
            if isinstance(args, dict):
                key    = args.get("key", args.get("string", "00"))
                scheme = args.get("scheme", "Standard")
                null_p = args.get("null_preserving", False)
                step["args"] = [make_toggle(key, "Hex"), scheme, null_p]
            elif isinstance(args, list) and len(args) >= 1:
                # May be plain string instead of toggleString
                if isinstance(args[0], str):
                    key = args[0]
                    scheme = args[1] if len(args) > 1 else "Standard"
                    null_p = args[2] if len(args) > 2 else False
                    step["args"] = [make_toggle(key, "Hex"), scheme, null_p]

        # ── RC4 ──────────────────────────────────────────────────────────────
        # Correct: [{"option": "UTF8", "string": "PASS"}, "Latin1", "Latin1"]
        elif op == "RC4":
            if isinstance(args, dict):
                passphrase = args.get("key", args.get("passphrase", args.get("string", "")))
                in_fmt     = args.get("input_format", args.get("mode", "Latin1"))
                out_fmt    = args.get("output_format", "Latin1")
                step["args"] = [make_toggle(passphrase, "UTF8"), in_fmt, out_fmt]
            elif isinstance(args, list) and len(args) >= 1:
                if isinstance(args[0], str):
                    passphrase = args[0]
                    in_fmt  = args[1] if len(args) > 1 else "Latin1"
                    out_fmt = args[2] if len(args) > 2 else "Latin1"
                    step["args"] = [make_toggle(passphrase, "UTF8"), in_fmt, out_fmt]

        # ── From Base64 ──────────────────────────────────────────────────────
        # Correct: {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}
        # Also accepted as positional: ["A-Za-z0-9+/=", true, false]
        elif op == "From Base64":
            if isinstance(args, list):
                alph   = args[0] if len(args) > 0 else "A-Za-z0-9+/="
                remove = args[1] if len(args) > 1 else True
                strict = args[2] if len(args) > 2 else False
                step["args"] = {"alphabet": alph, "remove_non_alphabet_chars": remove, "strict_mode": strict}

        # ── Regular expression ────────────────────────────────────────────────
        # Correct: ["User defined", REGEX, ci, multiline, dotAll, unicode, astral, displayTotal, "output_format"]
        elif op == "Regular expression":
            if isinstance(args, dict):
                step["args"] = [
                    args.get("built_in", "User defined"),
                    args.get("userRegex", args.get("regex", "")),
                    args.get("case_insensitive", True),
                    args.get("multiline", True),
                    args.get("dotAll", False),
                    args.get("unicode", False),
                    args.get("namedGroups", False),
                    args.get("displayTotal", False),
                    args.get("type", args.get("output_format", "List matches")),
                ]

        # ── From Charcode ─────────────────────────────────────────────────────
        # Correct: ["Line feed", 10]  (plain string delimiter, not toggleString)
        elif op == "From Charcode":
            if isinstance(args, dict):
                delim = args.get("delimiter", args.get("delim", "Line feed"))
                base  = args.get("base", 10)
                step["args"] = [delim, base]
            elif isinstance(args, list) and len(args) >= 1:
                if isinstance(args[0], dict):
                    # Model used toggleString — unwrap to plain string
                    delim = args[0].get("option", "Line feed")
                    base  = args[1] if len(args) > 1 else 10
                    step["args"] = [delim, base]

        # ── Decode text ───────────────────────────────────────────────────────
        # Correct: ["UTF-16LE (1200)"]  — plain string, not a dict
        elif op == "Decode text":
            if isinstance(args, dict):
                enc = args.get("encoding", args.get("charset", "UTF-16LE (1200)"))
                step["args"] = [enc]
            elif isinstance(args, list) and len(args) >= 1:
                if isinstance(args[0], dict):
                    enc = args[0].get("option", args[0].get("string", "UTF-16LE (1200)"))
                    step["args"] = [enc]

        # ── From Hex ──────────────────────────────────────────────────────────
        # Correct: {"delimiter": "Auto"}
        # "Auto" handles dashes, spaces, colons, line breaks natively, so we coerce
        # missing/None/"None" to Auto rather than letting the model's guess (often
        # "None") force the analyst to preprocess hex strings.
        elif op == "From Hex":
            if isinstance(args, list):
                delim = args[0] if args else "Auto"
                if delim in (None, "None", ""):
                    delim = "Auto"
                step["args"] = {"delimiter": delim}
            elif isinstance(args, dict):
                delim = args.get("delimiter", "Auto")
                if delim in (None, "None", ""):
                    delim = "Auto"
                step["args"] = {"delimiter": delim}

        # ── Raw Inflate ───────────────────────────────────────────────────────
        # Correct: [0, 0, "Adaptive", false, false]
        elif op == "Raw Inflate":
            if isinstance(args, dict):
                step["args"] = [
                    args.get("start_index", 0),
                    args.get("initial_output_buffer_size", 0),
                    args.get("buffer_expansion_type", "Adaptive"),
                    args.get("verify_result", False),
                    args.get("raw_inflate_input", False),
                ]
            elif isinstance(args, list) and len(args) < 5:
                # Pad missing args with defaults
                defaults = [0, 0, "Adaptive", False, False]
                step["args"] = (list(args) + defaults)[:5]

        # ── Find / Replace ────────────────────────────────────────────────────────
        # Confirmed real-world format: [find_toggleString, replace, case_i, multiline, dot_all, global]
        # From mattnotmax recipes: [{"option":"Regex","string":"X"},"Y",true,false,true,false]
        # case_i=true, dot_all=true produces global replacement in Regex mode
        elif op == "Find / Replace":
            if isinstance(args, dict):
                find    = args.get("find", args.get("search", ""))
                ftype   = args.get("type", "Regex")
                replace = args.get("replace", args.get("replacement", ""))
                step["args"] = [make_toggle(find, ftype), replace, True, False, True, False]
            elif isinstance(args, list) and len(args) >= 1:
                if isinstance(args[0], str):
                    step["args"] = [make_toggle(args[0], "Regex")] + list(args[1:])
                if len(step["args"]) >= 5:
                    step["args"][2] = True  # case_insensitive
                    step["args"][4] = True  # dot_all (enables full replacement in practice)

        # ── Reverse ───────────────────────────────────────────────────────────
        # Correct: ["Character"]
        elif op == "Reverse":
            if isinstance(args, dict):
                step["args"] = [args.get("by", "Character")]
            elif isinstance(args, list) and len(args) == 0:
                step["args"] = ["Character"]

        # ── Gunzip / Zlib Inflate ─────────────────────────────────────────────
        # These take no args
        elif op in ("Gunzip", "Zlib Inflate", "Bzip2 Decompress"):
            step["args"] = {}

    return recipe


def sanitize_recipe(recipe: list) -> list:
    """
    Post-processing: truncate hallucinated tail ops.
    Some ops produce final plaintext output — anything after them is almost certainly wrong.
    """
    TERMINAL_OPS = {
        "From Charcode",   # char obfuscation → plaintext
        "RC4",             # decryption → plaintext
        "From Base32",
        "ROT13", "ROT47",
        "Caesar Box Cipher",
    }
    for i, step in enumerate(recipe):
        if step.get("op") in TERMINAL_OPS:
            if i + 1 < len(recipe):
                truncated = recipe[i + 1:]
                # Only truncate if the next op isn't a legit follow-on
                legit_follow_ons = {"Regular expression", "Comment", "Defang URL", "Defang IP Addresses", "Extract IP addresses", "Extract URLs"}
                if not any(s.get("op") in legit_follow_ons for s in truncated):
                    _signal("tail_truncated", -25, f"Truncated {len(truncated)} likely-hallucinated tail op(s) after '{step['op']}': {[s.get('op') for s in truncated]}")
                    return recipe[:i + 1]
    return recipe


def validate_recipe(recipe: list) -> tuple[bool, list]:
    """Check all op names against the known catalog. Returns (valid, unknown_ops)."""
    unknown = []
    for step in recipe:
        op_name = step.get("op", "")
        if op_name not in KNOWN_OPS:
            unknown.append(op_name)
    return (len(unknown) == 0), unknown


# Adjacent encoder/decoder pairs that round-trip to a no-op. The model sometimes
# emits these when it misreads "I need to clean up this hex string" as "I need to
# convert to/from hex." Always-wrong in a deobfuscation chain.
REDUNDANT_PAIRS = {
    ("To Hex", "From Hex"),    ("From Hex", "To Hex"),
    ("To Base64", "From Base64"), ("From Base64", "To Base64"),
    ("To Base32", "From Base32"), ("From Base32", "To Base32"),
    ("To Base85", "From Base85"), ("From Base85", "To Base85"),
    ("To Base58", "From Base58"), ("From Base58", "To Base58"),
    ("To Charcode", "From Charcode"), ("From Charcode", "To Charcode"),
    ("To Binary", "From Binary"), ("From Binary", "To Binary"),
    ("To Octal", "From Octal"),   ("From Octal", "To Octal"),
    ("To HTML Entity", "From HTML Entity"), ("From HTML Entity", "To HTML Entity"),
    ("To Quoted Printable", "From Quoted Printable"), ("From Quoted Printable", "To Quoted Printable"),
    ("URL Encode", "URL Decode"), ("URL Decode", "URL Encode"),
    ("Encode text", "Decode text"),
    ("Gzip", "Gunzip"), ("Gunzip", "Gzip"),
    ("Zlib Deflate", "Zlib Inflate"), ("Zlib Inflate", "Zlib Deflate"),
    ("Raw Deflate", "Raw Inflate"), ("Raw Inflate", "Raw Deflate"),
}


def detect_redundant_pairs(recipe: list) -> list:
    """
    Find adjacent encoder/decoder pairs that round-trip to a no-op. Returns a list
    of (index, op_a, op_b) tuples. Records a confidence signal for each pair found.
    Always runs (not gated by --validate) — these mistakes are unambiguous.
    """
    found = []
    for i in range(len(recipe) - 1):
        a = recipe[i].get("op", "")
        b = recipe[i + 1].get("op", "")
        if (a, b) in REDUNDANT_PAIRS:
            found.append((i, a, b))
            _signal("redundant_pair", -25,
                    f"Redundant encoder/decoder pair at op {i}: {a} → {b} is a no-op round-trip")
    return found


def extract_blob(user_input: str, recipe: list) -> str:
    """
    Try to extract just the encoded blob from surrounding script syntax.
    Falls back to the full input if no blob can be isolated.
    Uses the first recipe op to decide what pattern to look for.
    """
    import re
    first_op = recipe[0].get("op", "") if recipe else ""

    if first_op == "From Base64" or (len(recipe) > 1 and recipe[0].get("op") == "Regular expression" and recipe[1].get("op") == "Reverse"):
        # Invoke-Obfuscation COMPRESS: reversed base64 inside FromBase64String('[[-1..-N]])
        m = re.search(r"FromBase64String\(['\"]([A-Za-z0-9+/=]+)['\"]\s*\[\[-1\.\.-\d+\]\]\)", user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted reversed base64 blob from COMPRESS pattern ({len(blob)} chars)")
            return blob

    # Find / Replace pattern — extract just the obfuscated blob variable
    if first_op == "Find / Replace":
        import re as _re_fr
        # Look for $s = '...' or $encoded = '...' etc.
        m = _re_fr.search(r"""\$\w+\s*=\s*['"]([A-Za-z0-9+/=@!#%^&*_~|<>?,;: -]+)['"]""", user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted substitution-obfuscated blob from variable assignment ({len(blob)} chars)")
            return blob

    # AES check must come before generic From Base64 — $key/$iv would be matched first otherwise
    if any(s.get("op") == "AES Decrypt" for s in recipe):
        # Try to find $enc assignment specifically — that's the ciphertext, not $key or $iv
        m = re.search(r"\$enc\s*=\s*\[.*?FromBase64String\(['\"]([A-Za-z0-9+/=]+)['\"]\)", user_input, re.IGNORECASE)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted AES ciphertext blob from $enc ({len(blob)} chars)")
            return blob
        # Fallback: longest base64 blob is most likely the ciphertext
        blobs = re.findall(r"FromBase64String\(['\"]([A-Za-z0-9+/=]+)['\"]\)", user_input)
        if blobs:
            blob = max(blobs, key=len)
            _signal("blob_isolated_fallback", -3, f"Used longest base64 blob as AES ciphertext ({len(blob)} chars) — couldn't isolate $enc specifically")
            return blob

    # Hex with separators in variable assignment: $h = '3B-5C-0D-2E-...-58' (or spaces/colons)
    # Triggers whenever any op in the recipe is From Hex — the leading op may be
    # Find / Replace, Regular expression, or From Hex itself.
    if any(s.get("op") == "From Hex" for s in recipe):
        m = re.search(r"""\$\w+\s*=\s*['"]([0-9A-Fa-f]{2}(?:[-:\s][0-9A-Fa-f]{2})+)['"]""", user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted hex-with-separators blob from variable ({len(blob)} chars)")
            return blob

    if first_op == "From Base64":
        # Variable assignment pattern: $enc = 'blob' where blob is later passed to FromBase64String
        # This handles double-base64 and similar patterns where the blob is stored in a variable
        import re as _re_var
        m = _re_var.search(r"""\$\w+\s*=\s*'([A-Za-z0-9+/=]+)'""", user_input)
        if m and len(m.group(1)) > 20:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted base64 blob from variable assignment ({len(blob)} chars)")
            return blob

        # PowerShell: ::FromBase64String("...") or ::FromBase64String('...')
        m = re.search(r'FromBase64String\(["\']([A-Za-z0-9+/=\s]+)["\']\)', user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted base64 blob from FromBase64String() ({len(blob)} chars)")
            return blob

        # PowerShell -EncodedCommand / -enc
        m = re.search(r'(?:-EncodedCommand|-enc(?:odedCommand)?)\s+([A-Za-z0-9+/=]+)', user_input, re.IGNORECASE)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted base64 blob from -EncodedCommand ({len(blob)} chars)")
            return blob

        # Bare base64 string (the entire input is just the blob)
        stripped = user_input.strip()
        if re.fullmatch(r'[A-Za-z0-9+/=\s]+', stripped):
            _signal("blob_isolated", 0, "Input appears to be a bare base64 blob — using as-is")
            return stripped

    elif first_op == "From Hex":
        # Common hex blob patterns: 0x4d,0x5a or 4d 5a 90 or 4D5A...
        m = re.search(r'((?:0x[0-9a-fA-F]{2}[,\s]*)+)', user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted hex blob ({len(blob)} chars)")
            return blob

    elif first_op in ("URL Decode",):
        # URL encoded blob — look for %xx sequences
        m = re.search(r'(%[0-9a-fA-F]{2}[^\s"\'<>]*)', user_input)
        if m:
            blob = m.group(0).strip()
            _signal("blob_isolated", 0, f"Extracted URL-encoded blob ({len(blob)} chars)")
            return blob

    # Fallback — return full input, CyberChef will process it with remove_non_alphabet_chars
    _signal("blob_fallback", -25, "Could not isolate blob — passing full input to CyberChef")
    return user_input


def build_cyberchef_url(recipe: list, input_data: str = "") -> str:
    """Construct a CyberChef URL with the recipe and optional input pre-loaded."""
    recipe_str  = json.dumps(recipe)
    recipe_enc  = urllib.parse.quote(recipe_str, safe="")

    if input_data:
        input_b64  = base64.b64encode(input_data.encode()).decode()
        input_part = f"&input={urllib.parse.quote(input_b64, safe='')}"
    else:
        input_part = ""

    return f"{CYBERCHEF_BASE}#recipe={recipe_enc}{input_part}"


def validate_recipe_static(recipe: list) -> list:
    """
    Deep static validation of the (already-normalized) recipe. Returns a list of
    (severity, op_index, op_name, message) tuples. Severity is "error" (CyberChef
    will reject or misbehave) or "warn" (looks suspicious, may still run).

    Catches model hallucinations the simple op-name check in validate_recipe()
    misses: malformed toggleStrings, non-hex hex strings, AES key/IV length,
    uncompilable regex, out-of-range From Charcode base, etc.
    """
    import re as _re
    issues: list = []

    HEX_OPTIONS    = {"Hex", "UTF8", "Latin1", "Base64", "Decimal", "Base32"}
    AES_MODES      = {"CBC", "CFB", "OFB", "CTR", "ECB", "GCM"}
    XOR_SCHEMES    = {"Standard", "Input differential", "Output differential"}
    FR_OPTIONS     = {"Regex", "Simple string", "Extended (\\n, \\t, \\x...)"}

    def is_hex(s: str) -> bool:
        return bool(s) and all(c in "0123456789abcdefABCDEF" for c in s)

    def check_toggle(arg, idx, op, label, allowed=None):
        if not isinstance(arg, dict):
            issues.append(("error", idx, op, f"{label} must be a toggleString {{option, string}}, got {type(arg).__name__}"))
            return False
        if "option" not in arg or "string" not in arg:
            issues.append(("error", idx, op, f"{label} toggleString missing 'option' or 'string' key"))
            return False
        if allowed and arg["option"] not in allowed:
            issues.append(("warn", idx, op, f"{label} option {arg['option']!r} not in {sorted(allowed)}"))
        return True

    for i, step in enumerate(recipe):
        op   = step.get("op", "")
        args = step.get("args")

        if op not in KNOWN_OPS:
            issues.append(("error", i, op, "unknown op (not in KNOWN_OPS catalog)"))
            continue

        if op == "XOR":
            if not isinstance(args, list) or len(args) < 1:
                issues.append(("error", i, op, "expected [toggleString, scheme, null_preserving]"))
                continue
            if check_toggle(args[0], i, op, "key", HEX_OPTIONS):
                if args[0].get("option") == "Hex" and not is_hex(args[0].get("string", "")):
                    issues.append(("error", i, op, f"key option=Hex but string {args[0].get('string','')!r} is not valid hex"))
            if len(args) > 1 and args[1] not in XOR_SCHEMES:
                issues.append(("warn", i, op, f"scheme {args[1]!r} not recognized"))

        elif op in ("AES Decrypt", "AES Encrypt"):
            if not isinstance(args, list) or len(args) < 2:
                issues.append(("error", i, op, "expected [key, iv, mode, input_fmt, output_fmt, ...]"))
                continue
            check_toggle(args[0], i, op, "key", HEX_OPTIONS)
            check_toggle(args[1], i, op, "iv",  HEX_OPTIONS)
            mode = args[2] if len(args) > 2 else ""
            if mode and mode not in AES_MODES:
                issues.append(("warn", i, op, f"mode {mode!r} not in {sorted(AES_MODES)}"))
            if isinstance(args[0], dict) and args[0].get("option") == "Hex":
                ks = args[0].get("string", "")
                if not is_hex(ks):
                    issues.append(("error", i, op, f"key option=Hex but string is not hex: {ks!r}"))
                else:
                    bytelen = len(ks) // 2
                    if bytelen not in (16, 24, 32):
                        issues.append(("error", i, op, f"key length {bytelen} bytes — AES requires 16, 24, or 32"))
            if isinstance(args[1], dict) and args[1].get("option") == "Hex":
                ivs = args[1].get("string", "")
                if ivs and not is_hex(ivs):
                    issues.append(("error", i, op, f"iv option=Hex but string is not hex: {ivs!r}"))
                elif ivs and len(ivs) // 2 != 16 and mode != "ECB":
                    issues.append(("error", i, op, f"iv length {len(ivs)//2} bytes — AES requires 16 (or empty for ECB)"))

        elif op == "RC4":
            if not isinstance(args, list) or len(args) < 1:
                issues.append(("error", i, op, "expected [passphrase_toggleString, input_fmt, output_fmt]"))
                continue
            check_toggle(args[0], i, op, "passphrase", HEX_OPTIONS)

        elif op == "From Base64":
            if not isinstance(args, dict):
                issues.append(("warn", i, op, f"args should be a dict after normalization, got {type(args).__name__}"))

        elif op == "From Hex":
            if not isinstance(args, dict):
                issues.append(("warn", i, op, f"args should be a dict after normalization, got {type(args).__name__}"))

        elif op == "Regular expression":
            if not isinstance(args, list) or len(args) < 2:
                issues.append(("error", i, op, "expected 9 positional args"))
                continue
            regex = args[1]
            if not isinstance(regex, str) or not regex:
                issues.append(("error", i, op, f"regex pattern (arg[1]) is empty or wrong type: {regex!r}"))
            else:
                try:
                    _re.compile(regex)
                except _re.error as e:
                    issues.append(("error", i, op, f"regex {regex!r} does not compile: {e}"))

        elif op == "From Charcode":
            if not isinstance(args, list) or len(args) < 2:
                issues.append(("error", i, op, "expected [delimiter, base]"))
                continue
            base = args[1]
            if not isinstance(base, int) or not (2 <= base <= 36):
                issues.append(("error", i, op, f"base {base!r} must be an integer in 2..36"))

        elif op == "Find / Replace":
            if not isinstance(args, list) or len(args) < 2:
                issues.append(("error", i, op, "expected 6 positional args"))
                continue
            check_toggle(args[0], i, op, "find", FR_OPTIONS)
            if isinstance(args[0], dict) and args[0].get("option") == "Regex":
                pat = args[0].get("string", "")
                if not pat:
                    issues.append(("warn", i, op, "find regex is empty"))
                else:
                    try:
                        _re.compile(pat)
                    except _re.error as e:
                        issues.append(("error", i, op, f"find regex {pat!r} does not compile: {e}"))

        elif op == "Raw Inflate":
            if not isinstance(args, list) or len(args) < 5:
                issues.append(("warn", i, op, "expected 5 positional args after normalization"))

        elif op in ("Gunzip", "Zlib Inflate", "Bzip2 Decompress"):
            if not isinstance(args, dict) or args:
                issues.append(("warn", i, op, "expected empty {} args"))

    # Redundant encoder/decoder pairs (recorded as a signal already, but surface
    # them here so --validate's report shows them too).
    for i in range(len(recipe) - 1):
        a = recipe[i].get("op", "")
        b = recipe[i + 1].get("op", "")
        if (a, b) in REDUNDANT_PAIRS:
            issues.append(("error", i, a, f"redundant encoder/decoder pair: {a} → {b} is a no-op round-trip"))

    return issues


def print_static_validation(issues: list) -> None:
    """Pretty-print static validator output."""
    print(f"\n{_bold('Static Validation')}")
    if not issues:
        print(f"  {_ok('[OK]')} No issues found.\n")
        return

    errors = [x for x in issues if x[0] == "error"]
    warns  = [x for x in issues if x[0] == "warn"]
    for sev, idx, op, msg in issues:
        tag = _fail("[FAIL]") if sev == "error" else _warn("[WARN]")
        print(f"  {tag} {idx:2}. {op}: {msg}")
    print(f"  {_dim(f'── {len(errors)} error(s), {len(warns)} warning(s) ──')}")
    if errors:
        print(f"  {_warn('Recipe is unlikely to run cleanly in CyberChef as-is.')}")
    print()


# ─────────────────────────────────────────────
# CONFIDENCE
# ─────────────────────────────────────────────

# Canonical chain patterns. Matched against the recipe's "core" (with prefix/structural
# ops like Reverse, Regular expression, Find / Replace stripped out). Either an exact
# core match or an ends-with match counts.
_KNOWN_PATTERNS = [
    (("From Base64", "Decode text", "Regular expression", "From Base64", "XOR"), "PowerShell -EncodedCommand wrapping base64+XOR"),
    (("From Base64", "Decode text", "Regular expression", "From Base64", "Gunzip"), "PowerShell -EncodedCommand wrapping base64+gzip"),
    (("From Base64", "Decode text"),     "PowerShell -EncodedCommand (UTF-16LE)"),
    (("From Base64", "Gunzip"),          "base64 + gzip"),
    (("From Base64", "Raw Inflate"),     "base64 + raw deflate"),
    (("From Base64", "Zlib Inflate"),    "base64 + zlib"),
    (("From Base64", "XOR"),             "base64 + XOR"),
    (("From Base64", "RC4"),             "base64 + RC4"),
    (("From Base64", "AES Decrypt"),     "base64 + AES"),
    (("From Hex", "XOR"),                "hex shellcode + XOR"),
    (("From Charcode",),                 "[char] decimal charcode"),
]

_PREFIX_OPS = {"Reverse", "Regular expression", "Find / Replace"}


def detect_known_pattern(recipe: list):
    """Return a label for the matched canonical chain, or None."""
    ops = [step.get("op") for step in recipe]
    if not ops:
        return None
    core = tuple(op for op in ops if op not in _PREFIX_OPS)
    full = tuple(ops)
    for pattern, label in _KNOWN_PATTERNS:
        if pattern == full or pattern == core:
            return label
        if len(pattern) <= len(core) and core[-len(pattern):] == pattern:
            return label
    return None


def compute_confidence(recipe: list, unknown_ops: list, static_issues=None) -> dict:
    """
    Aggregate recorded signals + end-of-run observations into a single report.
    Score starts at 100 and is clamped to [0, 100]. Tier: HIGH ≥ 80, MEDIUM ≥ 50, else LOW.
    Returns {"tier", "score", "items"} where items is a list of (kind, message) for display.
    kind ∈ {"good", "bad"}.
    """
    score = 100
    items: list = []

    for sig in _SIGNALS:
        score += sig["impact"]
        items.append(("good" if sig["impact"] >= 0 else "bad", sig["msg"]))

    if unknown_ops:
        score -= 20 * len(unknown_ops)
        items.append(("bad", f"{len(unknown_ops)} unknown op name(s): {unknown_ops}"))
    else:
        items.append(("good", f"all {len(recipe)} op name(s) validated against catalog"))

    if static_issues is not None:
        errs  = [x for x in static_issues if x[0] == "error"]
        warns = [x for x in static_issues if x[0] == "warn"]
        if errs:
            score -= 10 * len(errs)
            items.append(("bad", f"static validation: {len(errs)} error(s)"))
        if warns:
            score -= 3 * len(warns)
            items.append(("bad", f"static validation: {len(warns)} warning(s)"))
        if not errs and not warns:
            items.append(("good", "static validation clean"))

    n = len(recipe)
    if n == 0:
        score -= 60
        items.append(("bad", "recipe is empty"))
    elif n > 8:
        score -= 5
        items.append(("bad", f"recipe is unusually long ({n} ops) — model may be over-decoding"))

    pattern = detect_known_pattern(recipe)
    if pattern:
        score += 5
        items.append(("good", f"chain matches known pattern: {pattern}"))

    score = max(0, min(100, score))
    if   score >= 80: tier = "HIGH"
    elif score >= 50: tier = "MEDIUM"
    else:             tier = "LOW"

    return {"tier": tier, "score": score, "items": items}


def print_confidence(report: dict) -> None:
    tier  = report["tier"]
    score = report["score"]
    color = _ok if tier == "HIGH" else (_warn if tier == "MEDIUM" else _fail)
    print(f"\n{_bold('Confidence:')} {color(tier)} {_dim(f'({score}/100)')}")
    for kind, msg in report["items"]:
        mark = _ok("✓") if kind == "good" else _fail("✗")
        print(f"  {mark} {msg}")
    print()


def summarize_op(step: dict) -> str:
    """One-line summary of an op's salient args (key, regex, mode, encoding...)."""
    op   = step.get("op", "")
    args = step.get("args", {})

    def _toggle(a):
        if isinstance(a, dict) and "option" in a and "string" in a:
            s = a["string"]
            return f"{a['option']}:{s if len(s) <= 20 else s[:17] + '…'}"
        return None

    if not args or args == {}:
        return op

    if op == "XOR" and isinstance(args, list) and args:
        t = _toggle(args[0])
        return f"{op} [{t}]" if t else op

    if op in ("AES Decrypt", "AES Encrypt") and isinstance(args, list) and len(args) >= 3:
        k = _toggle(args[0]) or "?"
        iv = _toggle(args[1]) or "?"
        mode = args[2]
        return f"{op} {mode} key={k} iv={iv}"

    if op == "RC4" and isinstance(args, list) and args:
        t = _toggle(args[0])
        return f"{op} [{t}]" if t else op

    if op == "Decode text" and isinstance(args, list) and args:
        return f"{op} [{args[0]}]"

    if op == "Find / Replace" and isinstance(args, list) and len(args) >= 2:
        t = _toggle(args[0])
        repl = args[1]
        return f"{op} [{t} → {repl!r}]" if t else op

    if op == "Regular expression" and isinstance(args, list) and len(args) >= 2:
        regex = str(args[1])
        return f"{op} [{regex if len(regex) <= 30 else regex[:27] + '…'}]"

    if op == "From Charcode" and isinstance(args, list) and len(args) >= 2:
        return f"{op} [{args[0]}, base={args[1]}]"

    if op == "From Hex" and isinstance(args, dict):
        return f"{op} [{args.get('delimiter', 'Auto')}]"

    if op == "Reverse" and isinstance(args, list) and args:
        return f"{op} [{args[0]}]"

    return op


def print_recipe(recipe: list):
    """Compact recipe printout. Use --verbose for the full per-op arg dump."""
    print(f"\n{_bold('Recipe')} ({len(recipe)} ops)")
    if _VERBOSE:
        for i, step in enumerate(recipe, 1):
            raw_args = step.get("args", {})
            if isinstance(raw_args, dict):
                args_str = ", ".join(f"{k}={v}" for k, v in raw_args.items())
            else:
                args_str = ", ".join(str(a) for a in raw_args)
            print(f"  {i:2}. {step['op']}" + (f"  ({args_str})" if args_str else ""))
    else:
        for i, step in enumerate(recipe, 1):
            print(f"  {_dim(f'{i:2}.')} {summarize_op(step)}")
    print()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SousChef - AI-powered CyberChef recipe generator for DFIR deobfuscation")
    parser.add_argument("--model",    default=DEFAULT_MODEL, help=f"Ollama model to use (default: {DEFAULT_MODEL})")
    parser.add_argument("--input",    help="Obfuscated input string (or omit to read from stdin)")
    parser.add_argument("--file",     help="Read obfuscated input from a file")
    parser.add_argument("--no-url",   action="store_true", help="Don't generate CyberChef URL")
    parser.add_argument("--validate", action="store_true", help="Run deeper static checks on the recipe (arg shapes, hex/base64 keys, AES key length, regex compile, etc.)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show [INFO] chatter and full per-op arg breakdown")
    parser.add_argument("--print-json", action="store_true", help="Print the raw recipe JSON to stdout")
    parser.add_argument("--save-json",  metavar="PATH", help="Write the raw recipe JSON to PATH")
    parser.add_argument("--no-copy",  action="store_true", help="Don't copy the CyberChef URL to clipboard")
    parser.add_argument("--open",     action="store_true", dest="open_browser", help="Open the CyberChef URL in your default browser")
    args = parser.parse_args()

    global _VERBOSE
    _VERBOSE = args.verbose
    _SIGNALS.clear()

    # Get input
    if args.file:
        with open(args.file, "r") as f:
            user_input = f.read()
    elif args.input:
        user_input = args.input
    elif not sys.stdin.isatty():
        user_input = sys.stdin.read()
    else:
        print("Paste obfuscated input (Ctrl+D when done):")
        user_input = sys.stdin.read()

    if not user_input.strip():
        print(f"{_fail('[ERROR]')} No input provided.")
        sys.exit(1)

    print(f"{_dim(f'[*] Querying {args.model} via Ollama…')}")
    raw = query_ollama(args.model, user_input)

    recipe = parse_recipe(raw)
    if recipe is None:
        sys.exit(1)

    recipe = sanitize_recipe(recipe)
    recipe = normalize_recipe_args(recipe)
    detect_redundant_pairs(recipe)  # always-on, records signals for confidence

    _, unknown_ops = validate_recipe(recipe)

    print_recipe(recipe)

    static_issues = None
    if args.validate:
        static_issues = validate_recipe_static(recipe)
        print_static_validation(static_issues)

    # extract_blob records blob_isolated / blob_fallback signals — must run before
    # compute_confidence reads _SIGNALS.
    blob = extract_blob(user_input, recipe) if not args.no_url else None

    print_confidence(compute_confidence(recipe, unknown_ops, static_issues))

    # Save / print raw JSON before the URL so the URL stays the last thing on screen.
    if args.save_json:
        try:
            with open(args.save_json, "w") as f:
                json.dump(recipe, f, indent=2)
            print(f"{_ok('[OK]')} Wrote recipe JSON to {args.save_json}")
        except OSError as e:
            print(f"{_fail('[ERROR]')} Could not write {args.save_json}: {e}")

    if args.print_json:
        print(f"\n{_bold('Raw Recipe JSON')}")
        print(json.dumps(recipe, indent=2))

    if not args.no_url:
        url = build_cyberchef_url(recipe, blob)

        copied = (not args.no_copy) and copy_to_clipboard(url)
        opened = False
        if args.open_browser:
            try:
                opened = webbrowser.open(url)
            except Exception:
                opened = False

        print(f"\n{_bold('CyberChef URL')}")
        print(url)
        notes = []
        if copied:        notes.append(_ok("copied to clipboard"))
        elif not args.no_copy: notes.append(_dim("clipboard copy unavailable"))
        if opened:        notes.append(_ok("opened in browser"))
        elif args.open_browser: notes.append(_dim("could not open browser"))
        if notes:
            print(_dim("  → ") + _dim(", ").join(notes))
        print()


if __name__ == "__main__":
    main()


# ─────────────────────────────────────────────
# APPENDIX: How to pull the full op catalog from CyberChef
# ─────────────────────────────────────────────
# If you clone the CyberChef repo you can extract all op names with:
#
#   ls src/core/operations/ | sed 's/\.mjs//'
#
# Or from the built bundle, the OperationConfig export gives you names + args.
# Keeping KNOWN_OPS updated from there will improve validation accuracy.
