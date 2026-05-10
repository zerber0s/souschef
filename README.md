# SousChef

AI-powered CyberChef recipe generator for DFIR deobfuscation. Send obfuscated input (PowerShell, shellcode, encoded payloads) to a local Ollama model and get back a browser-ready CyberChef URL with the recipe pre-loaded.

## Help menu

```
$ python3 souschef.py --help

usage: souschef.py [-h] [--model MODEL] [--cyberchef URL] [--input INPUT]
                   [--file FILE] [--no-url] [--validate] [-v] [--print-json]
                   [--save-json PATH] [--no-copy] [--open]

SousChef - AI-powered CyberChef recipe generator for DFIR deobfuscation

options:
  -h, --help        show this help message and exit
  --model MODEL     Ollama model to use (default: qwen3-coder:30b)
  --cyberchef URL   CyberChef base URL — point at a self-hosted instance for
                    air-gapped use (default: https://gchq.github.io/CyberChef/)
  --input INPUT     Obfuscated input string (or omit to read from stdin)
  --file FILE       Read obfuscated input from a file
  --no-url          Don't generate CyberChef URL
  --validate        Run deeper static checks on the recipe (arg shapes,
                    hex/base64 keys, AES key length, regex compile, etc.)
  -v, --verbose     Expand confidence-list signals to full prose and show
                    full per-op arg breakdown
  --print-json      Print the raw recipe JSON to stdout
  --save-json PATH  Write the raw recipe JSON to PATH
  --no-copy         Don't copy the CyberChef URL to clipboard
  --open            Open the CyberChef URL in your default browser
```

## Quick start

Requires Python 3.10+ and a running Ollama instance on `localhost:11434` (the default — `ollama serve` starts it). Only external Python dependency is `requests`; everything else is stdlib.

### 1. Install Ollama and pull the default model

One-time setup. See [ollama.com](https://ollama.com) for platform-specific install instructions.

```bash
ollama pull qwen3-coder:30b
```

### 2. Clone and set up a Python environment

```bash
git clone https://github.com/zerber0s/souschef.git
cd souschef
python3 -m venv .venv
source .venv/bin/activate # macOS/Linux
# .venv\Scripts\activate for Windows PowerShell
pip install -r requirements.txt
```

### 3. Run on a sample

```bash
python3 souschef.py --file path/to/payload.txt --open
```

## Examples

### Decode a file and open in browser

The typical case — point SousChef at a saved sample, have the recipe URL open in CyberChef automatically:

```bash
python3 souschef.py --file payload.ps1 --open
```

### Pipe input via stdin

Useful when chaining from other tools, e.g. extracting blobs from logs:

```bash
cat payload.ps1 | python3 souschef.py
```

### Provide a literal string inline

For one-liners or pasted snippets where you don't want to drop to a file first:

```bash
python3 souschef.py --input 'powershell -enc SQBFAFgA...'
```

### Point at a self-hosted CyberChef

For air-gapped or high-sensitivity engagements, run a local CyberChef instance and target it instead of the public host:

```bash
python3 souschef.py --cyberchef http://localhost:8000/CyberChef/ --file payload.ps1 --open
```

### Swap to a different Ollama model

Any Ollama-served model works — smaller for speed on lighter hardware, larger if you need it for deeply nested chains:

```bash
python3 souschef.py --model llama3.1:70b --file payload.ps1
```

### Emit raw recipe JSON

Skip URL generation entirely; useful for piping into other tooling or scripting integrations:

```bash
python3 souschef.py --file payload.ps1 --print-json --no-url
```

### Run extra static validation

Deeper checks beyond the default catalog lookup — arg shapes, regex compile, AES key length, etc.:

```bash
python3 souschef.py --validate --file payload.ps1
```

## Local LLM model

SousChef is built around a local Ollama backend so that obfuscated samples never leave the analyst's machine. The default model is `qwen3-coder:30b` for a few reasons:

- **Open-weight, runs entirely offline.** DFIR samples are often sensitive and shouldn't be sent to a hosted API.
- **Strong structured-output behavior.** The recipe must be valid JSON that matches CyberChef's exact positional argument format. Code-tuned models follow the schema reliably.
- **30B parameters is a practical sweet spot on Apple Silicon.** Large enough to handle the multi-layer reasoning the system prompt asks for (recognizing Empire-style wrappers, multi-byte XOR keys, ROT13 arithmetic signatures, etc.), small enough to run on an M-series Mac with ≥32GB RAM at usable speed.

You can use any Ollama-served model by passing `--model <name>`. Smaller models (7B/13B) will run on lighter hardware but with reduced accuracy on the more nested obfuscation chains. Larger models (70B+) work fine if your hardware supports them. The system prompt is agnostic to model size — it gives the same instructions and few-shot examples regardless.

To swap, just pull the model in Ollama and pass it to SousChef:

```
ollama pull <model-name>
python3 souschef.py --model <model-name> --file payload.ps1
```

## System prompt

For transparency, the exact prompt sent to the model on every run is published verbatim — see [SYSTEM_PROMPT.md](SYSTEM_PROMPT.md). It includes the available operation catalog, all key rules, the "common mistakes to avoid" guidance, and every few-shot example (worked input → reasoning → recipe walkthroughs the model pattern-matches against when generating its own recipe) the model sees. Kept in sync with the `SYSTEM_PROMPT` constant in [souschef.py](souschef.py).

## Coverage

Obfuscation techniques verified end-to-end against real or representative DFIR samples — recipe generated, recipe runs in CyberChef, output decodes to the expected next stage. Tested with `qwen3-coder:30b`; smaller models will degrade gracefully (recipe shape generally stays correct, edge cases like exact regex bounds or multi-byte XOR keys may need an analyst tweak).

- **PowerShell `-EncodedCommand` / `-enc`** — UTF-16LE base64 outer wrapper, with or without inner layers
- **PowerShell `-c '...'` with `-f` format-string + `''+''` concatenation** — meterpreter/msfvenom `psh-net` style stagers where the base64 blob is split across many concat chunks and reassembled at runtime via `-f` substitution
- **Empire-style multi-layer** — `$s1 + $s2` substitution + base64 + UTF-16LE wrapping an inner `H4sI...` base64 + gzip + single-byte XOR (key declared as `$k = 0xNN` in the decoded stager)
- **Invoke-Obfuscation COMPRESS** — reversed base64 (`[[-1..-N]]`) + DeflateStream
- **Base64 + gzip/deflate droppers** — `GzipStream` (→ Gunzip) or `DeflateStream` (→ Raw Inflate) + `Decompress`, both `New-Object` and inline `IEX(...)` patterns. Handles the `cmd /c "powershell ... \"BLOB\""` framing (escaped inner quotes) you typically see in process telemetry / Sysmon logs.
- **AES-CBC encrypted payloads** — `AesCryptoServiceProvider` / `AesManaged`, with key/IV extracted from `[Convert]::FromBase64String` assignments and converted to hex
- **RC4 encrypted payloads** — passphrase-keyed, base64-wrapped
- **ChaCha20 / Salsa20 stream-cipher payloads** — `[ChaCha20Helper]::Decrypt`, BouncyCastle `ChaChaEngine` / `Salsa20Engine`, or any `Decrypt($data, $key, $nonce)`-shaped call. Recipe uses CyberChef's `ChaCha` (or `Salsa20`) op with key/nonce as Base64 toggleStrings — no manual hex conversion needed. ChaCha20-Poly1305 AEAD uses the dedicated `ChaCha20Poly1305` op.
- **RSA-encrypted payloads** — `RSACryptoServiceProvider.Decrypt`, BouncyCastle `RsaEngine`, etc. Recipe uses `RSA Decrypt` op with the PEM private key from the source. Less common than symmetric crypto; usually seen in nation-state samples that wrap a stage-2 symmetric key in RSA.
- **Generic per-character substitution** — non-base64 char→char mapping tables handled via the `Substitute` op (custom-alphabet base64 is handled separately by `From Base64`'s `alphabet` arg, see above).
- **`[char]NNN` decimal charcode concatenation** — extract decimals via regex, then `From Charcode`
- **Decimal byte array + XOR loop + base64 + gzip** — `$a = @(N,N,N) | %{ [char]($_ -bxor $k) }` pattern; recipe is `Regex → From Charcode → XOR → From Base64 → Gunzip` (distinct from the `[char]NNN+...` concat above)
- **Hex shellcode + XOR** — including multi-byte / rolling XOR keys (`[byte[]](0xAA,0xBB,0xCC)`) and dash/space/colon-separated hex (`From Hex` with `delimiter: Auto`)
- **`.Replace().Replace()...` substitution obfuscation** — char-substituted base64 reversed by chaining `Find / Replace` ops in declaration order
- **Custom-alphabet base64** — paired `$std`/`$norm` per-character translation tables; handled via `From Base64`'s `alphabet` arg (one op, no manual Find / Replace unroll needed)
- **HTML entity encoding** — `&#NNN;`, `&#xNNN;`, named entities (`&amp;`, etc.) decoded via `From HTML Entity` in a single op
- **PowerShell string concatenation** — both plaintext (`'Do' + 'wn' + 'lo' + 'ad'`) and base64-character (handled differently — see system prompt)
- **HTTP-captured URL-encoded base64** — `%3D`/`%2F`/`%2B` percent-encoded chars, often combined with UTF-16LE + ROT13 + gzip + XOR
- **Bare ROT13'd-base64 blobs (with or without inner compression)** — pre-extracted blobs where the inner base64 was rot13'd before encoding (alphabet-indistinguishable from regular base64). The bare-blob form has no surrounding source for the model to read, so souschef Python-decodes both `b64(input)` and `b64(rot13(input))` and auto-rewrites the recipe (prepending `ROT13`, appending `Zlib Inflate` / `Gunzip` as appropriate) when the rot13'd path produces known compression / PE magic bytes. The wrapped form (with visible `+13)%26` arithmetic in surrounding PowerShell) is handled by the standard advisory `detect_missing_rot13` path

Patterns explicitly out of scope (won't be auto-decoded — analyst's next phase):
- Raw shellcode disassembly and C2 indicator extraction (use a disassembler / sandbox)
- Identifier-renaming-only obfuscation (no encoding to undo — read it through)
- Anything requiring runtime evaluation of PowerShell semantics beyond `-f` format-string and `.Replace()` chains
- **cmd.exe DOSfuscation** (Bohannon-style `^` escape + SET + delayed-expansion obfuscation) — CyberChef has no ops for cmd.exe runtime semantics. Souschef detects this pattern and emits a Comment op pointing at dedicated tools (Mandiant `cmd-deobfuscator`, `Invoke-DOSfuscation` reverser, cmd.exe sandbox)

If you have a sample that fits a category above but SousChef misreads it, the [SYSTEM_PROMPT.md](SYSTEM_PROMPT.md) few-shot for that category is the first place to look — most regressions are prompt-tuning issues, not code bugs.
