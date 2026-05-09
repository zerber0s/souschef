# SousChef

AI-powered CyberChef recipe generator for DFIR deobfuscation. Send obfuscated input (PowerShell, shellcode, encoded payloads) to a local Ollama model and get back a browser-ready CyberChef URL with the recipe pre-loaded.

## Help menu

```
$ python3 souschef.py --help

usage: souschef.py [-h] [--model MODEL] [--input INPUT] [--file FILE]
                   [--no-url] [--validate] [-v] [--print-json]
                   [--save-json PATH] [--no-copy] [--open]

SousChef - AI-powered CyberChef recipe generator for DFIR deobfuscation

options:
  -h, --help        show this help message and exit
  --model MODEL     Ollama model to use (default: qwen3-coder:30b)
  --input INPUT     Obfuscated input string (or omit to read from stdin)
  --file FILE       Read obfuscated input from a file
  --no-url          Don't generate CyberChef URL
  --validate        Run deeper static checks on the recipe (arg shapes,
                    hex/base64 keys, AES key length, regex compile, etc.)
  -v, --verbose     Show [INFO] chatter and full per-op arg breakdown
  --print-json      Print the raw recipe JSON to stdout
  --save-json PATH  Write the raw recipe JSON to PATH
  --no-copy         Don't copy the CyberChef URL to clipboard
  --open            Open the CyberChef URL in your default browser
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
- **`[char]NNN` decimal charcode concatenation** — extract decimals via regex, then `From Charcode`
- **Hex shellcode + XOR** — including multi-byte / rolling XOR keys (`[byte[]](0xAA,0xBB,0xCC)`) and dash/space/colon-separated hex (`From Hex` with `delimiter: Auto`)
- **`.Replace().Replace()...` substitution obfuscation** — char-substituted base64 reversed by chaining `Find / Replace` ops in declaration order
- **PowerShell string concatenation** — both plaintext (`'Do' + 'wn' + 'lo' + 'ad'`) and base64-character (handled differently — see system prompt)
- **HTTP-captured URL-encoded base64** — `%3D`/`%2F`/`%2B` percent-encoded chars, often combined with UTF-16LE + ROT13 + gzip + XOR

Patterns explicitly out of scope (won't be auto-decoded — analyst's next phase):
- Raw shellcode disassembly and C2 indicator extraction (use a disassembler / sandbox)
- Identifier-renaming-only obfuscation (no encoding to undo — read it through)
- Anything requiring runtime evaluation of PowerShell semantics beyond `-f` format-string and `.Replace()` chains
- **cmd.exe DOSfuscation** (Bohannon-style `^` escape + SET + delayed-expansion obfuscation) — CyberChef has no ops for cmd.exe runtime semantics. Souschef detects this pattern and emits a Comment op pointing at dedicated tools (Mandiant `cmd-deobfuscator`, `Invoke-DOSfuscation` reverser, cmd.exe sandbox)

If you have a sample that fits a category above but SousChef misreads it, the [SYSTEM_PROMPT.md](SYSTEM_PROMPT.md) few-shot for that category is the first place to look — most regressions are prompt-tuning issues, not code bugs.
