# Changelog

## 1.4.3

Claude Opus 5.6 and Sonnet 5.6, and more control over the Claude Code backend.

### Claude Opus 5.6 and Sonnet 5.6

- The Anthropic provider now defaults to Claude Opus 5.6 (`claude-opus-5-6`), and Sonnet 5.6
  is in the model list. A model you set yourself is left alone. Opus 5.6 needs 30-day data
  retention: an API organization with zero data retention should stay on `claude-opus-5-5`.
- These models refuse a request, on every account, when anything before a thinking block has
  changed. RawView broke that in three ways besides the one fixed in 1.4.1: it moved
  thinking written between text and tool calls to the front of the turn, it changed the
  system prompt mid-chat when the batch queue moved on, and it replayed old thinking in a
  reopened chat. The order is now kept, and in the other two cases the old thinking blocks
  are dropped.
- With extended thinking on, the feed shows thinking summaries again on Claude 5 models, and
  the notes newer ones write between tool calls. The API leaves both empty unless asked.
- The output limit for turns with thinking goes from 16,000 to 64,000 tokens (or the model's
  own maximum), so a long turn at high effort is not cut off.
- Chat titles come from Haiku 5.5, which costs a tenth of Haiku 4.5.

### Claude Code backend

- Model is now a list with Opus 5.6 and Sonnet 5.6 in it; any other ID can still be typed.
- New Effort setting. Left alone, Claude Code uses its own.
- Changing the model or the path to `claude` now counts from the next message. It used to be
  ignored until RawView was restarted.
- The Agent dock shows the model Claude Code is really running.

## 1.4.2

A triage view for a first look at a sample (overview, IOCs, crypto constants), Ghidra 12.2,
Claude Fable 5.2, and a long list of fixes to stability, the agent and the window.

### Crypto constants

The Triage tab has a Crypto page, and the agent a `find_crypto_constants` tool: which
ciphers, hashes and encodings the sample carries, found from the numbers they leave in the
file, in both byte orders.

- Tables: AES S-box, inverse S-box and T-tables, SHA-256/512 round constants and initial
  hashes (also BLAKE2), SHA-3 round constants, the MD5 sine table, CRC-32, the Blowfish
  P-array, DES S-box and permutation, the secp256k1 and P-256 primes.
- Strings and blobs: ChaCha20/Salsa20 "expand 32-byte k", CryptoAPI and BCrypt RSA key
  blobs, DER and PEM keys (header text a parser carries, with no key after it, is marked
  low), and custom Base64 alphabets, which malware uses to hide its strings.
- Constants held in code as immediates (SHA-1, SHA-256, MD5, ChaCha, RC5, FNV-1a) are only
  reported when several sit close together, so one number that happens to match is not a
  finding.
- The tables are computed from their definitions, not typed in, and checked against the
  published values in the tests.
- Each hit links to its program address; the xrefs of a table lead to the routine.

### IOCs

The Triage tab has an IOCs page: indicators in the sample's strings, ASCII and UTF-16, read
from the file on disk so it works before analysis and covers the overlay.

- URLs, domains, IPv4 addresses with ports, emails, registry keys, file paths, named
  pipes, Bitcoin addresses (checksums verified, legacy and bech32), Ethereum and Monero
  addresses, browser user agents and Telegram bot tokens.
- Kept quiet on purpose: a domain needs a real top-level domain and lower case, so
  `kernel32.dll` and `System.Net` are not hosts, and a name ending in a TLD that is also a
  file extension (`build.sh`, `main.rs`) needs a subdomain. Version numbers are not IP
  addresses. Certificate and schema hosts and private or loopback addresses are marked
  common and hidden unless you untick Hide common.
- Strings that run together (Rust and Go do not end them with a NUL, certificates put the
  next ASN.1 byte right after a URL) are split back where the host ends.
- Each row has its count, file offset and program address; double-click to go there, then
  follow its xrefs to the code that uses it. Copy defanged gives `hxxp://evil[.]ru` style
  values, one per line.
- The agent gets the same list from the `extract_iocs` tool, with defanged values.

### Triage tab

A first look at a sample before reading any code, from the file on disk:

- MD5, SHA-1 and SHA-256 to look it up, and for PE files the imphash and Rich header hash
  to find its relatives. Copy report puts it all on the clipboard as text.
- Every section with its address, sizes, entropy and permissions, the overlay after the
  image, the build time and the entry point. Addresses come from Ghidra's own record of
  where it loaded each file byte, so they are right for a PIE ELF and a rebased PE too.
  Double-click a section, or click the entry point, to go there.
- What the imports say it can do, grouped: injection into other processes, network,
  crypto, anti-debugging, keyboard hooks, services, token tricks.
- Hints, marked high, medium or note, when the code at the entry point is likely a
  packer's stub rather than the program: section names UPX, ASPack, MPRESS, Themida,
  VMProtect and others leave behind; executable sections with entropy over 7.2;
  writable and executable sections; sections empty on disk but executable in memory; an
  entry point in the last section or outside every one; a handful of imports with
  `LoadLibrary`/`GetProcAddress`; data appended after the image. ELF files get the UPX
  marker, missing section headers, writable and executable segments, static linking and
  stripping. A file that changed on disk since Ghidra imported it is flagged.
- The agent has it as the `triage_file` tool, so it can tell an unpacker from a payload
  before it starts decompiling.

PE parsing uses `pefile` (new dependency). The report is cached per file, and a broken
header costs only the part it breaks.

### Ghidra 12.2, on Java 25

The bundled and default Ghidra moves from 12.1.4 to 12.2. What it changes for hostile
input:

- **PE.** When a section's `PointerToRawData` is not aligned, Ghidra now rounds it down
  the way Windows does, so it maps the same bytes Windows would run. Odd PE
  files load more often, more of the LoadConfig directory is parsed, and PE and NE files
  are no longer opened as plain MZ.
- **ELF.** Execute permission comes from the program headers (`PT_LOAD`) even when the
  section headers say otherwise, so code in a section marked as data is still treated as
  code.
- **Decompiler.** A function full of bad data now stops after a bounded number of
  errors instead of grinding on, offcut references to globals are recovered, and the
  `stack0xffffffffffffff30` style tokens are gone.
- Ghidra uses read/write locks internally instead of one exclusive lock, which speeds up
  analysis and decompiling.

**Ghidra 12.2 needs Java 25.** RawView now reads the Java version a Ghidra install asks
for (`application.java.min`) and checks every Java it can use: the one in Settings, the
one on PATH, JDKs it downloaded, and the one inside Ghidra. It takes the first that is
new enough, so a Java 21 RawView downloaded for an earlier Ghidra no longer breaks the
upgrade. When none is new enough, the boot screen says which version it needs and
Download JDK fetches Eclipse Temurin 25. `compile_java` picks its `javac` the same way.

### Claude Fable 5.2, and a clear answer when the model declines

- Claude Fable 5.2 (`claude-fable-5-2`) is in the model list. It thinks on every request
  and takes effort up to `max`, like Fable 5.1. Its thinking blocks are bound to the
  conversation before them on every account, so RawView drops them when the history
  window trims, as it already did for Opus 5.5 and Fable 5.1.
- When a model declined a request, RawView took the empty answer for a stall and asked
  again, up to twice, then stopped without a word. It now stops at once and says the model
  declined, with the reason the API gave (for example `cyber`), in the agent feed.

### Stability

- **No more frozen window during analysis.** Auto-analysis of a large binary holds Ghidra
  for up to an hour, and the patch dialog, hex view paging and patch revert waited for it
  on the GUI thread. They now give up after 2.5 seconds and say what Ghidra is busy with
  and for how long; agent and MCP tools say the same after 20 seconds.
- **rawview-mcp stays connected.** A call that ran past the 600 second HTTP timeout
  killed the server, so every queued call failed with "Connection closed" until you
  reconnected. Calls now run side by side, every failure comes back as a tool error,
  opening, analyzing and comparing get six hours, and cancelling one of those stops the
  analysis it started.
- The comparison binary's analysis in Diff can be cancelled.
- A failed background task no longer opens a dialog per worker; a dead bridge used to bury
  the window under identical boxes.
- Clicking quickly through functions no longer leaves the decompiler on an older address.
- The window opens by itself as soon as Ghidra is ready, instead of waiting for a click on
  the splash, and a slow Ghidra start no longer quits the app after 25 seconds.

### Opening and searching

- `open_file` loads memory dumps, firmware and shellcode as raw bytes, with a language
  and base address, instead of failing with "No load spec found".
- `search_bytes` takes half-byte wildcards such as `83 E? 07`.
- Drag a binary onto the window to open it.

### The window

- **Settings** is tabbed (General, Ghidra, Agent, Web search, MCP, Keyboard) and shows
  the fields of the selected backend. Options a model does not take are greyed out with
  the reason. Ctrl+Shift+F was bound twice, so neither action worked; the File dock moves
  to Ctrl+Shift+E and Settings refuses duplicate shortcuts. Saving Settings no longer pins
  the Ghidra download of the day into `rawview.env`.
- **Dark themes** have no white seams on tab bars, tables and checkboxes, and code panes
  use an installed monospace font on Linux instead of a proportional fallback.
- **Notes**: closed tabs stay closed across restarts, a note that is not UTF-8 no longer
  stops the dock from loading, and a clean exit is no longer mistaken for a crash.
- **Cancel** for a running analysis (including one the agent started, whose progress now
  shows) and for a comparison, a Go menu, and a code text size that is remembered.
- Analyze is enabled exactly when a program is open, Export only when there are patches,
  and the hex pane's Follow listing box works.
- Clicking a CFG block no longer resets zoom and scroll.
- The agent's welcome card says what is missing when the agent is not set up, and Claude
  Code answers no longer end with "Stopped.".
- The tour is shorter and matches the app. About shows the exact build (RawView, Ghidra,
  Python, Qt, OS) with Copy details for bug reports.
- The version is right everywhere: the macOS apps of 1.4.0 and 1.4.1 said 1.3.6.

## 1.4.1

### Ghidra 12.1.4

The bundled and default Ghidra moves from 12.1.3 to 12.1.4. The fixes that matter when
the input is hostile:

- **PE and OMF loaders.** A crafted file could overflow the loader's stack and kill the
  import. Both loaders are fixed.
- **UNC library paths.** Ghidra no longer follows a UNC path (`\\server\share\...`)
  that a binary names for its libraries, so importing a sample on Windows can't make
  Ghidra reach out to a remote share.
- **x86-64 semantics.** RIP-relative addresses are computed correctly, and 32-bit writes
  to partial registers now zero the upper half the way the CPU does. Both change
  decompiler output on ordinary code.
- Also fixed upstream: AArch64 load/store operand formatting, SuperH `shad`/`shld`,
  NDS32 `fdiv`/`fmul`, a large Hexagon revision, and GhidraScript compile errors that
  were hidden from the user.

Packages ship with 12.1.4. If you point `GHIDRA_INSTALL_DIR` at your own Ghidra, move it
to a 12.1.4 build and recompile the bridge (`python -m rawview.scripts.compile_java`) to
pick up these fixes.

### Claude Opus 5.5, Sonnet 5.5, Haiku 5.5 and Fable 5.1

- The Anthropic provider now defaults to Claude Opus 5.5 (`claude-opus-5-5`), and
  Sonnet 5.5, Haiku 5.5 and Fable 5.1 are in the model list. A model you set yourself
  (in Settings or `ANTHROPIC_MODEL`) is left alone. The Claude Code backend is
  unaffected; it has its own model setting.
- You could already type these IDs, but RawView sent requests they reject. With
  extended thinking off it sent `thinking: disabled` to Opus 5.5 and Sonnet 5.5, which
  both refuse it. Haiku 5.5 was treated as Haiku 4.5: a fixed thinking budget, no
  effort setting, and an 8K output cap instead of 128K. Each model now gets parameters
  it accepts.
- On these models a thinking block is only valid while everything before it in the
  conversation is unchanged, and accounts created on or after August 31, 2026 get an
  error when that is broken. The agent keeps a rolling window (64 messages by default),
  so a long session would start failing once its oldest messages rolled off. When the
  window drops a message, RawView now drops the thinking blocks it was holding too,
  which is what the API does itself in its tolerant mode.

## 1.4.0

### Agent dock: a real chat UI, on your Claude Code subscription

The Agent dock was rebuilt. It runs on the Claude Code CLI with no API key (pick
"Claude Code (your subscription)" in Settings), drives the same Ghidra tools over
MCP, and renders as a proper chat: per-role cards with avatars, syntax-highlighted
code blocks (Pygments), long-line wrapping, an animated working indicator, a
welcome screen and one-tap quick actions. The feed previously collapsed every
message into one unstyled blob because Qt drops class styling on inserted HTML;
it is now rendered as one styled document so cards, chips and separation apply.

### Fixes

- The window opens maximized by default, so it fills the screen without relying on
  the desktop's maximize action (which some window managers refuse to apply).
- One unhandled exception in a Qt slot no longer aborts the whole app; PySide6
  would otherwise terminate the process, which read as a random crash. Exceptions
  are logged and the app stays alive.
- Welcome and quick-action buttons sent a stray boolean instead of their prompt.
- The agent feed wrapped nothing, so long hex/JSON/disassembly scrolled off to the
  right forever.
- Claude Code: /summarize no longer errors, live "thinking" no longer flickers, a
  turn emits exactly one terminal event, and chats get a title.

### Linux: the sandbox made the app unusable, twice

1.3.6 shipped a bubblewrap sandbox around the Ghidra JVM. On any Linux host with
`bwrap` installed, which is the default configuration, it broke two things outright.

**Binaries could not be opened at all.** The sandbox mounts an empty tmpfs over `/home`,
`/tmp`, `/media`, `/mnt`, `/srv` and `/var`, then binds back only the Ghidra install, the
JDK, the bridge classes and the project directory. Every directory a sample is actually
opened from was therefore invisible, and opening one failed with `Not a file: <path>`.
Binding `$HOME` back in would undo the point of the sandbox, so the chosen file is now
staged into the project directory - already mounted read-write, and where Ghidra keeps
its own copy of the bytes anyway. Copies are keyed by source path, so two samples with
the same name stay apart, and anything untouched for a week is pruned. Paths the JVM can
already reach are used as they are, so nothing is copied on Windows, on macOS, or with
the sandbox off.

**The JVM died a second after it booted.** `--die-with-parent` is `PR_SET_PDEATHSIG`,
which Linux delivers when the parent *thread* exits, not the parent process. RawView
starts the bridge from short-lived workers - the boot prewarm, opening a binary, an agent
tool - so the JVM was killed the moment the worker that spawned it returned. The JVM now
spawns from a thread that parks until shutdown, so its pdeathsig parent outlives every
worker while still dying with the process.

A third symptom of the same blind spot: JVM-side writes to a path the user chose landed
in the sandbox's ephemeral tmpfs, so exporting a file reported success and left nothing
behind. Those writes now go through the project directory and are moved into place by
RawView itself.

### Use RawView from Claude Code, without an API key

The in-app agent needs an Anthropic API key, which is a real barrier for anyone who already pays
for Claude Code or Claude Desktop. RawView now speaks MCP, so those clients can drive it with
their own model: `claude mcp add rawview -- rawview-mcp`, then ask about the binary you have open.
All 48 tools are exposed.

It drives the *running window* rather than starting a second headless Ghidra, which is the whole
point: `get_current_function` answers about the function you are looking at, and a rename or a
navigation shows up in front of you. A detached server would have its own JVM, its own program,
and no idea what you are doing.

Off until enabled under File -> Settings. It listens on loopback only, requires the bearer token
written to `mcp.json` (0600) in the user data directory, and refuses any request carrying a
browser `Origin` header, since a DNS-rebinding page could otherwise reach a loopback service
through the victim's own browser. The protocol is implemented directly over stdio, so the packaged
app gains no dependency for it.

### Call graph

A new tab showing callers and callees of the current function as two trees, expanded one
branch at a time. A call graph is not a CFG: `free` in `/bin/ls` reaches 149 functions two
levels out, so each expansion asks the bridge for a single level rather than drawing a
graph nobody can read. Cycles are marked and stop there, external functions are listed but
not expandable, and double-clicking navigates.

### Patching

Write bytes or assemble an instruction at an address, see everything that differs from the
file on disk, revert any of it, and export the binary with the patches applied.

Assembling has a dry run that reports the encoding, its length, the length of the
instruction it replaces, and whether the new one is longer and would overwrite the next.
The first test written for this feature assembled cleanly and produced a binary that
crashed, which is why that warning exists and why Apply stays disabled until the input
assembles.

The patch list is read back out of the program rather than being a log of what RawView
did, so it survives reopening and shows edits made anywhere. Relocations are excluded:
Ghidra applies them at import, so they appear in the modified bytes exactly like a user
edit, and writing them into an exported file would hand the loader bytes that have already
been relocated once. Export writes the original file image with the patches overlaid, so
headers, padding and unmapped regions survive byte for byte and the result still runs.

The hex pane stays read-only. Editing a rendered dump in place means mapping keystrokes
back through the address, hex and ascii columns, and getting that wrong writes the wrong
byte to the wrong address with nothing on screen to show for it.

### Search everywhere

One box (Ctrl+Shift+F) over functions, symbols, strings, imports, exports and data labels,
with per-kind filters. The query runs in the JVM in a single pass instead of pulling six
listings over the bridge, each kind is capped independently and says when it capped, and a
query that parses as an address yields an address hit so pasting one navigates.

### Diff two binaries

Import a second binary beside the loaded one and report which functions are identical,
changed, only here or only there, with instruction-count deltas.

Functions match by name, and by code when the name is one Ghidra invented, so stripped
binaries match on substance rather than on `FUN_00401000` lining up with an unrelated
`FUN_00401000`. The fingerprint keeps registers and constants and replaces absolute
addresses with a placeholder: keeping constants is what catches a changed key, port or
magic value between two malware builds, and normalising addresses is what stops a rebased
binary from reporting every function as changed.

### Agent

31 tools to 48. The panes above are all reachable from the agent, along with the listing
and edit gaps against comparable Ghidra tooling: resolving an address to its function,
the call graph, one-shot cross-program search, the memory map, namespaces, data items,
renaming a data label, and retyping a local.

`get_current_address` and `get_current_function` answer "this function" from the UI's real
selection - RawView's agent runs inside the window, so unlike a detached MCP server it can
answer that honestly. `compare_binary` imports, analyzes and diffs in one call. Patching
tools dry-run by default, and the system prompt now says to explain a patch before making
one and to close a comparison when finished.

### Web search actually searches

`web_search` called DuckDuckGo's instant-answer API, which is not a search engine: it
answers with an encyclopedia abstract and disambiguation links, and returned nothing for
the queries this tool exists to serve. It now goes to a WormT instance, the Brave Search
API, a SearXNG instance, or DuckDuckGo's result page as the keyless fallback, picking the
first one configured and naming the provider that answered. All four are configurable
under File -> Settings.

## 1.3.6

### macOS: the disk images actually work now

1.3.5 added macOS packaging and shipped a build that could not analyze anything. The
disk images were pulled from that release; these are the ones to use.

**Ghidra does not ship macOS native binaries.** Its own `GettingStarted.md` is explicit:
an official release carries natives for Windows x86-64, Windows ARM64 and Linux x86-64,
while macOS (both architectures), Linux ARM64 and FreeBSD are supported only *with
user-built native binaries*, produced by the user with `gradle buildNatives`. Without
`decompile` and `sleigh` for the platform, RawView opened, downloaded Ghidra, and then
failed the moment a binary was opened.

Requiring Gradle and the Xcode command line tools from someone who downloaded a `.dmg`
is not a reasonable prerequisite, so RawView now builds those binaries itself:

- Each macOS builder runs `gradlew buildNatives` for its own architecture, and the
  results are bundled into the app - `decompile`, `sleigh`, both GNU demanglers and
  `lzfse`, as native `arm64` or `x86_64` Mach-O binaries.
- On the way to starting the JVM, RawView installs them into whichever Ghidra install is
  in use, so a Ghidra you configured yourself is covered as well as the downloaded one.
  The step is idempotent, sets the execute bit, and leaves other platforms' directories
  alone.
- Ghidra is Apache-2.0, so redistributing binaries built from it is fine.

Verified end to end on macOS hardware: the app opens a binary and analyzes it.

Two build-side lessons are now enforced in CI, because the 1.3.5 packages passed every
check that existed and were still useless:

- The bundle smoke fails unless `decompile` and `sleigh` are present and executable
  inside the `.app`, and packaging refuses to run at all with an empty natives tree
  (`RAWVIEW_REQUIRE_GHIDRA_NATIVES=1`). Checking that a package is *well-formed* is not
  the same as checking that it can do its job.
- Installing the natives walks the bundle with symlink following. `Path.rglob` skips
  symlinked directories, and PyInstaller stores binaries under `Contents/Frameworks`
  while leaving symlinks in `Contents/Resources` - walking the wrong side found one
  stray README and none of the binaries, which would have shipped broken a second time.

### Also

- The Ghidra JVM sandbox is now used only when the host is Linux **and** `bwrap` is
  actually installed. It was previously gated on "not Windows", so it built a bubblewrap
  command line on machines with no such binary and the JVM launch died at spawn - macOS
  always, and any Linux host without bubblewrap. Those hosts now launch the JVM directly.
- macOS user data lives in `~/Library/Application Support/RawView`, unless an XDG
  directory is already there from a source install.
- **Minimum macOS is 13**, a floor set by the bundled Qt (PySide6 ships a single
  `macosx_13_0` wheel).

## 1.3.5

### macOS support

RawView now ships a macOS build: an ad-hoc signed `RawView.app` inside a `.dmg`, for
both Apple Silicon (arm64) and Intel (x86_64). `build-macos.sh` builds it locally; the
release workflow builds both on every tag.

Two platform bugs had to be fixed first, and one of them was not macOS-only:

- **The Ghidra JVM could not start.** The bubblewrap sandbox was gated on "not Windows",
  so macOS built a `bwrap …` command line for a binary that does not exist there and the
  launch died at `Popen` with `FileNotFoundError`. The same held on **any Linux box
  without bubblewrap installed**, despite 1.3.3 documenting the sandbox as active only
  when `bwrap` is present - nothing ever checked. The sandbox is now used when the host
  is Linux *and* `bwrap` is on `PATH`, and falls back to a plain JVM launch otherwise.
- **User data now lands in `~/Library/Application Support/RawView`** on macOS, unless an
  XDG directory is already there from a source install.

Packaging notes:

- The bundle drops PySide6's nested Qt developer tools (Assistant, Designer, Linguist).
  PyInstaller rewrites those `.app` bundles to `Assistant__dot__app`, which is no longer
  a valid bundle, and `codesign` then refuses the enclosing `RawView.app`. RawView
  launches none of them. Linux and Windows packages are unchanged.
- The `.dmg` is **ad-hoc signed but not notarized**. First launch needs right-click →
  **Open**, or `xattr -dr com.apple.quarantine /Applications/RawView.app`.
- **Minimum macOS is 13.** That floor comes from the bundled Qt: PySide6 6.11 publishes a
  single `macosx_13_0_universal2` wheel. A 2016-era Mac maxes out at macOS 12 and cannot
  run this build.
- The Ghidra JVM sandbox stays Linux-only, so macOS runs the JVM unsandboxed, as Windows
  does.

CI builds and signs both architectures on every tag and verifies each bundle
(`Info.plist` lint, `codesign --verify --deep --strict`, architecture check). **The
macOS packages have not yet been run on real hardware** - the Linux and Windows packages
remain the proven ones.

## 1.3.4

### Fixes the agent loop on Ollama and other local runners

An agent session on a local model died on its **first tool call**. Two independent
bugs, either of which was enough to end the run:

**1. Ollama's OpenAI shim rejects every tool-result turn (HTTP 500).**

```
agent_error {"message": "Ollama (local) returned HTTP 500: no user query found in messages"}
```

Ollama's `/v1/chat/completions` renders some chat templates - Qwen3 among them - by
looking for the last user query, and rejects the whole request when the transcript ends
on tool results. That is what *every* turn after the first tool call looks like, so the
agent loop could never get past one round trip: the tool ran, its result went back, and
the next request 500'd. Requests without tools were unaffected, which is why chat looked
fine until the agent actually did something.

RawView now heals that request the way it already heals other endpoint quirks - by
reacting to what the server complained about. A trailing user turn is appended after the
tool results, and the quirk is remembered for the rest of the session so the failed round
trip is paid at most once. Endpoints that never needed it are untouched.

**2. A tool call named `tool_use` was executed as a tool.**

```
tool call tool_use id=call_ju4sey7g
tool result tool_use {"error": "unknown_tool:tool_use"}
```

Told to "emit a `tool_use` block", smaller models sometimes put `tool_use` in
`function.name` and the call they actually meant in the arguments
(`{"name": "list_functions", "input": {...}}`) - the envelope named instead of the tool
inside it. RawView already validated tool names recovered from plain text, but calls
that arrived through the API's structured `tool_calls` field went to the host unchecked,
so a whole turn burned on a tool that does not exist.

Structured calls are now checked against the real tool registry and unwrapped when the
arguments name a genuine tool. The same pass also maps the spellings models reach for
when they paraphrase an identifier instead of copying it - `functions.get_strings`,
`ListFunctions`, `list-functions`. Names that resolve to nothing are still handed back
as `unknown_tool` for the model to react to, and prose that merely mentions a tool stays
inert.

Both fixes live in the OpenAI-compatible backend, so they apply to every local runner
behind it - Ollama, LM Studio, llama.cpp, vLLM - not just Ollama.

## 1.3.3

### CRITICAL security: Ghidra >= 12.1 + optional sandboxed engine

The bundled/default Ghidra was 12.0.4, which is vulnerable to multiple high-severity
CVEs that a **crafted binary can trigger during import or decompilation** - exactly the
input RawView is built to analyze:

- **CVE-2026-52757** (CVSS 7.8) - heap use-after-free in the decompiler's
  `HighVariable::merge()`, triggerable by a crafted binary.
- **CVE-2026-52752** (CVSS 7.8) - SleighBuilder use-after-free, triggerable by
  decompiling a malicious binary.
- **CVE-2026-52750** (CVSS 7.8) - Swift demangler arbitrary code execution via a
  malicious Ghidra project.
- **CVE-2026-52753** (CVSS 5.5) - Mach-O export-trie out-of-memory / JVM crash.

All are fixed in Ghidra 12.1. This release:

- **Bumps the default/bundled Ghidra to 12.1.3** (`GHIDRA_BUNDLE_URL`), the latest
  patched public release at release time. Existing installs should re-point
  `GHIDRA_INSTALL_DIR` / `GHIDRA_BUNDLE_URL` at a 12.1+ build and recompile the Java
  bridge (`python -m rawview.scripts.compile_java`).
- **Adds `RAWVIEW_SANDBOX=bwrap` (Linux).** The Ghidra JVM now runs inside a
  [bubblewrap](https://github.com/containers/bubblewrap) mount-namespace sandbox:
  read-only root, `/home` `/root` `/media` `/mnt` `/srv` `/var` stripped to tmpfs, the
  toolchain re-bound read-only, and the RawView project dir the only writable host tree.
  A compromise of the Ghidra process (e.g. a future importer/decompiler bug) **cannot
  read your `~/.ssh`, wallets, browsers, or other host files**. The Python/Qt app stays
  user-mode on the host. Enabled by default on Linux when `bwrap` is installed; use
  `RAWVIEW_SANDBOX=none` to disable.

**Recommended:** all users analyzing untrusted/hostile binaries should upgrade to this
release and re-point at Ghidra 12.1+ as soon as possible.

## 1.3.2

### Fixes a broken 1.3.1

**RawView 1.3.1 does not start.** Every package it shipped - `.deb`, `.rpm`,
`.AppImage`, `.msi` - crashes at import before the window opens:

```
rawview/qt_ui/app.py -> main_window.py -> controller.py -> brain.py
  -> agent/providers/__init__.py:14
ModuleNotFoundError: No module named 'httpx'
```

`rawview.agent.providers` imports `httpx` directly, but `httpx` was never declared in
`pyproject.toml` - it only ever arrived as a dependency of `anthropic`. The `anthropic`
1.0 release switched from `httpx` to `httpx2`, and since the pin was an open
`anthropic>=0.40.0`, the build resolved 1.0 and `httpx` silently disappeared from the
bundle. `httpx` is now a declared dependency, because the code imports it.

Auditing the SDK bump turned up a second break in the same release. The `anthropic` 1.0
`messages.create` and `messages.stream` no longer accept `temperature` and take no
`**kwargs`, so every request for a model that still accepts sampling params - Haiku 4.5,
Opus 4.1, Sonnet 4.5 - would raise `TypeError`. `anthropic` is capped below 1.0 until
that migration is done deliberately.

Users on 1.3.0 were never affected; that bundle was built while `anthropic` still
depended on `httpx`.

### Release pipeline

The release workflow built and published a bundle that could not start, because nothing
in it ever imported the application. Both the Linux and Windows jobs now walk the app's
real startup import chain before packaging, and fail the release if it breaks.

## 1.3.1

### Ghidra engine

The Java bridge is where RawView actually talks to Ghidra, and several of its answers
were placeholders. This pass makes them real, verified against Ghidra 12.0.4 on live
binaries.

**Tools that did nothing now work.** `rename_variable`, `create_struct` and
`set_function_signature` returned `not_implemented` while still being advertised to the
agent. They are implemented against the same APIs Ghidra's own UI uses - decompiler
variables through `HighFunctionDBUtil`, C types through Ghidra's C parser, prototypes
through `ApplyFunctionSignatureCmd` - so applying a signature or naming a local
immediately changes the decompiled output. A prototype written over a default
`FUN_00401000` name also renames the function; a name you chose is kept.

**Edits are transactional.** Every database write now opens its own named Ghidra
transaction and commits only on success. Previously RawView wrote with no transaction
of its own and worked only because the importer happened to leave one open - which is
absent after restoring a saved session, and gave the whole session a single undo step.
Each rename, comment and retype is now separately undoable.

**Answers that were wrong:**

- **Exports** listed the first 2000 primary symbols of any kind, so the pane filled with
  string labels and section headers. It now reports the image's actual exports.
- **Entry points** looked for a symbol exactly at the image base and returned nothing for
  an ordinary ELF or PE. It now finds `entry` / `_start` / `main` / `DllMain`, falling
  back to entry-point functions and then the image base.
- **The hex view** failed outright whenever its window ran past the end of a memory
  block - near every section boundary - because the whole range was read at once. It now
  returns the bytes that are actually mapped.
- **Byte search** returned only the first match and rejected wildcards. It returns every
  match, each with its containing function and memory block, and accepts `??` wildcards
  and unseparated hex, so signatures work as written.
- **Addresses** written as `0x00401000`, as a symbol name, or block-qualified
  (`.rodata:00104f60`, the form `get_strings` itself returns) were rejected as invalid.
  All three are accepted now.
- **Project directory**: the JVM never created its own project folder, so any entry point
  other than the Qt window failed on first open with a bare `FileNotFoundException`.

**Faster on real targets.** Decompiled C is cached until the program changes (1011 ms to
43 ms on a large function, and any edit invalidates it). Function, string and symbol
listings are filtered and windowed inside the JVM instead of marshalling the entire
program through Py4J so the caller can throw most of it away - the symbols pane was
transferring every symbol to show 500.

**Auto-analysis can be cancelled.** `cancel_analysis()` stops a run in flight (the
monitor was constructed non-cancellable); the run keeps the analysis it completed and
does not mark the program analyzed, so it can be resumed. The cancel is delivered
out-of-band around the Py4J mutex, which the analysis call holds for its whole run.

Also: comments can be written to any slot (`EOL`, `PRE`, `POST`, `PLATE`, `REPEATABLE`),
`rename_function` falls back to renaming the label when the address holds data,
`decompile_function` takes a per-call timeout, the decompiler is configured from the
program's own options, and `python -m rawview.scripts.smoke_bridge_test` now checks all
of the above against a real binary.

Rebuild the bridge to pick this up: `python -m rawview.scripts.compile_java`. Older
compiled bridges keep working - the Python layer falls back to the previous calls.

## 1.3.0

### Use any model: local or cloud

The agent is no longer tied to one vendor. A **Provider** setting picks the backend,
and everything else in RawView works the same way regardless of what answers.

**Local models** run with no API key and no network at all:

| Preset | Default endpoint |
| --- | --- |
| Ollama | `http://localhost:11434/v1` |
| LM Studio | `http://localhost:1234/v1` |
| llama.cpp server | `http://localhost:8080/v1` |
| vLLM | `http://localhost:8000/v1` |

**Cloud** presets ship for OpenAI, Google Gemini and OpenRouter, plus a **Custom**
entry for anything else exposing `/v1/chat/completions` - Groq, Together, DeepSeek,
Mistral and friends need only a base URL.

Practical notes:

- **Refresh** next to the model box asks the endpoint which models it actually serves,
  so you pick a real id instead of guessing at one. Works against local runners and
  hosted APIs alike.
- Reverse engineering is tool-driven: the agent reads the binary through Ghidra tools,
  so a model that cannot emit tool calls will be chat-only. Untick **Model can call
  tools** for those and expect a conversation, not analysis. When choosing a local
  model, prefer one whose chat template supports tool calling.
- Reasoning text is displayed when a backend sends it (`reasoning_content`, as used by
  DeepSeek, Qwen and others). Anthropic's extended-thinking and effort controls stay
  Anthropic-only, because that is where they exist.
- Existing setups are untouched. The provider defaults to Anthropic and keeps using
  `ANTHROPIC_API_KEY` / `ANTHROPIC_MODEL`; saved `.rvre` sessions keep loading.

Known limitation: reasoning blocks are not portable between vendors, so switching
provider mid-conversation drops earlier reasoning from the replayed history. Text and
tool calls carry over intact.

### Keeping smaller models in the agent loop

Local models lose the plot in two specific ways, and both used to end the run:

- **The tool call never reaches the API field.** Whether a model's call arrives as
  `tool_calls` depends on the server's chat template and tool-call parser, so the same
  GGUF that calls tools under Ollama emits `<tool_call>{...}</tool_call>` as chat text
  under a bare llama.cpp server. RawView now recovers calls written as plain text -
  Hermes/Qwen tags, Mistral `[TOOL_CALLS]`, Llama `<function=…>` and pythonic
  `[fn(arg=…)]`, fenced or bare JSON - runs them, and strips the raw JSON from the
  feed. Only names from the real tool list are recovered, and you get a one-time note
  telling you the endpoint is missing a parser for that model.
- **The model forgets it is the agent** and ends its turn with "run this and paste the
  tool output so I can keep working". Nobody was ever going to paste anything: the
  host runs every call and feeds the result straight back. The loop now spots that
  hand-off (and a turn that returns nothing at all), tells the model who is driving,
  and lets it try again - at most twice per message, so a confused model cannot spend
  your tokens in a loop.

The system prompt states the same thing up front for every backend: the host executes
tool calls automatically, and the user has nothing to paste.

### Internals

Vendor specifics now live behind a provider interface; `AgentBrain` owns the tool loop
and transcript and no longer knows which API replied. Adding a backend is one adapter.
The OpenAI-compatible adapter speaks HTTP directly rather than pulling the `openai`
SDK, whose vendored httpx/aiohttp stack conflicts with distro packages inside the
PyInstaller bundle. It also heals the common endpoint quirks from the server's own
error message: `max_tokens` → `max_completion_tokens` on GPT-5/o-series, and dropping
`temperature` where a model rejects it.

## 1.2.5

### Claude Opus 5 support

Opus 5 could not be used at all before this release. It matched none of the model
tables, so it fell through to generic handling and the agent sent both `temperature`
and `thinking.budget_tokens` - each rejected with HTTP 400 - while capping output at
8192 tokens instead of 128k.

- Opus 5 added to the max-output table (128k), the no-sampling-params set, the
  xhigh-effort set, and adaptive thinking.
- Thinking is on by default on Opus 5, Sonnet 5 and Fable/Mythos 5, so omitting the
  parameter no longer turns it off. The **extended thinking** toggle was silently a
  no-op on those models; RawView now disables thinking explicitly where the model
  accepts that, and omits the parameter for models that reject an explicit disable.
- Effort is clamped to `high` when thinking is off on Opus 5, since pairing a disable
  with `xhigh`/`max` is another 400.
- The default model moves from `claude-opus-4-6` to `claude-opus-5`.
- The thinking-budget control now derives its enabled state from the shared
  capability helper instead of a duplicated model-name check - the duplicate is what
  let the tables drift apart in the first place.
- Fixed: an explicit thinking disable no longer suppresses the fallback from
  streaming to non-streaming requests.
