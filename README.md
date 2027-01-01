<p align="center">
  <img src="./assets/banner.png" alt="batuin: A compact, MIT clean-room Atuin-compatible shell history & Sync v1/v2 client written in Blood" width="100%" />
</p>

# batuin

A compact, **MIT clean-room** Atuin-compatible shell history & Sync v1/v2 client written in **Blood** (`anomalyco/blood`).

`batuin` reads and writes Atuin's core `history.db`, `records.db`, `meta.db`, and self-hosted Sync v1/v2 formats while transparently documenting which Atuin 18.24.5 subsystems are simplified or unimplemented.

## Highlights

- **100% MIT clean-room**: Zero copyleft (`MPL-2.0` / `GPL`) code or dependencies. Interactive fuzzy search uses Blood's 1st-party MIT `pkg/fuzzy` + `pkg/tui` (`atuin-nucleo` is never used or ported).
- **Core Atuin format compatibility**: Interoperates with Atuin 18.24.5 SQLite schemas (`history.db`, `records.db`, `meta.db` + `_sqlx_migrations`), `~/.config/atuin/config.toml` + `ATUIN_*` env overrides, self-hosted Sync v1/v2 encryption (`PASETO v4.local` + `PASERK PIE`), and the shell-hook protocol (`__atuin_accept__:`).
- **Audited C FFI cryptography & TLS**:
  - All cryptography (`PASETO v4.local`, `PASERK v4` `k4.local.` / `k4.lid.` / `k4.local-wrap.pie.`, `BLAKE2b`, `XChaCha20-Poly1305`, `Argon2id`, `SHA-256`, CSPRNG, constant-time verify) runs through `libsodium` (`csrc/batuin_sodium.c`).
  - All HTTPS transport runs through OpenSSL 3.x (`csrc/batuin_openssl.c` + `OpenSslTls` layer on `pkg/http`), with full TLS 1.3 and system/custom CA (`BATUIN_CA_CERT`) verification.
  - Zero usage of Blood pre-alpha `std.crypto`, `pkg/tls`, or `pkg/jwt`.
- **Compact & fast**:
  - **~5.8 MiB (`~8.7×` smaller)** portable release binary (`libsodium` static; system `libsqlite3`/`libssl`/`libcrypto`/`libzstd` dynamic; `v0.1.1` baseline was `4.92 MiB` / `10.2×`) vs. `atuin 18.24.5`'s **50.23 MiB**.
  - **11.33 MiB (`4.4×` smaller)** apples-to-apples static build measured on `v0.1.1` linking the same static OpenSSL & SQLite archives as `atuin 18.24.5`.
  - `~8.5 MiB` shell-hook RSS (**2.7× lower**) and **<1 ms p50** per-keystroke TUI fuzzy search + frame render on a `67.4 MiB` / 126K-row real history database.

## Benchmarks & Binary Size Breakdown vs. Atuin 18.24.5

Measured on Linux `x86_64` against a real `67.4 MiB` / `126,418`-row `history.db`:

| Metric | `atuin 18.24.5` (Rust) | `batuin` (Blood) | Notes |
| --- | --- | --- | --- |
| Release binary (portable, dynamic OpenSSL/SQLite) | `50.23 MiB` | **`4.92 MiB`** (`10.2×`) | `libsodium` static; system `libsqlite3`/`libssl`/`libcrypto` dynamic |
| Apples-to-apples static binary (static OpenSSL/SQLite) | `50.23 MiB` | **`11.33 MiB`** (`4.4×`) | Links the same static OpenSSL & SQLite archives as `atuin` |
| Shell-hook RSS | `~22.8 MiB` | **`~8.5 MiB`** (`2.7×`) | Per-prompt `history start`/`end` footprint |
| `Ctrl+R` fuzzy TUI p50 | — | **`<1 ms`** | 126K rows, per-keystroke search + render |
| Shell hooks (`init`) | 6 | **6** | `zsh`, `bash`, `fish`, `nu`, `xonsh`, `powershell` |
| License | MIT + MPL-2.0 deps | **Pure MIT** | Zero copyleft dependencies |

**Why is `batuin` smaller?** Three distinct factors contribute:

1. **Lower runtime/codegen overhead (~17–18 MiB)**: Blood + C avoids Rust's async runtime, gRPC framework, monomorphization bloat, and unwind tables.
2. **Dynamic linking in the portable release (~6.5 MiB)**: Dynamically linking system OpenSSL 3 and SQLite accounts for the difference between the `4.92 MiB` portable release and the `11.33 MiB` apples-to-apples static build.
3. **Narrower feature scope (~31k LOC vs. Atuin's ~126k LOC)**: `batuin` intentionally omits heavy embedded engines such as Atuin's multi-turn `atuin-ai` agent, `frizbee`, `tree-sitter`, `fjall`, `minijinja`, and `vt100`.

## Compatibility & Scope Matrix

| Status | Subsystems & Details |
| --- | --- |
| **Solid / Interoperable** | `history.db` schema; `records.db` PASETO v4.local + PASERK PIE + Sync v1/v2 (self-hosted + Atuin Hub OAuth/Bearer + zstd Packfiles + `ai-session` record sync); interactive `Ctrl+R` search & query operators (`r/regex/`, `\|`, `^`, `$`, `'`, `!`), Frecency (`smart_sort`), custom TOML themes, mouse support, native OS clipboard (`wl-copy`/`xclip`/`xsel`/`pbcopy` + OSC-52), `ui.columns`, `preview.strategy`, `[tmux]` popups, custom `[keymap.*]`; full `daemon` (`history.History` + `search.Search` gRPC over Unix/loopback TCP/systemd socket, `autostart`, live `threads.capture` watcher); `pty-proxy` VT100 virtual terminal screen renderer with alt-screen filtering, secret redaction & FTS5 `output.db`; `scripts` Mini-Jinja2 (`if`/`elif`/`else`/`for`/chained filters + TTY var prompting); `stats` natural-language dates + `dialect` (`us`/`uk`) + `command_chaining`; 12 shell importers; 6 shell `init` scripts (with `pty_proxy.enabled`) & full 6-shell `gen-completions`; 9-agent `hook install` & auto-detect `mcp install`; `threads`/`resume` (including OpenCode v2 SQLite importer); `ai` (OpenAI + Anthropic Messages SSE streaming & multi-turn chat); `kv`; `wrapped`; `update`. |
| **Simplified / Partial** | `ai` (SSE streaming + multi-turn chat + OpenAI/Anthropic protocols, without Atuin's full tool-calling agent FSM); `output` storage (SQLite+FTS5 instead of `fjall` LSM); `config.toml` (only 4 deferred keys — `update_check`, `update_channel`, `local_timeout`, `prefers_reduced_motion` — remain parsed-only with warnings in `config` and `doctor`). |
| **Not Implemented** | Tree-sitter syntax highlighting (uses lightweight lexer-based syntax highlighting); Windows builds. |

## Quick Install (Prebuilt Binary)

Prebuilt Linux `x86_64` binaries (`glibc >= 2.34`, `libsodium` statically linked; requires system `libsqlite3`, OpenSSL 3, and `libzstd`) are published on [GitHub Releases](https://github.com/minpeter/batuin/releases):

```bash
mkdir -p ~/.local/bin
curl -fsSL https://github.com/minpeter/batuin/releases/download/v0.2.0/batuin-v0.2.0-linux-x86_64.tar.gz \
  | tar -xz -C ~/.local/bin batuin
batuin --version
```

## Build from Source

### Prerequisites

- Blood compiler (`blood 0.0.30+`) + `clang` (16+; on arm64, 18+ or Apple Clang 17+) & `lld`
- System C libraries: `libsqlite3`, `libsodium`, `libssl`, `libcrypto`, `libzstd`

### Build & Test

```bash
# Fetch locked Blood packages
blood pkg fetch

# Release build
blood build batuin.main -o ~/.local/bin/batuin

# Unit + headless TUI tests
blood test --show-output
```

## Supported Commands

- **Core**:
  - `batuin search [-i|--interactive] [--cmd-only] [-r|--reverse] [--limit N] [--offset N] [--search-mode fuzzy|prefix|fulltext|skim|daemon-fuzzy] [--filter-mode global|host|session|directory|workspace] [--cwd ...] [--exclude-cwd ...] [-e|--exit N] [--exclude-exit N] [--author ...] [--shell ...] [--before ...] [--after ...] [--human] [--tz ...] [--keymap-mode emacs|vim-normal|vim-insert|auto] [--inline-height N] [--include-duplicates] [--delete|--delete-it-all]` (TUI supports custom TOML themes, mouse wheel/click/double-click, `ui.columns`, `preview.strategy`, `[tmux]` popups, custom `[keymap.*]`, Frecency `smart_sort`, matched-character highlighting, `Alt+1..9` quick-select, `Ctrl+O` inspector, `Ctrl+Y` native OS clipboard + OSC-52 fallback)
  - `batuin history start|end|last|list|prune|dedup|init-store|tail` (with POSIX ERE `history_filter`/`cwd_filter` & non-blocking `auto_sync`)
  - `batuin output search|show|list|capture|clean` (local `output.db` with SQLite FTS5 search, ANSI stripping, secret redaction & line-range slicing)
  - `batuin stats [-c N] [-n N] [--filter-mode ...] [PERIOD...]` (supports `command_chaining`, `common_subcommands`, `common_prefix`, `ignored_commands`) & `batuin wrapped [YEAR]`
- **AI, Threads & MCP**:
  - `batuin ai [inline] [--chat|--multi-turn] [--protocol openai|anthropic] [--no-stream] [-v] [--api-endpoint URL] [--api-token TOK] [--model M] [PROMPT...]` (OpenAI & Anthropic Messages SSE streaming + interactive multi-turn chat over OpenSSL HTTPS)
  - `batuin threads list|show|search|push|tail|import|resume|enable` & `batuin resume [--print] [--in HARNESS] [--fork] [--filter-mode ...]` (OpenCode v2 SQLite + JSON/JSONL importers, daemon live watcher, `ai-session` Sync v2)
  - `batuin mcp [install [AGENT|auto]]` (JSON-RPC 2.0 stdio server + auto-detect install across Claude Code, Cursor, Codex, OpenCode, Gemini, Windsurf, Pi, OMP, Grok, Amp, Copilot, Kiro)
  - `batuin hook [install [HARNESS|all] | <HARNESS>]` (all 9 coding-agent harnesses: `claude-code`, `codex`, `copilot`, `opencode`, `pi`, `omp`, `grok`, `amp`, `kiro`)
- **Sync v1/v2 & Account (self-hosted & Atuin Hub)**:
  - `batuin register`, `batuin login [--hub]`, `batuin logout`, `batuin status`, `batuin sync [--force]` (supports Atuin Hub browser/device-code OAuth + `Bearer` tokens, Sync v2 zstd Packfiles, and `ai-session` records)
  - `batuin account login [--hub]|register|logout|delete|change-password|link` (flag, env, stdin, and POSIX termios no-echo TTY prompt paths)
- **Synced Data Stores**:
  - `batuin kv set|get|delete|list|rebuild` (`kv.db` + encrypted `records.db`)
  - `batuin store status|rebuild|rekey|compact|purge|verify|push|pull` (`history|kv|dotfiles|scripts|all`, 129B compact binary CEK & PASETO v4)
  - `batuin dotfiles alias|var|rebuild` (`dotfiles.db` + `config-shell-alias`/`dotfiles-var`)
  - `batuin scripts new|run|list|get|edit|delete|rebuild` (`scripts.db`, Mini-Jinja2 `if`/`elif`/`else`/`for`/chained filters, interactive missing-var prompt, `$EDITOR`, shebang exec)
- **Setup & Diagnostics**:
  - `batuin init zsh|bash|fish|nu|xonsh|powershell [--disable-ctrl-r] [--disable-up-arrow] [--disable-ai] [--bind-ai-resume]` (honors `bind_ctrl_r` / `bind_up_arrow` from `config.toml`)
  - `batuin import auto|zsh|zsh-hist-db|bash|fish|nu|nu-hist-db|xonsh|xonsh-sqlite|powershell|replxx|resh`
  - `batuin config get|set|enable|disable|print`, `batuin default-config`, `batuin info`, `batuin gen-completions`, `batuin setup`, `batuin update`, `batuin doctor`, `batuin contributors`
- **Advanced**:
  - `batuin daemon start|status|stop|restart` (Unix socket, loopback TCP `tcp_port`, `systemd_socket`, `autostart`, full `history.History` + `search.Search` gRPC/HPACK Huffman, background sync, live `threads.capture` watcher, and `history tail`)
  - `batuin pty-proxy [--debug-markers] [--shell ...] [init [SHELL]]` (transparent PTY proxy + VT100 virtual terminal screen renderer + alt-screen suppression + OSC `18188735` capture)
  - `batuin key [--base64|--paserk]`, `batuin uuid`

## Using `batuin` with an Existing Atuin Setup

`batuin` reads and writes `~/.config/atuin/config.toml` and `~/.local/share/atuin/{history.db,records.db,meta.db,key,session}` directly. Run `batuin doctor` to inspect any malformed `config.toml` lines or parsed-only compatibility settings.

### Option 1: Shell init hook (recommended)

```zsh
# ~/.zshrc
eval "$(batuin init zsh)"
```

```bash
# ~/.bashrc
eval "$(batuin init bash)"
```

```fish
# ~/.config/fish/config.fish
batuin init fish | source
```

### Option 2: Optional shell alias

```bash
blood build batuin.main -o ~/.local/bin/batuin
# Optional: invoke batuin when running `atuin`
alias atuin=batuin
```

## License

MIT — see [LICENSE](./LICENSE).
