# JarSnitch

Static-first malware-triage scanner for untrusted Minecraft mod `.jar` files. This is a
defensive triage tool: it **inspects, never executes**, and returns a `PASS` / `SUSPECT` /
`FAIL` verdict with a report.

Point it at a jar; it unpacks the archive read-only in an isolated temp dir, runs static
checks, optional YARA, and an optional hash-only VirusTotal lookup, then scores the findings
into a verdict. It contains no offensive or stealer functionality of its own.

## Install

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```bash
uv sync                 # core tool (stdlib only, no third-party runtime deps)
uv sync --extra yara    # add optional YARA support (needs a buildable yara-python)
```

## Usage

```bash
uv run jarsnitch scan path/to/mod.jar          # human report + verdict
uv run jarsnitch scan path/to/mod.jar --json   # machine-readable report
uv run jarsnitch scan path/to/mod.jar --rules ./my-rules   # override bundled YARA rules
uv run jarsnitch scan path/to/mod.jar --max-depth 5        # recurse nested jars deeper
```

Exit codes double as the verdict, so JarSnitch drops into scripts and CI:

| Exit | Verdict | Meaning |
|------|---------|---------|
| `0`  | PASS    | No indicators. |
| `1`  | SUSPECT | Something worth a human look. |
| `2`  | FAIL    | Do not run; analyse only in isolation. |

## What it checks (all read-only)

1. **Safe unpack** — isolated temp dir with hard zip-slip rejection (entries resolving
   outside the extract root are never written), total-size / per-entry / entry-count caps
   against zip bombs, and guaranteed cleanup. Nested `.jar`s are recursed up to `--max-depth`.
2. **Static checks**, each emitting a structured indicator (id, severity, evidence, file):
   - `nested_payload` / `nested_jar` — bundled `.exe/.dll/.so/.dylib/.bat/.ps1/.sh/.vbs/.py`
     and nested jars (a normal mod ships none).
   - `impostor_namespace` — classes under typosquatted namespaces such as `net/fabric/`
     (the real one is `net/fabricmc/`).
   - `ioc_*` — regex scan of extracted files **and** parsed class constant strings for
     Discord webhooks, `api.telegram.org`, pastebin, `Runtime`/`ProcessBuilder`,
     `URLClassLoader`/`defineClass`, base64→classloader staging, browser/credential paths
     (`Login Data`, `Cookies`, `AppData`, `.mozilla`, `.aws`), wallet/clipboard access,
     `/dev/tcp`, and `powershell`/`cmd` invocation.
   - `hashing` — SHA-256 of the jar and of every class file.
   - `manifest_*` — parses `META-INF/MANIFEST.MF`, surfaces `Main-Class` and code-injection
     attributes (`Premain-Class`, `Agent-Class`, …).
3. **YARA** (optional) — bundled starter rules in `src/jarsnitch/rules/` for a
   Fractureiser-style multi-stage dropper, the `net/fabric/` impostor tell, generic
   Discord-webhook exfil, and base64→classloader staging. If `yara-python` is not installed
   the stage is skipped with a note instead of crashing.
4. **VirusTotal** (optional, OFF by default) — if `JARSNITCH_VT_API_KEY` is set, the jar's
   SHA-256 is looked up **by hash only**. The file is never uploaded. If unset, skipped
   silently.

Class strings are read by a plain constant-pool byte parser. No class is ever loaded,
linked, or executed.

## Scoring model

Each indicator carries a severity with a fixed weight:

| Severity | Weight |
|----------|--------|
| INFO     | 0 |
| LOW      | 1 |
| MEDIUM   | 3 |
| HIGH     | 6 |

The report's **score** is the sum of all indicator weights. The verdict is deliberately
conservative:

- **FAIL** — score ≥ 10, **or** two or more HIGH indicators.
- **SUSPECT** — score > 0 but below the FAIL threshold (e.g. a single HIGH or a lone oddity).
- **PASS** — score 0.

So one bundled executable or one impostor class (HIGH, weight 6) lands as SUSPECT on its own,
while any two HIGH findings — the common shape of a real stealer — is a FAIL.

## Safety: dynamic analysis is human-in-the-loop

JarSnitch v1 is **static only**. If a jar comes back SUSPECT or FAIL and you need to confirm
behaviour, do dynamic analysis by hand, never on your daily machine and never automated by
this tool:

- Use a **throwaway VM** you can snapshot and revert. Take the snapshot *before* the sample
  ever runs, and revert to it afterwards.
- **Isolate the network.** No bridged access to your LAN or the internet. Fake services with
  an inert simulator such as INetSim so the sample reveals its callbacks without reaching a
  real C2.
- Put **zero real credentials or logins** in the VM — no browser profiles, no game accounts,
  no password managers, no tokens. A stealer takes whatever it finds.
- **Revert the snapshot** when done. Treat the VM as burned.

This methodology is documented here on purpose and is **not** automated in v1.

## Development

```bash
uv run pytest        # tests (fixtures are built at runtime; no real malware is shipped)
uv run ruff check    # lint
uv run ruff format   # format
uv run ty check src/ # type check
```
