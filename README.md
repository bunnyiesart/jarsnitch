# JarSnitch

A static triage scanner for sketchy Minecraft mod jars. Point it at a `.jar` and it pulls
the archive apart **without ever running it**, hunts for the things stealers leave behind,
and tells you `PASS`, `SUSPECT`, or `FAIL`.

The reason it exists: "just download the mod and see what happens" is how people get their
Discord, Microsoft, and browser passwords stolen. Trojanized mods are a recurring thing —
the 2023 Fractureiser outbreak shipped an infostealer through *hijacked author accounts* on
trusted mod sites, so "I only use CurseForge" was no defense. JarSnitch lets you check a jar
first instead of trusting it.

It's a defensive tool. It inspects; it carries no stealer or offensive code of its own, and
it never executes the sample it's analysing.

## Install

Needs [uv](https://docs.astral.sh/uv/) and Python 3.11+.

```bash
uv sync                 # core tool — stdlib only, no third-party runtime deps
uv sync --extra yara    # optional YARA rules (needs a buildable yara-python)
```

## Usage

```bash
uv run jarsnitch scan mod.jar            # report + verdict
uv run jarsnitch scan mod.jar --json     # same thing, machine-readable
uv run jarsnitch scan mod.jar --rules ./my-rules   # use your own YARA rules
uv run jarsnitch scan mod.jar --max-depth 5        # recurse nested jars deeper
```

The exit code *is* the verdict, so it drops straight into scripts: `0` = PASS, `1` = SUSPECT,
`2` = FAIL.

## What a run looks like

```
================================================================
  JarSnitch verdict: FAIL  (score 12)
================================================================
target : evil-mod.jar
sha256 : c72e451d314398f572d6051aab56347da4c7107ac1546427a346d774d48af8a2

Indicators:
  [HIGH] impostor_namespace: class under net/fabric/ impersonating net/fabricmc/
  [HIGH] nested_payload:     bundled non-Java payload (.exe)

FAIL - do not run. Analyse only in an isolated throwaway VM.
```

## What it looks for

Everything here is read-only. Nothing in the jar is loaded, linked, or run — class strings
come from a plain constant-pool byte parser, not from importing the class.

- **Bundled payloads.** A mod has no business shipping a `.exe`, `.dll`, `.so`, `.ps1`,
  `.sh`, `.py`, or a nested `.jar`. Finding one is a strong tell.
- **Impostor namespaces.** Classes under `net/fabric/` (the real loader is `net/fabricmc/`)
  and similar typosquats — the trick used by the SilentNet fake Fabric library.
- **Stealer strings.** Discord webhooks, `api.telegram.org`, pastebin, `Runtime.exec` /
  `ProcessBuilder`, `URLClassLoader` / `defineClass`, base64-then-load staging, browser and
  credential paths (`Login Data`, `Cookies`, `AppData`, `.mozilla`, `.aws`), wallet/clipboard
  access, `/dev/tcp`, and `powershell` / `cmd` calls.
- **Manifest.** Parses `META-INF/MANIFEST.MF` and surfaces the `Main-Class` plus Java-agent
  attributes (`Premain-Class`, `Agent-Class`) that can run code before the mod does.
- **Hashes.** SHA-256 of the jar and of every class file.

Two optional stages, both off unless you opt in:

- **YARA** — bundled rules for a Fractureiser-style dropper, the `net/fabric/` tell, generic
  webhook exfil, and base64→classloader staging. If `yara-python` isn't installed, this stage
  is skipped with a note rather than failing.
- **VirusTotal** — set `JARSNITCH_VT_API_KEY` and it looks the jar's SHA-256 up *by hash*.
  The file is never uploaded. No key, no lookup.

## How the verdict is decided

Each finding has a severity weight: INFO 0, LOW 1, MEDIUM 3, HIGH 6. The score is the sum.
It's deliberately cautious:

- **FAIL** — score ≥ 10, or two or more HIGH findings (the usual shape of a real stealer).
- **SUSPECT** — anything above zero but short of FAIL. One lone HIGH lands here, so a single
  oddity gets a human look rather than an automatic condemnation.
- **PASS** — nothing fired.

PASS means "nothing jumped out," not "certified safe." Still only run mods you actually need,
from their real source.

## If it comes back dirty

JarSnitch is static only. If a jar is SUSPECT or FAIL and you need to *watch* what it does,
do that by hand — never on your daily machine, and never automated by this tool:

- Use a VM you can snapshot and revert. Snapshot before the sample ever runs; revert after.
- Isolate the network. No bridge to your LAN or the internet. Point it at a fake-services
  simulator like INetSim so it reveals its callbacks without reaching a real server.
- Put nothing real in the VM — no logins, no browser profiles, no wallets, no tokens. A
  stealer takes whatever it can find.
- Treat the VM as burned when you're done and roll it back.

## Development

```bash
uv run pytest         # tests build their fixtures at runtime; no real malware is shipped
uv run ruff check     # lint
uv run ruff format    # format
uv run ty check src/  # types
```
