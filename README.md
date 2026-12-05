<h1 align="center">🦉 OBlast</h1>

<p align="center"><b>OS Command Injection Scanner</b><br/>
GET / POST / Header vectors · echo-marker &amp; time-based blind · WAF bypass · TXT/JSON/MD reports</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-requests-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBlast/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Test only applications you own or are authorised to assess; active injection probes must stay authorised. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBlast is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBlast detects and confirms OS command injection (CMDi) in web applications. It
injects echo markers and extracts the command output back out of the response,
and when output isn't reflected it falls back to time-based blind detection
(`sleep`). It carries 40+ delimiter payloads, WAF-bypass encodings, a built-in
command library, and injects through GET, POST and HTTP header vectors.

---

---

## 💭 Why I built this

Most CMDi testing is fiddly: you paste a payload, stare at the response, and try
to decide whether `uid=33(www-data)` is really in there or you imagined it.
OBlast takes the guesswork out — it wraps the injected command between two random
markers and only reports a finding when it can read the command's output back
between them, so a hit is a real hit. The blind mode does the same discipline
with timing. I wanted a focused CMDi tool that confirms rather than guesses, runs
through a proxy for Burp/ZAP, and has a dry-run so I can see exactly what it will
send before it sends anything. That is OBlast.

— Khaled.s.Haddad

---

---

## ✨ Features

- **Echo-marker confirmation** — a finding is only reported when the command's
  real output is extracted from between two random markers
- **Time-based blind detection** — baseline timing vs `sleep` payloads
- **GET / POST / Header** injection vectors (User-Agent, Referer, X-Forwarded-For…)
- **40+ delimiters** — Unix, Windows, URL-encoded, double-encoded, null-byte
- **WAF-bypass variants** — `${IFS}` / `$IFS$9` / `%09`, bash hex, quote-concat,
  backslash escaping
- **Concurrent probing**, **multi-parameter** scan and a **differential** probe
  (size/status/timing heuristics)
- **Dry-run** mode — preview every payload with no network I/O
- Proxy passthrough, cookie forwarding, built-in command library
- Reports in **TXT / JSON / Markdown**
- Interactive TUI and a scriptable CLI; `NO_COLOR` / pipe-safe output

---

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ — requires `requests`

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBlast` from the
[v1.0 release](https://github.com/owlsecx/OBlast/releases/tag/v1.0):

```bash
chmod +x OBlast
./OBlast
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBlast.git
cd OBlast
pip install requests
python3 -m oblast --help
```

---

## 🚀 Usage

Interactive TUI:

```bash
OBlast
```

CLI:

```bash
OBlast scan  -u "http://target/p.php?id=1" -p id            # echo-marker scan
OBlast blind -u "http://target/p.php?id=1" -p id -s 5       # time-based blind
OBlast quick -u "http://target/p.php?id=1" -p id -c id --delim ";"
OBlast headers -u "http://target/" -p x -c id               # header injection
OBlast dryrun -u "http://target/?id=1" -p id -c "cat /etc/passwd"   # no network
```

`dryrun` sends nothing — it just prints the payloads OBlast would fire, which is
the safest way to review a run first.

---

Run `python3 -m oblast` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
oblast/
oblast/__init__.py
oblast/__main__.py
oblast/actions.py
oblast/cli.py
oblast/collect.py
oblast/config.py
oblast/deps.py
oblast/http.py
oblast/identity.py
oblast/menu.py
oblast/model.py
oblast/payloads.py
oblast/report.py
oblast/ui.py
```

---

## 🔍 Transparency

OBlast is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OBlast/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OBlast is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
