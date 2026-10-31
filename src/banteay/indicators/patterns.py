"""Every regular expression and vocabulary list layer 0 uses, in one file.

Kept separate from the logic for three reasons:
  1. A pattern is data. When `.opus` files started being misread as domains
     in the .opus TLD, the fix was one list entry - not a code change.
  2. Tests can import a pattern directly and assert against it in isolation.
  3. Anchoring mistakes (`match` vs `search`, missing `$`) are the single
     most common bug class here, and they are easier to spot when every
     pattern is side by side.

Convention: patterns named `RE_*` are for *classifying a whole input* and are
fully anchored (`\\A...\\Z`). Patterns named `EX_*` are for *extracting from
prose* and are deliberately unanchored.
"""

from __future__ import annotations

import re
from collections.abc import Callable

# --------------------------------------------------------------- hashes
# Anchored: a 32-hex-character *substring* of a longer token is not an MD5.
RE_MD5 = re.compile(r"\A[a-fA-F0-9]{32}\Z")
RE_SHA1 = re.compile(r"\A[a-fA-F0-9]{40}\Z")
RE_SHA256 = re.compile(r"\A[a-fA-F0-9]{64}\Z")
RE_SHA512 = re.compile(r"\A[a-fA-F0-9]{128}\Z")

# ------------------------------------------------- catalogue identifiers
RE_CVE = re.compile(r"\ACVE-\d{4}-\d{4,7}\Z", re.I)
# Sub-techniques included: T1059.001. Exactly 4 digits after T.
RE_TECHNIQUE = re.compile(r"\AT\d{4}(?:\.\d{3})?\Z", re.I)
RE_TACTIC = re.compile(r"\ATA\d{4}\Z", re.I)
RE_GROUP = re.compile(r"\AG\d{4}\Z", re.I)
RE_SOFTWARE = re.compile(r"\AS\d{4}\Z", re.I)

# ------------------------------------------------------------- network
#: `host:port` as pasted from netstat / firewall exports. Host has no colon, so a
#: bare IPv6 address never matches; `[v6]:port` is the bracketed form.
RE_HOST_PORT = re.compile(r"\A(?P<host>\[[0-9A-Fa-f:.%A-Za-z0-9]+\]|[^\s:/\[\]@]+):(?P<port>\d{1,5})\Z")
#: `md5:<hex>`, `SHA256=<hex>`, `sha-1: <hex>` - feeds and tools label their digests.
HASH_PREFIX = re.compile(r"\A(?:md5|sha-?1|sha-?256|sha-?512|hash)\s*[:=]\s*", re.I)
#: Certificate-style fingerprint: `AA:BB:...` in whole bytes (16/20/32/64 of them).
COLON_HEX = re.compile(r"\A(?:[0-9A-Fa-f]{2}:){15,63}[0-9A-Fa-f]{2}\Z")

RE_ASN = re.compile(r"\AAS(\d{1,10})\Z", re.I)
# Scheme required. A bare `evil.com/x.exe` is handled separately in detect.py
# so that the "scheme inferred" note can be attached honestly.
RE_URL = re.compile(r"\A[a-z][a-z0-9+.\-]{1,15}://\S+\Z", re.I)
RE_EMAIL = re.compile(r"\A[^@\s]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}\Z")

# ---------------------------------------------------------- host artefacts
# Windows (C:\...) and UNC (\\server\share) and POSIX absolute paths.
RE_FILEPATH = re.compile(
    r"""\A(?:
        [A-Za-z]:\\[^\n\r]+          # C:\Users\x\evil.exe
      | \\\\[^\\\n\r]+\\[^\n\r]+     # \\server\share\evil.exe
      | /(?:[^/\0\n\r]+/)+[^/\0\n\r]+  # /usr/local/bin/evil  (2+ segments)
    )\Z""",
    re.X,
)
RE_REGISTRY = re.compile(
    r"\A(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\n\r]+\Z", re.I
)
RE_BTC = re.compile(r"\A(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{8,87})\Z")

# ----------------------------------------------------------- extraction
# Unanchored variants used by extract.py over free-form report text.
#: Parentheses and brackets are allowed *inside* a URL (`/wiki/Foo_(bar)`, `http://[::1]/`);
#: `_trim_url` in extract.py removes the unbalanced ones prose wraps around it.
EX_URL = re.compile(r"\b[a-z][a-z0-9+.\-]{1,15}://[^\s<>\"']+", re.I)
EX_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
#: Not after a dot: MITRE ATLAS ids are `AML.T0068`, a different catalogue from ATT&CK's T0068.
EX_TECHNIQUE = re.compile(r"(?<!\.)\bT\d{4}(?:\.\d{3})?\b")
EX_HASH = re.compile(r"\b[a-fA-F0-9]{32,128}\b")
EX_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}\b")
EX_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EX_CIDR = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/(?:3[0-2]|[12]?\d)\b")
#: Candidate IPv6 text; every hit is validated by `ipaddress`, so times
#: (`12:30:45`) and MAC addresses fall out there. Bounded groups keep it linear.
EX_IPV6 = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])")
#: A run of name characters longer than a hostname can be (253). Blanked
#: before the filename and domain passes: EX_DOMAIN re-scans to the end of a run from every
#: start position, so 40 KB of `a.a.a.` cost 11 s and 120 KB never finished.
LONG_HOST_RUN = re.compile(r"[A-Za-z0-9._\-]{254,}")  # `_` so filenames are covered too
EX_DOMAIN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+(?:xn--[A-Za-z0-9\-]{1,59}|[A-Za-z]{2,24})\b"
)

# -------------------------------------------------------------- vocabulary
#: File extensions that must never be read as a domain TLD.
#:
#: This list is why `invoice.zip` is a filename and not a host in the (real)
#: .zip TLD. It grew from real false positives: `sandworm.opus` - an audio
#: file on a Tor directory listing - was stored as a *domain* because media
#: formats were missing from the original list. Dark-web corpora are full of
#: file-listing and torrent-index pages, so `word.ext` false-domains are a
#: recurring shape of noise here, not a one-off.
FILE_EXTENSIONS: frozenset[str] = frozenset(
    ["exe", "dll", "sys", "scr", "com", "pif", "msi", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "pdf", "rtf", "odt", "ods", "odp", "one", "zip", "rar", "7z", "tar", "gz", "bz2", "xz", "tgz", "cab", "iso", "img", "dmg", "vhd", "vhdx", "ace", "arj", "lzh", "png", "jpg", "jpeg", "gif", "bmp", "svg", "webp", "ico", "tif", "tiff", "psd", "mp3", "mp4", "avi", "mkv", "mov", "wmv", "flv", "webm", "ogg", "opus", "flac", "wav", "aac", "m4a", "txt", "log", "csv", "json", "xml", "yaml", "yml", "ini", "cfg", "conf", "toml", "md", "markdown", "py", "rb", "pl", "php", "sh", "bash", "zsh", "c", "cpp", "h", "hpp", "go", "rs", "java", "class", "swift", "sql", "db", "sqlite", "sqlite3", "mdb", "bak", "dump", "torrent", "epub", "mobi", "apk", "ipa", "deb", "rpm", "bin", "dat", "tmp", "lnk", "url"]
)

#: Extensions above that are *also* real, delegated top-level domains.
#: An input ending in one of these is genuinely ambiguous.
TLD_AND_EXTENSION: frozenset[str] = frozenset(
    {"com", "sh", "md", "app", "dev", "ai", "tv", "gg", "pl", "py", "rs", "zip", "mov", "one"}
)

#: How each ambiguous extension is resolved. There is no clever rule that
#: decides this - it is a frequency judgement about CTI text specifically,
#: so it is written down as data and each side is justified:
#:
#:   file   - `setup.sh`, `dropper.py`, `invoice.zip`: in incident reports
#:            these are overwhelmingly files. The matching TLDs (.sh is the
#:            Ascension Islands, .py Paraguay, .zip a 2023 Google TLD) see
#:            almost no real-world hostname use.
#:   domain - `evil.com`, `c2.app`, `panel.dev`: .com alone is ~45% of all
#:            hostnames. `command.com` exists but is a 1980s DOS artefact,
#:            not something a 2026 incident report is describing.
#:
#: Either way the classification carries reduced confidence and a note, so
#: the UI can show the analyst that a judgement was made and what it was.
AMBIGUOUS_PREFERENCE: dict[str, str] = {
    "sh": "file",
    "py": "file",
    "rs": "file",
    "pl": "file",
    "md": "file",
    "zip": "file",
    "mov": "file",
    "gg": "file",
    "com": "domain",
    "app": "domain",
    "dev": "domain",
    "ai": "domain",
    "tv": "domain",
    "one": "domain",
}


def extension_preference(extension: str) -> str | None:
    """`'file'`, `'domain'`, or None when the extension is not a file type.

    The single place this judgement is made. `detect()` and `extract_iocs()`
    both call it, so a `word.ext` string can never be classified one way by
    the search box and the other way by report extraction - which would put
    two nodes in the graph for one thing.
    """
    ext = extension.lower()
    if ext not in FILE_EXTENSIONS:
        return None
    return AMBIGUOUS_PREFERENCE.get(ext, "file")


#: Filenames as they appear in prose. Unlike a hostname, a filename may
#: contain underscores (`Invoice_March.docx`), which is why extraction needs
#: its own pattern rather than reusing EX_DOMAIN - that pattern's hostname
#: charset silently skipped every underscored filename in a report.
EX_FILENAME = re.compile(
    r"\b[A-Za-z0-9][A-Za-z0-9._\-]{0,96}\.(?:" + "|".join(sorted(FILE_EXTENSIONS)) + r")\b",
    re.I,
)

#: Hosts that appear in nearly every report and carry no intelligence value.
#: Extracting them creates thousands of meaningless nodes that swamp the graph.
DOMAIN_STOPLIST: frozenset[str] = frozenset(
    ["example.com", "example.org", "example.net", "localhost", "localdomain", "google.com", "www.google.com", "microsoft.com", "www.microsoft.com", "apple.com", "github.com", "www.github.com", "gitlab.com", "bitbucket.org", "twitter.com", "x.com", "facebook.com", "linkedin.com", "youtube.com", "t.me", "wikipedia.org", "en.wikipedia.org", "archive.org", "web.archive.org", "virustotal.com", "www.virustotal.com", "any.run", "app.any.run", "mitre.org", "attack.mitre.org", "cve.mitre.org", "nvd.nist.gov", "cisa.gov", "abuse.ch", "urlhaus.abuse.ch", "feodotracker.abuse.ch", "schema.org", "w3.org", "www.w3.org", "mozilla.org"]
)

#: Hosting platforms whose BARE name is not an indicator ("attackers abuse workers.dev") while a site
#: on them is (`evil-kit.workers.dev`). Exact match only - unlike DOMAIN_STOPLIST, subdomains stay.
PLATFORM_DOMAINS: frozenset[str] = frozenset(
    ["workers.dev", "pages.dev", "vercel.app", "netlify.app", "github.io", "gitlab.io", "herokuapp.com",
     "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net", "cloudfront.net", "amazonaws.com",
     "s3.amazonaws.com", "firebaseapp.com", "web.app", "appspot.com", "blogspot.com", "trycloudflare.com",
     "ngrok.io", "ngrok-free.app", "glitch.me", "onrender.com", "railway.app", "up.railway.app", "railway.com",
     "replit.app", "r2.dev"]
)

#: Antivirus detection names look like hostnames: Talos writes `W32.228C316455-95.SBX.TG` and
#: `Win.Dropper.Miner::95.sbx.tg`, and .tg is Togo's real TLD (5 fake domains in one post, 2026-09-24).
DETECTION_NAME_PREFIXES: tuple[str, ...] = ("w32.", "w64.", "win32.", "win64.")
DETECTION_NAME_SUFFIXES: tuple[str, ...] = (".sbx.tg",)
DETECTION_NAME_EXACT: frozenset[str] = frozenset(["sbx.tg"])

#: Defanging substitutions, applied in order. Analysts paste indicators in
#: defanged form so they are not clickable in chat clients and tickets;
#: every one of these must round-trip back to the real value.
def _spelled_dot(match: re.Match[str]) -> str:
    """`evil dot com` -> `evil.com`, but `the red dot indicates` is left alone.

    The bare `\\s+dot\\s+` rule this replaces turned every English "dot" into a
    full stop. A spelled dot is only believed when what follows it is a real TLD
    or another spelled dot (`evil dot co dot uk`)."""
    from .tlds import EXTRACTABLE_TLDS

    following = match.group("next")
    more = match.group("more")
    if more or following.lower() in EXTRACTABLE_TLDS:
        return "." + following + ("." if more else "")
    return match.group(0)


#: `[at]`/`(at)` are unambiguous. A bare " at " is not: it is also English
#: ("hosted at evil.com" became the email `hosted@evil.com` and the domain was
#: lost). It is believed only when the address after it is *also* defanged.
_SPELLED_AT = re.compile(
    r"\s+at\s+(?=[A-Za-z0-9\-]+(?:\s+dot\s+|\s*[\[(]\s*(?:\.|dot)\s*[\])]))", re.I
)
_SPELLED_DOT = re.compile(r"\s+dot\s+(?P<next>[A-Za-z0-9\-]+)(?P<more>\s+dot\s+)?", re.I)

DEFANG_RULES: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    (re.compile(r"\bh(?:xx|XX|\*\*)p(s?)\b", re.I), r"http\1"),
    (re.compile(r"\bmeow(s?)://", re.I), r"http\1://"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (_SPELLED_AT, "@"),
    (re.compile(r"\[\s*\.\s*\]"), "."),
    (re.compile(r"\(\s*\.\s*\)"), "."),
    (re.compile(r"\{\s*\.\s*\}"), "."),
    (re.compile(r"\[\s*dot\s*\]", re.I), "."),
    (re.compile(r"\(\s*dot\s*\)", re.I), "."),
    (_SPELLED_DOT, _spelled_dot),
    (re.compile(r"\\\."), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*(?:@|at)\s*\]", re.I), "@"),
    (re.compile(r"\(\s*(?:@|at)\s*\)", re.I), "@"),
)

#: Refanging (the inverse) - used when exporting so an analyst can paste a
#: report into a ticket without arming a live link.
REFANG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bhttp(s?)://", re.I), r"hxxp\1://"),
    (re.compile(r"\."), "[.]"),
    (re.compile(r"@"), "[at]"),
)
