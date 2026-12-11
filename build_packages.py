"""One-command pipeline for TerraMaster TOS app ports.

The porting procedure was established over the first three apps
(File Browser, Flatnotes, ntfy) but stayed half-manual: the build
script existed (work/terramaster-apps/build_packages.py), while the
official self-test runs, the sha256 cross-checks and the release-asset
staging were done by hand, once per app per architecture. This module
folds all of it into one command:

    python3 -m bounty_hunter.tos_pipeline all --app flatnotes

Stages (each is also a subcommand of its own):

  build    Render the 4 package files from src/<key>/ (docker-compose
           template with __APP_ID__, <key>.lang with __PUBLISHER__,
           <key>.svg) and pack dist/<key>/<platform>/<appid>.tar.gz
           plus its .sha256 sidecar, for x86_64 and aarch64. The tar
           is built deterministically (fixed mtime/uid/gid, sorted
           names, gzip mtime 0), so rebuilding the same sources
           reproduces the same sha256 — that is what makes the verify
           stage meaningful.
  check    Run the official TOSAppSelfTestingTool (-c, with a Markdown
           report exported to reports/<platform>/) on both archives.
           Exit 0 of the tool = passed, 1 = blocking findings, 2 = the
           check itself could not run (usage/environment).
  verify   Offline consistency proof, no tool needed: sidecar digest
           matches the archive, the archive holds exactly the 4 files,
           the unpacked/ copies are byte-identical to the archive
           contents, and config.ini's platform matches its directory.
           Also the pre-submission gate: the .lang file has all 26
           sections with name/auth/descript, the config / compose /
           x-app-meta ports agree, the icon field points at the
           packaged icon, and host ports are unique across apps
           (x86_64 and aarch64 of one app share a port by design).
  release  Copy the archives to <key>_x86_64.tar.gz /
           <key>_aarch64.tar.gz (the GitHub release-asset names) and
           prove by sha256 that the copies are the checked bytes.
           Local staging only — uploading stays a separate step.

Adding an app: create src/<key>/ (docker-compose.yml, <key>.lang,
<key>.svg, upstream-LICENSE.txt) in the workspace and add one APPS
entry here. The workspace defaults to work/terramaster-apps and the
checker binary to work/terramaster/tools/TOSAppSelfTestingTool_amd64;
both are overridable. The publisher MUST match the developer name
registered on https://developer.terra-master.com.

File Browser keeps its own work/terramaster/build_package.py: its
compose sources predate the __APP_ID__ token convention and the app
is already submitted, so it is deliberately not folded in here.
"""

from __future__ import annotations

import argparse
import configparser
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_WORKSPACE = REPO_ROOT
DEFAULT_TOOL = REPO_ROOT / "tools" / "TOSAppSelfTestingTool_amd64"
DEFAULT_PUBLISHER = "fe2131-art"

PLATFORMS = ("x86_64", "aarch64")


@dataclass(frozen=True)
class AppSpec:
    key: str
    app_id: str
    version: str
    host_port: int
    help_url: str
    official_url: str
    category: str = "Utilities"
    # Review-disclosure fields (2026-12-10 On Hold findings C2/C8):
    # the upstream licence name and the third-party API disclosure
    # sentence injected into every descript by render_files.  Empty
    # means "not yet declared" and verify_app flags the package, so
    # a new app cannot reach submission-ready without them.
    license_name: str = ""
    api_disclosure: str = ""
    # Root-start exemption reason (review S11/V1): non-empty only
    # when the upstream image must start as root (chown the TOS
    # data folder / generate keys, then drop privileges, or no
    # chown step exists).  Injected into every descript and must
    # also be stated in the submission Remarks.
    root_exemption: str = ""


APPS = {
  "papra": AppSpec(
      key="papra",
      app_id="papra-fe2131art",
      version="26.7.1",
      host_port=18545,
      help_url="https://github.com/papra-hq/papra",
      official_url="https://github.com/papra-hq/papra",
      license_name="AGPL-3.0",
      api_disclosure="Third-party connection "
                     "disclosure: this package "
                     "makes no third-party API "
                     "calls and sends no data "
                     "off the NAS. Intake "
                     "emails (OwlRelay), folder "
                     "ingestion, SMTP/Resend "
                     "mail sending, S3/Azure "
                     "document storage and "
                     "OAuth providers are "
                     "disabled or unset and "
                     "only contact outside "
                     "services if you "
                     "configure them yourself "
                     "in a papra.config file "
                     "in the app data folder. "
                     "OCR runs locally. No "
                     "analytics or telemetry. "
                     "No fixed default "
                     "credentials: create your "
                     "account on first visit "
                     "(first user becomes "
                     "admin, registration "
                     "stays open on the LAN) "
                     "and a random auth secret "
                     "is generated on first "
                     "start into "
                     "data/config/auth-"
                     "secret.txt in the app "
                     "data folder. Plain HTTP, "
                     "trusted LAN only, never "
                     "expose it to the "
                     "internet.",
  ),
}


def package_file_names(spec: AppSpec) -> tuple:
    """The exactly-4 files at the archive root, in archive order."""
    return ("config.ini", f"{spec.app_id}.lang", f"{spec.app_id}.svg",
            "docker-compose.yml")


def config_ini(spec: AppSpec, publisher: str, platform: str) -> str:
    cfg = {
        "id": spec.app_id,
        "icon": f"/images/icons/{spec.app_id}.svg",
        "publisher": publisher,
        "path": "http://${ip}:%d" % spec.host_port,
        "exec": True,
        "open_path": True,
        "resize": True,
        "maxmin": True,
        "width": 0,
        "height": 0,
        "help": spec.help_url,
        "version": spec.version,
        "beta": False,
        "low_version": "TOS7.0",
        "category": [spec.category],
        "depend": ["DockerEngine"],
        "relation": ["docker", "DockerEngine"],
        "platform": platform,
        "official": spec.official_url,
        "application_type": "docker",
        "system_id": "",
        "package": "",
        "compose_project": spec.app_id,
        "user": spec.app_id,
        "allow_open_in_mobile": False,
    }
    return json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"


def disclosure_block(spec: AppSpec) -> str:
    """Privacy / licence / third-party API disclosure (review codes
    C3-C8 and C2, first seen in the 2026-12-10 On Hold reports).

    Appended to every language's descript at render time so the
    disclosure ships inside the package itself; the same text is
    what readme_text puts in the public repository README, which
    is the publicly reachable page the C3 remediation asks for.
    Missing spec fields produce explicit TODO markers that
    verify_app flags instead of silently shipping.
    """
    licence = spec.license_name or "TODO-LICENCE-NOT-DECLARED"
    api = spec.api_disclosure or "TODO-API-DISCLOSURE-NOT-DECLARED"
    return (
        " Privacy policy: this package stores all application data "
        "only in its TOS data folder on this NAS. The packager "
        "collects no personal data, and no data is shared with "
        "third parties except as stated in the third-party API "
        "disclosure below. Data is retained until the user deletes "
        "it in the application or uninstalls with data deletion; "
        "users can access, correct and delete their data through "
        "the application and the NAS file manager, which is also "
        "the deletion channel. Security measures: keep the NAS "
        "and this application updated and use it on a trusted "
        "network as described above. "
        f"Licence: packaged unmodified from the official upstream "
        f"Docker image under the {licence} licence; the full "
        "licence text is in the public source repository "
        "(upstream-LICENSE.txt) and all trademarks belong to "
        f"their owners. {api}"
        + (f" Root-start exemption: {spec.root_exemption}"
           if spec.root_exemption else ""))


def readme_text(spec: AppSpec, publisher: str) -> str:
    """Public-repository README skeleton satisfying C10/C3/C2:
    package contents, directory layout, privacy policy, licence
    attribution and third-party API disclosure in one page."""
    return f"""# {spec.key} for TOS 7 (TerraMaster App Center package)

A TOS 7 Docker application package for {spec.key} {spec.version},
packaged unmodified from the official upstream Docker image.
Official site: {spec.official_url}
Help / documentation: {spec.help_url}
Publisher: {publisher}

## Package contents

The submitted package (`{spec.app_id}.tar.gz`, attached to this
repository's Releases) contains exactly four files at the root:
`config.ini`, `{spec.app_id}.lang`, `{spec.app_id}.svg` and
`docker-compose.yml`, per Chapter 9 of the TOS 7 Application
Development Guide. This repository holds the package sources
(`src/`), the build script (`build_packages.py`) and the upstream
licence text (`upstream-LICENSE.txt`).

## Privacy policy

{disclosure_block(spec).strip()}

## Licence

Upstream licence: {spec.license_name or "TODO-LICENCE-NOT-DECLARED"}
(full text in `upstream-LICENSE.txt`). This packaging is not
affiliated with or endorsed by the upstream project; all
trademarks belong to their owners.

## Third-party API disclosure

{spec.api_disclosure or "TODO-API-DISCLOSURE-NOT-DECLARED"}
"""


def _inject_disclosure(lang_text: str, spec: AppSpec) -> str:
    """Append the disclosure block to every descript value."""
    block = disclosure_block(spec).replace('"', "'")
    out = []
    for line in lang_text.splitlines():
        m = re.match(r'^(\s*descript\s*=\s*")(.*)("\s*)$', line)
        if m and "Privacy policy:" not in m.group(2):
            line = m.group(1) + m.group(2) + block + m.group(3)
        else:
            m2 = re.match(r"^(\s*descript\s*=\s*)(\S.*)$", line)
            if m2 and "Privacy policy:" not in m2.group(2):
                line = m2.group(1) + m2.group(2) + block
        out.append(line)
    return "\n".join(out) + ("\n" if lang_text.endswith("\n") else "")


def render_files(workspace: Path, spec: AppSpec,
                 publisher: str, platform: str) -> dict:
    """Render the 4 package files for one platform from src/<key>/."""
    src = workspace / "src" / spec.key
    lang_text = (src / f"{spec.key}.lang").read_text(encoding="utf-8")
    if "__PUBLISHER__" not in lang_text:
        raise ValueError(
            f"{spec.key}: lang file has no __PUBLISHER__ token; "
            "the publisher would silently be missing")
    lang_text = _inject_disclosure(lang_text, spec)
    lang_text = lang_text.replace("__PUBLISHER__", publisher)
    compose_text = (src / "docker-compose.yml").read_text(encoding="utf-8")
    if "__APP_ID__" not in compose_text:
        raise ValueError(
            f"{spec.key}: compose file has no __APP_ID__ token; "
            "the app id would silently be missing")
    compose_text = compose_text.replace("__APP_ID__", spec.app_id)
    # Portal icon rule (observed 2026-12-10, #103): Icon
    # Compliance requires a clean SVG <= 50 KB with <= 50 nodes.
    # The #103 failure was a truncated SVG (missing </svg>);
    # the portal's first error text misleadingly said PNG/JPG.
    icon_bytes = (src / f"{spec.key}.svg").read_bytes()
    return {
        "config.ini": config_ini(spec, publisher, platform),
        f"{spec.app_id}.lang": lang_text,
        f"{spec.app_id}.svg": icon_bytes,
        "docker-compose.yml": compose_text,
    }


def _write_tar(tar_path: Path, files: dict) -> None:
    """Write files as a deterministic .tar.gz (reproducible bytes)."""
    with open(tar_path, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                           mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name in sorted(files):
                    data = files[name]
                    if isinstance(data, str):
                        data = data.encode("utf-8")
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mode = 0o644
                    tar.addfile(info, io.BytesIO(data))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_app(workspace: Path, spec: AppSpec, publisher: str) -> list:
    """Build both platform archives; returns the archive paths."""
    archives = []
    for platform in PLATFORMS:
        files = render_files(workspace, spec, publisher, platform)
        plat_dir = workspace / "dist" / spec.key / platform
        if plat_dir.exists():
            shutil.rmtree(plat_dir)
        stage = plat_dir / "unpacked"
        stage.mkdir(parents=True)
        for name in package_file_names(spec):
            data = files[name]
            if isinstance(data, str):
                data = data.encode("utf-8")
            (stage / name).write_bytes(data)
        tar_path = plat_dir / f"{spec.app_id}.tar.gz"
        _write_tar(tar_path, files)
        digest = sha256_file(tar_path)
        (plat_dir / f"{spec.app_id}.tar.gz.sha256").write_text(
            f"{digest}  {spec.app_id}.tar.gz\n", encoding="utf-8")
        archives.append(tar_path)
    return archives


_LANG_SECTIONS = 26
_LANG_FIELDS = ("name", "auth", "descript")
_META_PORT = re.compile(r"x-app-meta:\s*\n\s*web:\s*\n\s*port:\s*(\d+)")
_PORT_MAPPING = re.compile(r'"(\d+):(\d+)"')


def _parse_port(digits) -> int | None:
    """Port number from a digit run, or None when there is none.

    A digit run past Python's int-string limit (4300 digits) is
    corrupt data, not a port: int() would raise ValueError and
    abort verify for every remaining platform/app, so it reads
    as "no port" and the caller reports it as a problem.
    """
    if digits is None:
        return None
    try:
        return int(digits)
    except ValueError:
        return None


def _ports_from_compose(text: str) -> tuple:
    """(host port from the ports mapping, port from x-app-meta)."""
    host = None
    block = re.search(r"ports:\s*\n((?:[ \t]+-.*\n?)+)", text)
    if block:
        found = _PORT_MAPPING.search(block.group(1))
        if found:
            host = _parse_port(found.group(1))
    meta = _META_PORT.search(text)
    return host, _parse_port(meta.group(1) if meta else None)


# Portal App ID rule (observed 2026-12-10, #105): every
# hyphen-separated segment must be 2-32 chars and not a
# reserved keyword. "api" in apprise-api-fe2131art was
# rejected; renamed to apprise-fe2131art. The list below
# is the portal's own error text, abridged to segments
# plausible in app names plus the full set it printed.
_RESERVED_SEGMENTS = frozenset(
    "system api admin root test default app tos nas terra master "
    "terramaster docker container service server client web http "
    "https www mail ftp ssh dns dhcp vpn proxy db sql data backup "
    "file media photo video music download upload share cloud "
    "storage disk volume network user guest public private config "
    "setting settings log logs temp tmp cache bin lib etc var home "
    "boot dev proc sys run opt usr sbin mnt srv html cgi php java "
    "python node go rust perl ruby shell bash sh cmd exec process "
    "thread memory cpu gpu ram swap kernel driver module plugin "
    "extension addon widget theme template layout style script code "
    "source build release version update upgrade install uninstall "
    "setup init start stop restart status health monitor alert "
    "notification message chat forum blog wiki cms portal gateway "
    "router switch firewall security auth login logout register "
    "account profile password token key cert ssl tls encrypt "
    "decrypt hash sign verify license copyright trademark patent "
    "legal terms privacy policy rule permission role group team "
    "organization company enterprise business personal family "
    "friend social community shared common general special custom "
    "standard basic premium pro plus max min ultra super hyper "
    "mega giga tera peta exa zetta yotta kilo milli micro nano "
    "pico femto atto zepto yocto bit byte word dword qword int "
    "float double char string bool boolean true false null void "
    "undefined nan inf infinity zero one two three alpha beta "
    "gamma delta epsilon zeta eta theta iota kappa lambda mu nu "
    "xi omicron pi rho sigma tau upsilon phi chi psi omega".split())


def _check_app_id(label: str, spec: AppSpec) -> list:
    problems = []
    for seg in spec.app_id.split("-"):
        if not 2 <= len(seg) <= 32:
            problems.append(
                f"{label}: app id segment {seg!r} is not 2-32 "
                "characters (portal rule)")
        elif seg in _RESERVED_SEGMENTS:
            problems.append(
                f"{label}: app id segment {seg!r} is a portal "
                "reserved keyword; rename the app id")
    return problems

def _check_icon(label: str, spec: AppSpec, members: dict) -> list:
    """Portal Icon Compliance gate (observed 2026-12-10, #103):
    clean SVG, <= 50 KB, <= 50 nodes, no script/external refs.
    A truncated SVG (missing </svg>) failed this check."""
    import xml.etree.ElementTree as ET
    name = f"{spec.app_id}.svg"
    data = members.get(name, b"")
    if len(data) > 50 * 1024:
        return [f"{label}: {name} is {len(data)} bytes, over the "
                "portal 50 KB icon limit"]
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        return [f"{label}: {name} is not well-formed SVG ({exc}); "
                "the portal Icon Compliance check rejects it"]
    nodes = sum(1 for _ in root.iter())
    if nodes > 50:
        return [f"{label}: {name} has {nodes} nodes, over the "
                "portal 50-node icon limit"]
    text = data.decode("utf-8", errors="replace").lower()
    for bad in ("<script", "xlink:href", "href=", "<image",
                "<foreignobject"):
        if bad in text:
            return [f"{label}: {name} contains {bad!r}; the portal "
                    "requires a clean SVG icon"]
    return []

def _comments_inside_sequence(compose: str) -> bool:
    """Guide 9.3 Rule 3: no comment lines inside the volumes/ports
    sequences; the installer parses those blocks line by line and a
    comment aborts the block (the chown step is silently skipped)."""
    lines = compose.splitlines()
    for i, line in enumerate(lines):
        if re.match(r"\s*(volumes|ports):\s*$", line):
            indent = len(line) - len(line.lstrip())
            for nxt in lines[i + 1:]:
                if not nxt.strip():
                    continue
                if len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                if nxt.strip().startswith("#"):
                    return True
    return False


def _check_review(label: str, spec: AppSpec, members: dict) -> list:
    """Review-standards gate (2026-12-10 On Hold codes C2/C3-C8,
    F1, S11).  The official self-test passing 29/29 did not stop
    the first three apps being put On Hold, so the review criteria
    are enforced here on the exact archive bytes."""
    problems = []
    lang = members.get(f"{spec.app_id}.lang", b"").decode(
        "utf-8", errors="replace")
    compose = members.get("docker-compose.yml", b"").decode(
        "utf-8", errors="replace")
    if "Privacy policy:" not in lang:
        problems.append(
            f"{label}: no privacy policy in descript (review C3-C7)")
    if "TODO-LICENCE-NOT-DECLARED" in lang or not spec.license_name:
        problems.append(
            f"{label}: upstream licence not declared in AppSpec "
            "(review C2); set license_name")
    if "TODO-API-DISCLOSURE-NOT-DECLARED" in lang \
            or not spec.api_disclosure:
        problems.append(
            f"{label}: third-party API disclosure not declared in "
            "AppSpec (review C8); set api_disclosure, stating "
            "endpoints/data/destination or that none are called")
    m = re.search(r"container_name:\s*(\S+)", compose)
    if not m or m.group(1) != spec.app_id:
        problems.append(
            f"{label}: container_name "
            f"{m.group(1) if m else 'missing'!r} != app id "
            f"{spec.app_id!r} (template rule, F1 risk)")
    if _comments_inside_sequence(compose):
        problems.append(
            f"{label}: comment inside volumes/ports sequence "
            "(guide 9.3 Rule 3; installer chown is skipped)")
    if "healthcheck" not in compose:
        problems.append(f"{label}: no healthcheck (template rule)")
    user = re.search(r"^\s*user:\s*\"?([0-9]+)", compose, re.M)
    if not user:
        problems.append(
            f"{label}: no user field; defaults to root "
            "(guide 9.4, review S11/V1)")
    elif user.group(1) == "0" and not spec.root_exemption:
        problems.append(
            f"{label}: user is root with no root_exemption declared "
            "in AppSpec (guide 9.4, review S11/V1); use a non-root "
            "UID or declare the exemption reason, which is "
            "injected into every descript and must be stated in "
            "the submission remarks")
    img = re.search(r"image:\s*(\S+)", compose)
    image = img.group(1) if img else ""
    if image.startswith(("ghcr.io/", "quay.io/")) or "://" in image:
        problems.append(
            f"{label}: image {image!r} is not on Docker Hub "
            "(review one-vote veto)")
    if image and (image.endswith(":latest")
                  or ":" not in image.rsplit("/", 1)[-1]):
        problems.append(
            f"{label}: image {image!r} has no fixed version tag")
    if "privileged: true" in compose:
        problems.append(f"{label}: privileged mode is prohibited")
    if "network_mode: host" in compose:
        problems.append(f"{label}: network_mode host is prohibited")
    return problems


def verify_readme(workspace: Path, spec: AppSpec) -> list:
    """C10 gate for the public repository README, when the trimmed
    repo exists locally (repos/tos-<key>/).  Before the repo is
    created there is nothing to check; readme_text() generates a
    compliant README to publish with it."""
    readme = workspace / "repos" / f"tos-{spec.key}" / "README.md"
    if not readme.exists():
        return []
    try:
        text = readme.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        # A README that exists but cannot be read (a directory in
        # its place, unreadable permissions) used to crash verify
        # with IsADirectoryError / PermissionError, aborting the
        # remaining apps. It is a problem for this app, like an
        # unreadable staged file in verify_app.
        return [f"{spec.key}: repo README unreadable ({exc})"]
    problems = []
    for needle, code in (("privacy", "C3"), ("licen", "C2"),
                         ("third-party", "C8")):
        if needle not in text.lower():
            problems.append(
                f"{spec.key}: repo README has no {needle} section "
                f"(review {code}/C10); regenerate with readme_text()")
    if "TODO-" in text:
        problems.append(
            f"{spec.key}: repo README still contains TODO markers")
    return problems


def _check_listing(label: str, cfg, members: dict,
                   spec: AppSpec) -> list:
    """Pre-submission gate: lang completeness, port agreement, icon.

    Runs on the archive members (the exact bytes that would ship), so
    a defect in the sources is caught even when the build itself
    succeeded. A malformed file is a problem, never an exception.
    """
    problems = _check_app_id(label, spec)
    lang_name = f"{spec.app_id}.lang"
    try:
        lang_text = members[lang_name].decode("utf-8")
    except (KeyError, UnicodeDecodeError) as exc:
        problems.append(f"{label}: {lang_name} unreadable ({exc})")
        lang_text = None
    if lang_text is not None:
        # .lang values are plain text, not templates: with the
        # default interpolation a descript containing a bare "%"
        # ("100% local") raises InterpolationSyntaxError from
        # parser[section].get() below, outside the read_string
        # guard, and aborts verify for every remaining app instead
        # of reading the value literally.
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(lang_text)
        except configparser.Error as exc:
            problems.append(f"{label}: {lang_name} unparsable ({exc})")
        else:
            if len(parser.sections()) != _LANG_SECTIONS:
                problems.append(
                    f"{label}: {lang_name} has "
                    f"{len(parser.sections())} sections, expected "
                    f"{_LANG_SECTIONS}")
            for section in parser.sections():
                for field in _LANG_FIELDS:
                    if not parser[section].get(field):
                        problems.append(
                            f"{label}: {lang_name} [{section}] "
                            f"missing {field}")
    if cfg is not None:
        found = re.search(r":(\d+)$", str(cfg.get("path", "")))
        cfg_port = _parse_port(found.group(1) if found else None)
        host_port, meta_port = _ports_from_compose(
            members["docker-compose.yml"].decode("utf-8",
                                                 errors="replace"))
        if cfg_port is None:
            problems.append(f"{label}: config.ini path has no port")
        elif host_port is None:
            problems.append(
                f"{label}: docker-compose.yml has no host port")
        elif meta_port is None:
            problems.append(
                f"{label}: docker-compose.yml has no x-app-meta port")
        elif not (cfg_port == host_port == meta_port):
            problems.append(
                f"{label}: port mismatch (config {cfg_port}, compose "
                f"{host_port}, x-app-meta {meta_port})")
        icon = cfg.get("icon", "")
        expected_icon = f"/images/icons/{spec.app_id}.svg"
        if icon != expected_icon:
            problems.append(
                f"{label}: config.ini icon is {icon!r}, expected "
                f"{expected_icon!r}")
        else:
            problems.extend(_check_icon(label, spec, members))
    problems.extend(_check_review(label, spec, members))
    return problems


def verify_ports_unique(workspace: Path, specs) -> list:
    """Host ports must be unique across apps (one port per app).

    x86_64 and aarch64 of the same app share the port by design —
    only one platform installs on a NAS — so uniqueness is checked
    per app, from the built x86_64 config. Apps with no built
    archive are skipped here; verify_app already reports them.
    """
    problems = []
    seen = {}
    for spec in specs:
        cfg_path = (workspace / "dist" / spec.key / "x86_64"
                    / "unpacked" / "config.ini")
        if not cfg_path.exists():
            continue
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (ValueError, OSError, RecursionError):
            # RecursionError: a deeply nested config.ini has no
            # readable port, like unparsable JSON.
            continue
        # A config.ini that parses to a non-object has no "path" to
        # read: cfg.get would raise AttributeError, which the except
        # above does not catch, and abort the whole verify stage.
        if not isinstance(cfg, dict):
            continue
        found = re.search(r":(\d+)$", str(cfg.get("path", "")))
        port = _parse_port(found.group(1) if found else None)
        if port is None:
            continue
        if port in seen:
            problems.append(
                f"host port {port} is used by both {seen[port]} "
                f"and {spec.key}")
        else:
            seen[port] = spec.key
    return problems


def verify_app(workspace: Path, spec: AppSpec) -> list:
    """Offline consistency checks; returns problem strings ([] = ok).

    A malformed artifact is a problem, never an exception: an empty
    sidecar, an unreadable archive or an unparsable config.ini is
    reported for its platform and the other platform is still
    checked, so one bad file cannot hide the state of the rest.
    """
    problems = []
    for platform in PLATFORMS:
        plat_dir = workspace / "dist" / spec.key / platform
        tar_path = plat_dir / f"{spec.app_id}.tar.gz"
        label = f"{spec.key}/{platform}"
        if not tar_path.exists():
            problems.append(f"{label}: archive missing: {tar_path}")
            continue
        sidecar = plat_dir / f"{spec.app_id}.tar.gz.sha256"
        if not sidecar.exists():
            problems.append(f"{label}: sha256 sidecar missing")
        else:
            try:
                parts = sidecar.read_text(encoding="utf-8").split()
            except (ValueError, OSError) as exc:
                # A sidecar that is not UTF-8 text (UnicodeDecodeError
                # is a ValueError) used to crash verify outright,
                # hiding the other platform. It is a problem for its
                # platform, like an empty sidecar.
                problems.append(f"{label}: sha256 sidecar unreadable "
                                f"({exc})")
            else:
                if not parts:
                    problems.append(f"{label}: sha256 sidecar empty")
                else:
                    recorded = parts[0]
                    try:
                        actual = sha256_file(tar_path)
                    except OSError as exc:
                        # An archive that cannot be read at all (a
                        # directory in its place, unreadable
                        # permissions) used to crash verify here with
                        # IsADirectoryError / PermissionError, hiding
                        # the other platform. It is a problem for its
                        # platform, like an unreadable archive below.
                        problems.append(f"{label}: archive unreadable "
                                        f"({exc})")
                        continue
                    if recorded != actual:
                        problems.append(
                            f"{label}: sha256 mismatch (sidecar "
                            f"{recorded}, actual {actual})")
        try:
            with tarfile.open(tar_path, "r:gz") as tar:
                members = {m.name: tar.extractfile(m).read()
                           for m in tar.getmembers() if m.isfile()}
        except (tarfile.TarError, EOFError, OSError) as exc:
            problems.append(f"{label}: archive unreadable ({exc})")
            continue
        expected = set(package_file_names(spec))
        if set(members) != expected:
            problems.append(
                f"{label}: archive files {sorted(members)} "
                f"!= expected {sorted(expected)}")
            continue
        try:
            cfg = json.loads(members["config.ini"].decode("utf-8"))
        except (ValueError, RecursionError):
            # RecursionError: a deeply nested config.ini is invalid
            # JSON for verify purposes, not a crash.
            problems.append(f"{label}: config.ini is not valid JSON")
            cfg = None
        # A config.ini that parses to a non-object (a list, a string,
        # a number) is not a config at all: cfg.get below would raise
        # AttributeError and abort the whole verify run, hiding the
        # other platform. Report it like unparsable JSON instead.
        if cfg is not None and not isinstance(cfg, dict):
            problems.append(f"{label}: config.ini is not a JSON object")
            cfg = None
        if cfg is not None:
            if cfg.get("platform") != platform:
                problems.append(
                    f"{label}: config.ini platform is "
                    f"{cfg.get('platform')!r}, expected {platform!r}")
            if cfg.get("id") != spec.app_id:
                problems.append(
                    f"{label}: config.ini id is {cfg.get('id')!r}, "
                    f"expected {spec.app_id!r}")
        problems.extend(_check_listing(label, cfg, members, spec))
        for name, data in members.items():
            staged = plat_dir / "unpacked" / name
            if not staged.exists():
                problems.append(f"{label}: unpacked/{name} missing")
            else:
                try:
                    staged_bytes = staged.read_bytes()
                except OSError as exc:
                    # A staged file that cannot be read (a directory in
                    # its place, unreadable permissions) used to crash
                    # verify with IsADirectoryError / PermissionError,
                    # hiding the other platform. It is a problem for
                    # its platform, like a missing staged file.
                    problems.append(f"{label}: unpacked/{name} "
                                    f"unreadable ({exc})")
                else:
                    if staged_bytes != data:
                        problems.append(
                            f"{label}: unpacked/{name} differs "
                            "from archive")
    problems.extend(verify_readme(workspace, spec))
    return problems


@dataclass
class CheckResult:
    archive: Path
    status: str  # "passed" | "failed" | "error"
    detail: str
    report: Path | None


_REPORT_COUNTS = re.compile(r"passed (\d+) / failed (\d+)")

# The self-test tool is an external binary: without a timeout a hung
# tool stalls the whole check stage (main() has no handler around
# it), so the remaining apps are never checked. Bound it, and report
# the expiry as an "error" result like an unrunnable tool, so the
# run records that app's failure and carries on.
CHECK_TIMEOUT_SECONDS = 600


def run_check(tool: Path, archive: Path, report_dir: Path,
              timeout=CHECK_TIMEOUT_SECONDS) -> CheckResult:
    """Run the official self-test tool on one archive (read-only).

    The tool exports its Markdown report into report_dir under a name
    derived from the archive (<app_id>_report.md for
    <app_id>.tar.gz); accept only that file, and only when its mtime
    is at or after this run started, so a stale report from an
    earlier run is never mistaken for this one.
    """
    if not tool.exists():
        return CheckResult(archive, "error",
                           f"checker tool not found: {tool}", None)
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # A report directory that cannot be created (a file in its
        # place, unwritable parent) used to crash the whole run with
        # FileExistsError / PermissionError, so the remaining apps
        # were never checked. The check itself could not run: that
        # is what the "error" status is for.
        return CheckResult(archive, "error",
                           f"cannot create report dir {report_dir}: "
                           f"{exc}", None)
    started = time.time()
    # The tool's output is diagnostic text, not guaranteed UTF-8: a
    # stray non-UTF-8 byte used to raise UnicodeDecodeError out of
    # subprocess.run (text mode decodes strictly), past the OSError
    # handler below, aborting the whole check stage. Undecodable
    # bytes read as U+FFFD instead, like the report read below.
    try:
        proc = subprocess.run(
            [str(tool), "-c", str(archive), "-o", str(report_dir)],
            capture_output=True, text=True, errors="replace",
            timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # TimeoutExpired is not an OSError, so without this it would
        # escape past the handler below and abort the whole check
        # stage, leaving the remaining apps unchecked.
        return CheckResult(archive, "error",
                           f"checker timed out after {timeout}s: {exc}",
                           None)
    except OSError as exc:
        # A tool that exists but cannot be executed (missing +x bit,
        # bad interpreter) raises PermissionError here; the missing
        # tool case above only covers a path that does not exist.
        return CheckResult(archive, "error",
                           f"checker could not run: {exc}", None)
    output = (proc.stdout + proc.stderr).strip()
    # The report directory is shared by every app on this platform,
    # and the tool names its report from the archive basename
    # (<app_id>_report.md for <app_id>.tar.gz). A glob over
    # *_report.md used to attribute another app's fresh report to
    # this run when this tool wrote none (e.g. it errored): the
    # previous app's report, written seconds earlier, passed the
    # freshness filter and became this result's report and detail.
    # Look for this archive's report only; a stale one from an
    # earlier run of the same app is still ignored by the
    # freshness check.
    report = (report_dir
              / (archive.name.removesuffix(".tar.gz") + "_report.md"))
    try:
        fresh = report.stat().st_mtime >= started - 1.0
    except OSError:
        fresh = False
    if not fresh:
        report = None
    if proc.returncode == 0:
        status = "passed"
    elif proc.returncode == 1:
        status = "failed"
    else:
        status = "error"
    detail = output
    if report is not None and report.exists():
        try:
            counts = _REPORT_COUNTS.findall(
                report.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            # A report path that is a directory (or otherwise
            # unreadable) is not this run's counts; keep the raw
            # tool output as the detail instead of crashing.
            counts = []
        if counts:
            detail = "; ".join(
                f"group passed {p} / failed {f}" for p, f in counts)
    return CheckResult(archive, status, detail, report)


def check_app(tool: Path, workspace: Path, spec: AppSpec) -> list:
    """Run the self-test on both platform archives.

    Each platform gets its own report directory: the tool names its
    report from the archive basename, and both archives share the
    basename (<app_id>.tar.gz), so one shared directory would let
    the second run overwrite the first run's report — and the
    freshness filter in run_check could then attribute the first
    run's report to the second platform.
    """
    results = []
    for platform in PLATFORMS:
        archive = (workspace / "dist" / spec.key / platform
                   / f"{spec.app_id}.tar.gz")
        report_dir = workspace / "reports" / platform
        results.append(run_check(tool, archive, report_dir))
    return results


def stage_release(workspace: Path, spec: AppSpec,
                  dest_dir: Path | None = None) -> list:
    """Copy archives to release-asset names, proving hash equality.

    Returns (dest_path, sha256) pairs. Raises ValueError when a copy
    does not match its source — a staged asset must be the exact
    bytes that passed the self-test — and when a copy or hash
    computation fails (unreadable archive, unwritable destination):
    the OSError is converted so the caller can treat a failed app
    as a per-app failure instead of aborting the whole run.
    """
    if dest_dir is None:
        dest_dir = workspace / "release-assets"
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(
            f"cannot create release dir {dest_dir}: {exc}") from exc
    staged = []
    for platform in PLATFORMS:
        src = (workspace / "dist" / spec.key / platform
               / f"{spec.app_id}.tar.gz")
        if not src.exists():
            raise ValueError(f"archive missing, build first: {src}")
        dest = dest_dir / f"{spec.key}_{platform}.tar.gz"
        try:
            shutil.copyfile(src, dest)
            src_hash, dest_hash = sha256_file(src), sha256_file(dest)
        except OSError as exc:
            raise ValueError(
                f"cannot stage {src} -> {dest}: {exc}") from exc
        if src_hash != dest_hash:
            raise ValueError(
                f"staged copy hash mismatch: {dest} "
                f"({dest_hash} != {src_hash})")
        staged.append((dest, dest_hash))
    return staged


def _selected(keys) -> list:
    if not keys:
        return [APPS[k] for k in sorted(APPS)]
    specs = []
    for key in keys:
        if key not in APPS:
            raise ValueError(f"unknown app {key!r} "
                             f"(known: {', '.join(sorted(APPS))})")
        specs.append(APPS[key])
    return specs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage",
                        choices=("build", "check", "verify", "release",
                                 "all"),
                        help="pipeline stage to run ('all' = build, "
                             "check, verify, release)")
    parser.add_argument("--app", action="append", default=None,
                        help="app key (repeatable; default: all apps)")
    parser.add_argument("--workspace", default=str(DEFAULT_WORKSPACE),
                        help="terramaster-apps workspace directory")
    parser.add_argument("--tool", default=str(DEFAULT_TOOL),
                        help="TOSAppSelfTestingTool binary path")
    parser.add_argument("--publisher", default=DEFAULT_PUBLISHER,
                        help="developer name as registered on the TOS "
                             "Developer Platform")
    parser.add_argument("--release-dir", default=None,
                        help="release-asset staging dir "
                             "(default: <workspace>/release-assets)")
    args = parser.parse_args(argv)
    workspace = Path(args.workspace)
    tool = Path(args.tool)
    try:
        specs = _selected(args.app)
    except ValueError as exc:
        print(f"tos_pipeline: {exc}", file=sys.stderr)
        return 1
    stages = (("build", "check", "verify", "release")
              if args.stage == "all" else (args.stage,))
    failed = False
    for spec in specs:
        if "build" in stages:
            try:
                for archive in build_app(workspace, spec, args.publisher):
                    print(f"built {archive}  sha256={sha256_file(archive)}")
            except (ValueError, OSError) as exc:
                # A missing source file (FileNotFoundError, an OSError),
                # a missing __APP_ID__/__PUBLISHER__ token (ValueError)
                # or an unwritable dist dir used to abort the whole
                # run here, so the remaining apps were never built.
                # Record it as this app's failure and carry on, like
                # the release stage does; the later stages are skipped
                # for this app because its archives are absent or
                # only half built.
                print(f"build FAILED: {exc}", file=sys.stderr)
                failed = True
                continue
        if "check" in stages:
            for result in check_app(tool, workspace, spec):
                print(f"check {result.status}: {result.archive} "
                      f"({result.detail})")
                if result.status != "passed":
                    failed = True
        if "verify" in stages:
            problems = verify_app(workspace, spec)
            if problems:
                failed = True
                for problem in problems:
                    print(f"verify FAILED: {problem}")
            else:
                print(f"verify ok: {spec.key} (both platforms)")
        if "release" in stages:
            dest_dir = (Path(args.release_dir) if args.release_dir
                        else None)
            try:
                for dest, digest in stage_release(workspace, spec,
                                                  dest_dir):
                    print(f"staged {dest}  sha256={digest}")
            except ValueError as exc:
                print(f"release FAILED: {exc}", file=sys.stderr)
                failed = True
    if "verify" in stages:
        port_problems = verify_ports_unique(workspace, specs)
        if port_problems:
            failed = True
            for problem in port_problems:
                print(f"verify FAILED: {problem}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
