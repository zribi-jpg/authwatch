"""Sources de logs SSH (fichier, journalctl) en lecture seule.

Ce module est la porte d'entrée d'AuthWatch : il fournit des lignes de texte
brutes au parseur, une par une (générateurs), sans jamais les interpréter.

Sources supportées :
  - fichier texte   : /var/log/auth.log, samples/auth_synthetic.log ...
  - fichier .gz     : /var/log/auth.log.2.gz (archives logrotate)
  - entrée standard : chemin "-"  (ex. : cat auth.log | python -m authwatch ...)
  - journalctl      : journal systemd, converti en lignes au format ISO
                      "<date ISO> <host> <ident>[<pid>]: <MESSAGE>"

Règles de sécurité :
  - lecture seule : aucun fichier n'est modifié, aucune commande n'écrit ;
  - aucune connexion réseau, aucun port ouvert ;
  - les lignes mal encodées ne font jamais planter (errors="replace").
"""

from _future_ import annotations

import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

_all_ = [
    "SourceError",
    "read_file",
    "read_files",
    "read_journalctl",
    "journal_entry_to_line",
    "DEFAULT_IDENTIFIERS",
]

# Identifiants syslog du démon SSH :
#   sshd          -> toutes les distributions
#   sshd-session  -> OpenSSH >= 9.8 (Ubuntu 24.10+, Debian 13...)
DEFAULT_IDENTIFIERS: tuple[str, ...] = ("sshd", "sshd-session")

ENCODING = "utf-8"
GZIP_MAGIC = b"\x1f\x8b"


class SourceError(Exception):
    """Erreur claire de lecture d'une source de logs (message en français)."""


# --------------------------------------------------------------------------- #
# Fichiers
# --------------------------------------------------------------------------- #
def _is_gzip(path: Path) -> bool:
    """Vrai si le fichier est compressé gzip (extension .gz ou signature)."""
    if path.suffix == ".gz":
        return True
    try:
        with path.open("rb") as f:
            return f.read(2) == GZIP_MAGIC
    except OSError:
        return False


def _clean(line: str) -> str:
    """Retire la fin de ligne (\\n ou \\r\\n Windows)."""
    return line.rstrip("\r\n")


def read_file(path: str | os.PathLike[str]) -> Iterator[str]:
    """Renvoie les lignes d'un fichier de log, une par une.

    - Supporte les fichiers texte et .gz (détection automatique).
    - "-" lit l'entrée standard.
    - Les octets invalides sont remplacés (pas de crash sur l'encodage).
    - Lève SourceError si le fichier est absent, illisible ou corrompu.
    """
    if str(path) == "-":
        for line in sys.stdin:
            yield _clean(line)
        return

    p = Path(path).expanduser()

    if not p.exists():
        raise SourceError(f"Fichier introuvable : {p}")
    if p.is_dir():
        raise SourceError(f"{p} est un dossier, pas un fichier de log.")

    opener = gzip.open if _is_gzip(p) else open
    try:
        with opener(p, "rt", encoding=ENCODING, errors="replace") as f:
            for line in f:
                yield _clean(line)
    except PermissionError as exc:
        raise SourceError(
            f"Permission refusée pour lire {p}.\n"
            "  -> relancez avec sudo, ou ajoutez votre utilisateur au groupe adm :\n"
            "     sudo usermod -aG adm $USER   (puis reconnectez-vous)\n"
            "  -> ou copiez le fichier dans samples/ et analysez la copie."
        ) from exc
    except (gzip.BadGzipFile, EOFError) as exc:
        raise SourceError(f"Archive gzip corrompue ou tronquée : {p}") from exc
    except OSError as exc:
        raise SourceError(f"Impossible de lire {p} : {exc}") from exc


def read_files(paths: Iterable[str | os.PathLike[str]]) -> Iterator[str]:
    """Enchaîne plusieurs fichiers (ex. auth.log.2.gz auth.log.1 auth.log).

    Donnez-les dans l'ordre chronologique : du plus ancien au plus récent.
    """
    for path in paths:
        yield from read_file(path)


# --------------------------------------------------------------------------- #
# journalctl
# --------------------------------------------------------------------------- #
def _field_to_str(value: object) -> str:
    """Convertit un champ JSON de journald en texte.

    journald encode un champ non UTF-8 en liste d'octets : [72, 101, ...].
    """
    if value is None:
        return ""
    if isinstance(value, list):
        try:
            return bytes(value).decode(ENCODING, errors="replace")
        except (TypeError, ValueError):
            return " ".join(str(v) for v in value)
    return str(value)


def journal_entry_to_line(entry: dict) -> str | None:
    """Transforme une entrée JSON de journalctl en ligne au format ISO.

    Résultat : "2026-11-20T16:29:10.123456+01:00 host sshd[1234]: Failed password ..."
    Renvoie None si l'entrée n'a pas de date ou pas de message exploitable.
    """
    try:
        micros = int(entry["__REALTIME_TIMESTAMP"])
    except (KeyError, TypeError, ValueError):
        return None

    message = _field_to_str(entry.get("MESSAGE")).replace("\n", " ").strip()
    if not message:
        return None

    ts = (
        datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc)
        .astimezone()  # fuseau local, comme dans /var/log/auth.log
        .isoformat(timespec="microseconds")
    )
    host = _field_to_str(entry.get("_HOSTNAME")) or "localhost"
    ident = (
        _field_to_str(entry.get("SYSLOG_IDENTIFIER"))
        or _field_to_str(entry.get("_COMM"))
        or "unknown"
    )
    pid = _field_to_str(entry.get("_PID") or entry.get("SYSLOG_PID"))
    tag = f"{ident}[{pid}]" if pid else ident
    return f"{ts} {host} {tag}: {message}"


def _build_journalctl_cmd(
    exe: str,
    identifiers: Iterable[str],
    unit: str | None,
    since: str | None,
    until: str | None,
) -> list[str]:
    cmd = [exe, "--no-pager", "-o", "json", "--quiet"]
    if unit:
        cmd += ["-u", unit]
    else:
        for ident in identifiers:
            cmd += ["-t", ident]
    if since:
        cmd += ["--since", since]
    if until:
        cmd += ["--until", until]
    return cmd


def read_journalctl(
    unit: str | None = None,
    since: str | None = None,
    until: str | None = None,
    identifiers: Iterable[str] = DEFAULT_IDENTIFIERS,
) -> Iterator[str]:
    """Lit le journal systemd et renvoie des lignes au format ISO.

    Par défaut, filtre par identifiant (sshd, sshd-session) : fonctionne que le
    service s'appelle ssh.service (Debian/Ubuntu) ou sshd.service (Fedora/Arch).
    unit permet de forcer un service précis (ex. "ssh").
    since / until acceptent les formats journalctl : "2026-11-20 10:00",
    "today", "-1h", "yesterday"...

    Lève SourceError si journalctl est absent (Windows, conteneur) ou si les
    droits sont insuffisants.
    """
    exe = shutil.which("journalctl")
    if exe is None:
        raise SourceError(
            "journalctl est introuvable sur ce système "
            "(Windows, macOS ou conteneur sans systemd).\n"
            "  -> utilisez un fichier : --file samples/auth_synthetic.log\n"
            "  -> sous Windows, travaillez dans WSL2 (Ubuntu)."
        )

    cmd = _build_journalctl_cmd(exe, identifiers, unit, since, until)
    env = {**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"}

    # stderr dans un fichier temporaire : évite tout blocage du pipe.
    with tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=err,
                stdin=subprocess.DEVNULL,
                env=env,
                text=True,
                encoding=ENCODING,
                errors="replace",
            )
        except OSError as exc:
            raise SourceError(f"Impossible de lancer journalctl : {exc}") from exc

        produced = 0
        try:
            assert proc.stdout is not None
            for raw in proc.stdout:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    entry = json.loads(raw)
                except json.JSONDecodeError:
                    continue  # entrée illisible : on l'ignore, sans planter
                line = journal_entry_to_line(entry)
                if line is not None:
                    produced += 1
                    yield line
        finally:
            if proc.poll() is None:
                proc.terminate()  # le consommateur a arrêté la lecture
            proc.wait()

        err.seek(0)
        stderr = err.read().decode(ENCODING, errors="replace").strip()

    low = stderr.lower()
    if "permission" in low or "insufficient" in low or "not seeing messages" in low:
        if produced == 0:
            raise SourceError(
                "Droits insuffisants pour lire le journal système.\n"
                "  -> relancez avec sudo, ou ajoutez votre utilisateur au groupe "
                "systemd-journal ou adm :\n"
                "     sudo usermod -aG systemd-journal $USER   (puis reconnectez-vous)\n"
                "  -> ou utilisez un fichier : --file samples/auth_synthetic.log"
            )
    elif proc.returncode not in (0, None, -15) and produced == 0:
        raise SourceError(
            f"journalctl a échoué (code {proc.returncode}) : {stderr or 'sans message'}"
        )