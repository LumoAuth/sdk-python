"""Agent enrollment by code: the files on disk and the values of the flow.

An enrolled agent has no secret in an environment file. The machine creates
a key pair, a signed-in person approves a code on the portal page, and the
private key never leaves the machine. Start with
:meth:`lumoauth.LumoAuthAgent.enroll`.

A stored enrollment is two files in
``<home>/agents/<deployment>/<organization>/``:

- ``<profile>.key.pem``: the private key as unencrypted PKCS#8 PEM, mode 0600.
- ``<profile>.json``: public values only (:class:`StoredEnrollment`).

``<home>`` is ``LUMOAUTH_HOME``, else ``.lumoauth`` in the user's home
directory. The LumoAuth CLI and the other SDKs read and write the same files.
"""

from __future__ import annotations

import datetime
import glob
import json
import os
import re
import secrets
import socket
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from lumoauth._env import env
from lumoauth._routes import issuer_url, normalize_custom_domain
from lumoauth.errors import LumoAuthConfigError, LumoAuthValidationError

__all__ = [
    "EnrollmentCode",
    "EnrollmentPending",
    "EnrollmentResult",
    "EnrollmentStart",
    "StoredEnrollment",
    "key_fingerprint",
]

DEFAULT_PROFILE = "default"
STORE_VERSION = 1
MAX_CAPABILITIES = 200
MAX_NAME_LENGTH = 100
ENROLLMENT_HOSTS = ("openclaw", "hermes", "other")

_PROFILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_POSIX = os.name == "posix"


# ── Values of the flow ────────────────────────────────────────────────


@dataclass(frozen=True)
class EnrollmentCode:
    """What the person needs to approve the enrollment. Public values only."""

    user_code: str
    verification_uri: str
    verification_uri_complete: str
    key_fingerprint: str
    expires_in: int


@dataclass(frozen=True)
class EnrollmentStart:
    """The answer of ``agents.start_enrollment``.

    ``enrollment_code`` is a secret of the flow. Pass it to
    ``agents.poll_enrollment`` and to nothing else: do not print, log or store
    it. It is not part of ``repr``. Show the person the values of
    :attr:`shown`.
    """

    enrollment_code: str = field(repr=False)
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    key_fingerprint: str
    expires_in: int
    interval: int
    pre_ticked: Optional[int] = None

    @property
    def shown(self) -> EnrollmentCode:
        """The values to show the person, without the enrollment code."""
        return EnrollmentCode(
            user_code=self.user_code,
            verification_uri=self.verification_uri,
            verification_uri_complete=self.verification_uri_complete,
            key_fingerprint=self.key_fingerprint,
            expires_in=self.expires_in,
        )


@dataclass(frozen=True)
class EnrollmentPending:
    """The person has not answered yet. Poll again after the interval.

    ``slow_down`` is ``True`` when LumoAuth asked for a longer interval: add
    5 seconds to it before the next poll.
    """

    slow_down: bool = False


@dataclass(frozen=True)
class EnrollmentResult:
    """The approved enrollment. LumoAuth delivers it once. Public values only."""

    agent_id: str
    issuer: str
    token_endpoint: str
    client_id: str
    key_id: Optional[str] = None
    capabilities: Tuple[str, ...] = ()
    can_act_on_behalf_of_users: bool = False
    owner_user_id: Optional[str] = None
    agent_url: Optional[str] = None


@dataclass(frozen=True)
class StoredEnrollment:
    """The content of ``<profile>.json``. It holds no secret."""

    base_url: str
    org_id: Optional[str]
    custom_domain: Optional[str]
    profile: str
    agent_id: str
    client_id: str
    issuer: str
    token_endpoint: str
    key_id: str
    key_alg: str
    key_file: str
    capabilities: Tuple[str, ...] = ()
    can_act_on_behalf_of_users: bool = False
    owner_user_id: Optional[str] = None
    agent_url: Optional[str] = None
    enrolled_at: Optional[str] = None
    version: int = STORE_VERSION
    #: Where the JSON file is. Not part of the file.
    path: str = field(default="", compare=False)

    @property
    def key_path(self) -> str:
        """The path of the private key file."""
        return os.path.join(os.path.dirname(self.path), self.key_file)

    def to_json(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "base_url": self.base_url,
            "org_id": self.org_id,
            "custom_domain": self.custom_domain,
            "profile": self.profile,
            "agent_id": self.agent_id,
            "client_id": self.client_id,
            "issuer": self.issuer,
            "token_endpoint": self.token_endpoint,
            "key_id": self.key_id,
            "key_alg": self.key_alg,
            "key_file": self.key_file,
            "capabilities": list(self.capabilities),
            "can_act_on_behalf_of_users": self.can_act_on_behalf_of_users,
            "owner_user_id": self.owner_user_id,
            "agent_url": self.agent_url,
            "enrolled_at": self.enrolled_at,
        }


# ── Key fingerprint and the start body ────────────────────────────────


def key_fingerprint(thumbprint: str) -> str:
    """The fingerprint that the approval page shows for a key.

    The first 16 characters of the RFC 7638 thumbprint, in four groups of
    four that are joined by ``-``.
    """
    head = thumbprint[:16]
    return "-".join(head[i : i + 4] for i in range(0, len(head), 4))


def enrollment_jwk(public_jwk: Mapping[str, Any], thumbprint: str) -> Dict[str, Any]:
    """The public JWK of an enrollment key, as the start request sends it."""
    if public_jwk.get("kty") != "EC" or public_jwk.get("crv") != "P-256":
        raise LumoAuthValidationError("an enrollment key must be a P-256 key (ES256)")
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": public_jwk["x"],
        "y": public_jwk["y"],
        "kid": thumbprint,
        "use": "sig",
        "alg": "ES256",
    }


def normalize_capabilities(capabilities: Any) -> List[Dict[str, Any]]:
    """The capability list of a start request. Raises before any request."""
    if isinstance(capabilities, (str, bytes)) or not isinstance(capabilities, Sequence):
        raise LumoAuthValidationError(
            "capabilities must be a list, such as ['invoices:read']"
        )
    if not capabilities:
        raise LumoAuthValidationError(
            "an enrollment needs at least one capability, such as 'invoices:read'"
        )
    if len(capabilities) > MAX_CAPABILITIES:
        raise LumoAuthValidationError(f"an enrollment takes at most {MAX_CAPABILITIES} capabilities")
    seen = set()
    result: List[Dict[str, Any]] = []
    for item in capabilities:
        if isinstance(item, str):
            entry: Dict[str, Any] = {"scope": item}
        elif isinstance(item, Mapping):
            entry = dict(item)
        else:
            raise LumoAuthValidationError(
                "each capability is a string such as 'invoices:read', or an object with scope, risk, label and checked"
            )
        scope = entry.get("scope")
        if not isinstance(scope, str) or not scope or any(c.isspace() for c in scope):
            raise LumoAuthValidationError("each capability needs a scope such as 'invoices:read'")
        if "." in scope and ":" not in scope:
            raise LumoAuthValidationError(
                f"write the capability {scope!r} as <resource>:<action>, such as "
                f"{scope.replace('.', ':', 1)!r}. LumoAuth refuses the dot form."
            )
        if scope in seen:
            raise LumoAuthValidationError(f"the capability {scope!r} is listed twice")
        seen.add(scope)
        checked = entry.get("checked", True)
        if not isinstance(checked, bool):
            raise LumoAuthValidationError(f"checked of the capability {scope!r} must be true or false")
        risk = entry.get("risk", "read")
        label = entry.get("label", scope)
        if not isinstance(risk, str) or not isinstance(label, str):
            raise LumoAuthValidationError(f"risk and label of the capability {scope!r} must be strings")
        result.append({"scope": scope, "risk": risk, "label": label, "checked": checked})
    return result


def machine_name() -> str:
    try:
        name = socket.gethostname()
    except OSError:  # pragma: no cover - platform specific
        name = ""
    return name or "this machine"


def default_agent_name() -> str:
    """``<program name> on <machine name>``."""
    program = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if program.endswith(".py"):
        program = program[:-3]
    return f"{program or 'python'} on {machine_name()}"


def start_body(
    capabilities: Any,
    jwk: Mapping[str, Any],
    *,
    name: Optional[str] = None,
    host: str = "other",
    host_label: Optional[str] = None,
    delegation: bool = False,
) -> Dict[str, Any]:
    """The body of ``agents.startEnrollment``. It holds public values only."""
    items = normalize_capabilities(capabilities)
    if host not in ENROLLMENT_HOSTS:
        raise LumoAuthValidationError("host must be 'openclaw', 'hermes' or 'other'")
    if not isinstance(delegation, bool):
        raise LumoAuthValidationError("delegation must be True or False")
    for label, value in (("name", name), ("host_label", host_label)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise LumoAuthValidationError(f"{label} must be a non-empty string")
    if "d" in jwk:
        # A private member never leaves the machine.
        raise LumoAuthValidationError("the enrollment key must be sent as a public JWK")
    return {
        "name": (name or default_agent_name())[:MAX_NAME_LENGTH],
        "host": host,
        "host_label": (host_label or machine_name())[:MAX_NAME_LENGTH],
        "jwks": {"keys": [dict(jwk)]},
        "capabilities": items,
        "delegation": delegation,
    }


# ── Where the files are ───────────────────────────────────────────────


def check_profile(profile: Optional[str]) -> str:
    """The profile name: the option, else ``LUMOAUTH_AGENT_PROFILE``, else ``default``."""
    name = profile if profile is not None else (env("LUMOAUTH_AGENT_PROFILE") or DEFAULT_PROFILE)
    if not isinstance(name, str) or not _PROFILE.match(name):
        raise LumoAuthConfigError(
            "The agent profile name is not valid. Use 1 to 64 letters, digits, '.', '_' or '-', "
            "and start with a letter or a digit (LUMOAUTH_AGENT_PROFILE or profile=)."
        )
    return name


def home_directory(home: Optional[str] = None) -> str:
    """``LUMOAUTH_HOME``, else ``.lumoauth`` in the user's home directory."""
    value = home or env("LUMOAUTH_HOME")
    if value:
        return os.path.abspath(os.path.expanduser(str(value)))
    return os.path.join(os.path.expanduser("~"), ".lumoauth")


def deployment_name(url: str) -> str:
    """The directory name of a deployment: its host, with ``:<port>`` as ``_<port>``."""
    parts = urlsplit(url if "://" in url else f"https://{url}")
    host = (parts.hostname or "").lower()
    if not host or not re.match(r"^[a-z0-9.\-\[\]:]+$", host):
        raise LumoAuthConfigError(f"cannot read the host of the LumoAuth address {url!r}")
    host = host.replace(":", "_")  # an IPv6 literal
    try:
        port = parts.port
    except ValueError as exc:
        raise LumoAuthConfigError(f"cannot read the port of the LumoAuth address {url!r}") from exc
    return f"{host}_{port}" if port is not None else host


def store_directory(
    *, base_url: str, org_id: Optional[str], custom_domain: Optional[str], home: Optional[str] = None
) -> str:
    domain = normalize_custom_domain(custom_domain)
    if domain is not None:
        deployment, organization = deployment_name(domain), "_"
    else:
        if not org_id:
            raise LumoAuthConfigError(
                "An organization is needed to find the stored enrollment. Set LUMOAUTH_ORG_ID or pass org_id."
            )
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", org_id):
            raise LumoAuthConfigError("The organization id is not a valid name for a directory.")
        deployment, organization = deployment_name(base_url), org_id
    return os.path.join(home_directory(home), "agents", deployment, organization)


def store_paths(
    *,
    base_url: str,
    org_id: Optional[str],
    custom_domain: Optional[str] = None,
    profile: Optional[str] = None,
    home: Optional[str] = None,
) -> Tuple[str, str]:
    """``(<profile>.json, <profile>.key.pem)`` of one enrollment."""
    name = check_profile(profile)
    directory = store_directory(base_url=base_url, org_id=org_id, custom_domain=custom_domain, home=home)
    return os.path.join(directory, f"{name}.json"), os.path.join(directory, f"{name}.key.pem")


def find_profiles(profile: str, *, home: Optional[str] = None, base_url: Optional[str] = None) -> List[str]:
    """Every ``<home>/agents/*/*/<profile>.json``, for a client without an organization.

    With *base_url* only the directories of that deployment are searched.
    """
    deployment = glob.escape(deployment_name(base_url)) if base_url else "*"
    pattern = os.path.join(glob.escape(home_directory(home)), "agents", deployment, "*", f"{glob.escape(profile)}.json")
    return sorted(glob.glob(pattern))


# ── Writing ───────────────────────────────────────────────────────────


def _make_directory(path: str) -> None:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass


def _make_directories(directory: str, home: str) -> None:
    """Create the store directory, each new level with mode 0700."""
    if not os.path.isdir(home):
        # The parents of <home> belong to the user's own layout.
        os.makedirs(os.path.dirname(home), exist_ok=True)
        _make_directory(home)
    current = home
    for part in os.path.relpath(directory, home).split(os.sep):
        current = os.path.join(current, part)
        if not os.path.isdir(current):
            _make_directory(current)


def _write_file(path: str, content: bytes, *, overwrite: bool) -> None:
    """Create *path* with mode 0600 and its whole content, or fail.

    The content goes into a new temporary file in the same directory, which
    is created with its final mode. The file then gets its name in one step,
    so no reader sees a partial file or a file with wider access.
    """
    directory = os.path.dirname(path)
    temporary = os.path.join(directory, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temporary, path)
            return
        try:
            # A hard link fails when the name exists: it never overwrites.
            os.link(temporary, path)
        except FileExistsError:
            raise
        except (OSError, NotImplementedError, AttributeError):
            # A file system without hard links.
            if os.path.lexists(path):
                raise FileExistsError(path)
            os.replace(temporary, path)
            return
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def prepare_store(
    *,
    base_url: str,
    org_id: Optional[str],
    custom_domain: Optional[str],
    profile: str,
    home: Optional[str],
    replace: bool,
) -> Tuple[str, str]:
    """Check, before any request, that the enrollment can be stored.

    LumoAuth delivers the result once, so a directory that cannot be written
    must stop the flow before the person approves.
    """
    json_path, key_path = store_paths(
        base_url=base_url, org_id=org_id, custom_domain=custom_domain, profile=profile, home=home
    )
    if os.path.lexists(json_path) and not replace:
        raise LumoAuthConfigError(
            f"An enrollment is already stored at {json_path}. Pass replace=True to enroll again, "
            "or delete the file and its key file."
        )
    directory = os.path.dirname(json_path)
    try:
        _make_directories(directory, home_directory(home))
        probe = os.path.join(directory, f".probe.{secrets.token_hex(8)}.tmp")
        os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        os.unlink(probe)
    except OSError as exc:
        raise LumoAuthConfigError(
            f"The enrollment cannot be stored in {directory}: {exc.strerror or type(exc).__name__}. "
            "Set LUMOAUTH_HOME to a directory that this user can write."
        ) from exc
    return json_path, key_path


def save_enrollment(
    result: EnrollmentResult,
    private_key_pem: str,
    *,
    key_id: str,
    base_url: str,
    org_id: Optional[str],
    custom_domain: Optional[str],
    profile: str,
    home: Optional[str] = None,
    replace: bool = False,
) -> StoredEnrollment:
    """Write the key file, then the JSON file. Returns what was stored."""
    json_path, key_path = store_paths(
        base_url=base_url, org_id=org_id, custom_domain=custom_domain, profile=profile, home=home
    )
    domain = normalize_custom_domain(custom_domain)
    stored = StoredEnrollment(
        base_url=domain or base_url.rstrip("/"),
        org_id=None if domain else org_id,
        custom_domain=domain,
        profile=profile,
        agent_id=result.agent_id,
        client_id=result.client_id or result.agent_id,
        issuer=result.issuer,
        token_endpoint=result.token_endpoint,
        key_id=key_id,
        key_alg="ES256",
        key_file=os.path.basename(key_path),
        capabilities=tuple(result.capabilities),
        can_act_on_behalf_of_users=result.can_act_on_behalf_of_users,
        owner_user_id=result.owner_user_id,
        agent_url=result.agent_url,
        enrolled_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        path=json_path,
    )
    document = (json.dumps(stored.to_json(), indent=2) + "\n").encode("utf-8")
    try:
        _make_directories(os.path.dirname(json_path), home_directory(home))
        # A key file without its JSON file is the rest of an enrollment that
        # did not finish. It is not a stored enrollment, and it is replaced.
        _write_file(key_path, private_key_pem.encode("ascii"), overwrite=replace or not os.path.lexists(json_path))
        _write_file(json_path, document, overwrite=replace)
    except FileExistsError as exc:
        raise LumoAuthConfigError(
            f"An enrollment is already stored at {json_path}. Pass replace=True to enroll again, "
            "or delete the file and its key file."
        ) from exc
    except OSError as exc:
        # The message names the path only, never the key.
        raise LumoAuthConfigError(
            f"The enrollment could not be stored in {os.path.dirname(json_path)}: "
            f"{exc.strerror or type(exc).__name__}."
        ) from None
    return stored


# ── Reading ───────────────────────────────────────────────────────────


def _text(document: Mapping[str, Any], name: str, path: str, *, optional: bool = False) -> Optional[str]:
    value = document.get(name)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value:
        raise LumoAuthConfigError(f"The stored enrollment {path} has no valid {name}.")
    return value


def read_enrollment(json_path: str) -> StoredEnrollment:
    """Read and check ``<profile>.json``. It does not read the key."""
    try:
        with open(json_path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise LumoAuthConfigError(
            f"The stored enrollment {json_path} cannot be read. Enroll again with "
            "LumoAuthAgent.enroll(..., replace=True), or delete the file and its key file."
        ) from exc
    if not isinstance(document, dict):
        raise LumoAuthConfigError(f"The stored enrollment {json_path} is not a JSON object.")
    if document.get("version") != STORE_VERSION or isinstance(document.get("version"), bool):
        raise LumoAuthConfigError(
            f"The stored enrollment {json_path} has a version that this SDK version cannot read. "
            "Update the lumoauth package."
        )
    key_file = _text(document, "key_file", json_path)
    assert key_file is not None
    if "/" in key_file or "\\" in key_file or key_file in (".", "..") or os.path.basename(key_file) != key_file:
        raise LumoAuthConfigError(
            f"The stored enrollment {json_path} names a key file with a path. key_file must be a file name."
        )
    custom_domain = _text(document, "custom_domain", json_path, optional=True)
    org_id = _text(document, "org_id", json_path, optional=True)
    if custom_domain is None and org_id is None:
        raise LumoAuthConfigError(f"The stored enrollment {json_path} names no organization.")
    capabilities = document.get("capabilities")
    agent_id = _text(document, "agent_id", json_path)
    assert agent_id is not None
    return StoredEnrollment(
        base_url=str(_text(document, "base_url", json_path)).rstrip("/"),
        org_id=org_id,
        custom_domain=custom_domain,
        profile=str(_text(document, "profile", json_path, optional=True) or DEFAULT_PROFILE),
        agent_id=agent_id,
        client_id=str(_text(document, "client_id", json_path, optional=True) or agent_id),
        issuer=str(_text(document, "issuer", json_path)),
        token_endpoint=str(_text(document, "token_endpoint", json_path)),
        key_id=str(_text(document, "key_id", json_path)),
        key_alg=str(_text(document, "key_alg", json_path, optional=True) or "ES256"),
        key_file=key_file,
        capabilities=tuple(c for c in capabilities if isinstance(c, str)) if isinstance(capabilities, list) else (),
        can_act_on_behalf_of_users=document.get("can_act_on_behalf_of_users") is True,
        owner_user_id=_text(document, "owner_user_id", json_path, optional=True),
        agent_url=_text(document, "agent_url", json_path, optional=True),
        enrolled_at=_text(document, "enrolled_at", json_path, optional=True),
        path=json_path,
    )


def read_key_file(key_path: str) -> bytes:
    """The private key file, after the check of its owner and its mode.

    Raises:
        LumoAuthConfigError: The file is missing, another user owns it, or
            the group or others can read or write it. The message names the
            path only.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(key_path, flags)
    except OSError as exc:
        raise LumoAuthConfigError(
            f"The key file {key_path} of the stored enrollment cannot be opened: "
            f"{exc.strerror or type(exc).__name__}. Enroll again with LumoAuthAgent.enroll(..., replace=True)."
        ) from None
    with os.fdopen(descriptor, "rb") as handle:
        if _POSIX:
            status = os.fstat(handle.fileno())
            if status.st_uid != os.geteuid():
                raise LumoAuthConfigError(
                    f"The key file {key_path} belongs to another user. The agent reads only a key "
                    "file that its own user owns."
                )
            if status.st_mode & 0o077:
                raise LumoAuthConfigError(
                    f"The key file {key_path} can be read or written by other users. "
                    f"Run: chmod 600 {key_path}"
                )
        return handle.read()


def load_signer(stored: StoredEnrollment) -> Any:
    """The assertion signer of a stored enrollment, after every check of the key."""
    from lumoauth._jose import jwk_thumbprint
    from lumoauth.client_assertion import ClientAssertionSigner

    key_path = stored.key_path
    pem = read_key_file(key_path)
    try:
        signer = ClientAssertionSigner.from_pem(pem, key_id=stored.key_id)
        jwk = signer.public_jwk()
        thumbprint = jwk_thumbprint(jwk)
    except LumoAuthConfigError:
        raise  # cryptography is not installed: the message says how to install it
    except Exception:
        # The cause could quote the content of the file: name the path only.
        raise LumoAuthConfigError(
            f"The key file {key_path} does not hold a private key that the SDK can read. "
            "Enroll again with LumoAuthAgent.enroll(..., replace=True)."
        ) from None
    if thumbprint != stored.key_id or signer.alg != "ES256":
        raise LumoAuthConfigError(
            f"The key file {key_path} does not hold the key that {stored.path} names (key_id). "
            "Enroll again with LumoAuthAgent.enroll(..., replace=True)."
        )
    return signer


def check_matches(
    stored: StoredEnrollment, *, base_url: str, org_id: Optional[str], custom_domain: Optional[str]
) -> None:
    """A stored enrollment must belong to the deployment that the client names."""
    try:
        own = issuer_url(stored.base_url, stored.org_id, stored.custom_domain)
        wanted = issuer_url(base_url, org_id, custom_domain)
    except LumoAuthConfigError:
        raise LumoAuthConfigError(f"The stored enrollment {stored.path} names no valid organization.") from None
    if stored.issuer.rstrip("/") != own.rstrip("/") or own.rstrip("/").lower() != wanted.rstrip("/").lower():
        raise LumoAuthConfigError(
            f"The stored enrollment {stored.path} belongs to another deployment or organization "
            f"({stored.issuer}). Enroll again with LumoAuthAgent.enroll(..., replace=True)."
        )


def parse_start_answer(answer: Any, own_fingerprint: str) -> EnrollmentStart:
    if not isinstance(answer, dict):
        raise LumoAuthValidationError("unexpected answer to the enrollment request: not an object")
    values: Dict[str, str] = {}
    for name in ("enrollment_code", "user_code", "verification_uri", "key_fingerprint"):
        value = answer.get(name)
        if not isinstance(value, str) or not value:
            raise LumoAuthValidationError(f"unexpected answer to the enrollment request: no {name}")
        values[name] = value
    if values["key_fingerprint"] != own_fingerprint:
        raise LumoAuthValidationError(
            "LumoAuth did not register the key that this machine holds: the key fingerprint of the "
            f"answer ({values['key_fingerprint']}) is not the fingerprint of the new key "
            f"({own_fingerprint}). The enrollment was stopped."
        )
    complete = answer.get("verification_uri_complete")
    pre_ticked = answer.get("pre_ticked")
    return EnrollmentStart(
        enrollment_code=values["enrollment_code"],
        user_code=values["user_code"],
        verification_uri=values["verification_uri"],
        verification_uri_complete=complete if isinstance(complete, str) and complete else values["verification_uri"],
        key_fingerprint=values["key_fingerprint"],
        expires_in=_seconds(answer.get("expires_in"), 900),
        interval=_seconds(answer.get("interval"), 5),
        pre_ticked=pre_ticked if isinstance(pre_ticked, int) and not isinstance(pre_ticked, bool) else None,
    )


def parse_result(answer: Any) -> EnrollmentResult:
    if not isinstance(answer, dict):
        raise LumoAuthValidationError("unexpected enrollment result: not an object")
    for name in ("agent_id", "issuer", "token_endpoint"):
        if not isinstance(answer.get(name), str) or not answer[name]:
            raise LumoAuthValidationError(f"unexpected enrollment result: no {name}")

    def optional(name: str) -> Optional[str]:
        value = answer.get(name)
        return value if isinstance(value, str) and value else None

    capabilities = answer.get("capabilities")
    return EnrollmentResult(
        agent_id=answer["agent_id"],
        issuer=answer["issuer"],
        token_endpoint=answer["token_endpoint"],
        client_id=optional("client_id") or answer["agent_id"],
        key_id=optional("key_id"),
        capabilities=tuple(c for c in capabilities if isinstance(c, str)) if isinstance(capabilities, list) else (),
        can_act_on_behalf_of_users=answer.get("can_act_on_behalf_of_users") is True,
        owner_user_id=optional("owner_user_id"),
        agent_url=optional("agent_url"),
    )


def _seconds(value: Any, default: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return default
    return int(value)


def print_code(code: EnrollmentCode) -> None:
    """Write the link, the code and the fingerprint to standard error."""
    sys.stderr.write(
        f"Open this link to approve the agent: {code.verification_uri_complete}\n"
        f"Code: {code.user_code}\n"
        f"Key fingerprint: {code.key_fingerprint}. Approve only when the page shows the same fingerprint.\n"
    )
    sys.stderr.flush()

