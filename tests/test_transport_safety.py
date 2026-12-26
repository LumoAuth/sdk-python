"""What the transport sends and accepts: credentials, path parameters, sizes and times.

Most tests run real HTTP on the loopback address, because ``requests`` and
``urllib3`` do the work that is tested here.
"""

from __future__ import annotations

import base64
import gzip
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest
import requests
from conftest import FakeResponse, FakeSession, load_vector

from lumoauth import DelegationChain, JITContext, LumoAuth, LumoAuthAgent
from lumoauth import _http
from lumoauth._http import HttpClient
from lumoauth._routes import format_path, org_api_base
from lumoauth.aauth import AAuthClient
from lumoauth.errors import (
    LumoAuthConfigError,
    LumoAuthNetworkError,
    LumoAuthValidationError,
)
from lumoauth.resources.agents import WorkloadAttestation
from lumoauth.resources.mcp import McpToken

SECRET = "the-secret-value-1"


class Server:
    """A loopback server whose routes write the answer themselves."""

    def __init__(self) -> None:
        self.seen: List[Dict[str, Any]] = []
        self.connections = 0
        self.routes: Dict[str, Callable[[BaseHTTPRequestHandler], None]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                outer.connections += 1
                super().setup()

            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.seen.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
                route = outer.routes.get(self.path.split("?")[0])
                if route is None:
                    send(self, b'{"ok": true}')
                else:
                    route(self)

            do_GET = do_POST = do_PUT = do_DELETE = _answer

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.origin = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def send(handler: BaseHTTPRequestHandler, body: bytes, status: int = 200, **headers: str) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    try:
        handler.wfile.write(body)
    except OSError:
        pass  # the client closed the connection


def drip(handler: BaseHTTPRequestHandler) -> None:
    """Send one byte every 0.1 seconds, for at most five seconds."""
    handler.send_response(200)
    handler.send_header("Content-Length", "50")
    handler.end_headers()
    try:
        for _ in range(50):
            handler.wfile.write(b" ")
            handler.wfile.flush()
            time.sleep(0.1)
    except OSError:
        pass


@pytest.fixture()
def server():
    made = Server()
    yield made
    made.httpd.shutdown()
    made.httpd.server_close()


@pytest.fixture()
def other():
    made = Server()
    yield made
    made.httpd.shutdown()
    made.httpd.server_close()


def aauth_client(base_url: str) -> AAuthClient:
    pytest.importorskip("cryptography")
    from lumoauth.dpop import DpopKey

    return AAuthClient(
        org_id="acme",
        base_url=base_url,
        agent_identifier="https://agent.example.com",
        private_key_pem=DpopKey.generate("EdDSA").to_pem(),
    )


# ── ~/.netrc and the auth of a session ─────────────────────────────────


@pytest.fixture()
def netrc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "netrc"
    path.write_text("default login netrc-user password netrc-password\n")
    path.chmod(0o600)
    monkeypatch.setenv("NETRC", str(path))
    monkeypatch.setenv("NO_PROXY", "*")


def test_netrc_never_replaces_the_credential(server: Server, netrc: None) -> None:
    HttpClient(server.origin, token_provider=lambda: "tok").request("GET", "/a")
    HttpClient(server.origin, api_key="lmk_1").request("GET", "/b")
    assert server.seen[0]["headers"]["Authorization"] == "Bearer tok"
    assert "Authorization" not in server.seen[1]["headers"]
    assert server.seen[1]["headers"]["X-API-Key"] == "lmk_1"


def test_the_auth_of_a_given_session_never_replaces_the_credential(server: Server, netrc: None) -> None:
    session = requests.Session()
    session.auth = ("user", "password")
    HttpClient(server.origin, token_provider=lambda: "tok", session=session).request("GET", "/a")
    assert server.seen[0]["headers"]["Authorization"] == "Bearer tok"


def test_aauth_metadata_and_signed_requests_ignore_netrc(server: Server, netrc: None) -> None:
    client = aauth_client(server.origin)
    client.discover_issuer()
    client.signed_request("GET", f"{server.origin}/api", auth_token="auth-token")
    for request in server.seen:
        assert "netrc" not in str(request) and "Basic" not in str(request)


def test_a_proxy_of_the_environment_is_still_used(server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", server.origin)
    HttpClient("http://lumo.invalid", token_provider=lambda: "tok").request("GET", "/a")
    assert server.seen[0]["path"] == "http://lumo.invalid/a"
    assert server.seen[0]["headers"]["Authorization"] == "Bearer tok"


def test_the_user_information_of_a_url_still_works(server: Server) -> None:
    url = server.origin.replace("http://", "http://name:word@")
    HttpClient("").request("GET", f"{url}/a", auth=False)
    assert server.seen[0]["headers"]["Authorization"].startswith("Basic ")


# ── Size and time of an answer ─────────────────────────────────────────


@pytest.mark.parametrize("raw", [False, True])
def test_an_answer_over_the_limit_is_refused(server: Server, monkeypatch: pytest.MonkeyPatch, raw: bool) -> None:
    monkeypatch.setattr(_http, "MAX_RESPONSE_BYTES", 1000, raising=False)
    server.routes["/big"] = lambda h: send(h, b'"' + b"a" * 1000 + b'"')
    server.routes["/fits"] = lambda h: send(h, b'"' + b"a" * 998 + b'"')
    http = HttpClient(server.origin)
    with pytest.raises(LumoAuthNetworkError, match="larger than 1000 bytes"):
        http.request("GET", "/big", raw=raw)
    answer = http.request("GET", "/fits", raw=raw)
    assert (answer.json() if raw else answer) == "a" * 998


def test_the_limit_counts_the_bytes_after_decompression(server: Server) -> None:
    packed = gzip.compress(b'"' + b"a" * (33 * 1024 * 1024) + b'"')
    assert len(packed) < 100_000
    server.routes["/zip"] = lambda h: send(h, packed, Content_Encoding="gzip")
    with pytest.raises(LumoAuthNetworkError, match="larger than"):
        HttpClient(server.origin).request("GET", "/zip")


def test_a_compressed_answer_is_read(server: Server) -> None:
    server.routes["/zip"] = lambda h: send(h, gzip.compress(b'{"a": "' + b"b" * 200_000 + b'"}'), Content_Encoding="gzip")
    assert HttpClient(server.origin).request("GET", "/zip") == {"a": "b" * 200_000}


def test_the_timeout_covers_the_body(server: Server) -> None:
    server.routes["/slow"] = drip
    started = time.monotonic()
    with pytest.raises(LumoAuthNetworkError, match="did not arrive within"):
        HttpClient(server.origin, timeout=0.5).request("GET", "/slow")
    assert time.monotonic() - started < 2


def test_a_connection_is_used_again(server: Server) -> None:
    http = HttpClient(server.origin)
    for _ in range(3):
        http.request("GET", "/a")
    assert server.connections == 1


def test_metadata_documents_have_a_lower_limit(server: Server) -> None:
    pytest.importorskip("cryptography")
    from lumoauth.errors import LumoAuthTokenError
    from lumoauth.verify import JwksCache

    server.routes["/jwks"] = lambda h: send(h, b'{"keys": [], "x": "' + b"a" * 1024 * 1024 + b'"}')
    server.routes["/.well-known/aauth-resource"] = server.routes["/jwks"]
    with pytest.raises(LumoAuthTokenError) as info:
        JwksCache(server.origin, jwks_uri=f"{server.origin}/jwks").key_for("k")
    assert info.value.code == "TOKEN_KEYS_UNAVAILABLE"
    with pytest.raises(LumoAuthNetworkError, match="larger than 1048576 bytes"):
        aauth_client(server.origin).discover_resource(server.origin)


# ── Credentials that cannot be sent ────────────────────────────────────

UNSENDABLE = [f"{SECRET}\n", f"{SECRET}\r\nX-Other: 1", f"{SECRET}\x00", f"{SECRET}\u00e9", f"{SECRET}\u2028"]


def assert_silent(error: BaseException) -> None:
    seen: List[str] = []
    current: Any = error
    while current is not None:
        seen.append(f"{current!r} {current}")
        current = current.__cause__
    assert SECRET not in " ".join(seen)


@pytest.mark.parametrize("value", UNSENDABLE)
def test_an_unsendable_credential_is_refused_and_not_shown(server: Server, value: str) -> None:
    makers: List[Callable[[], Any]] = [
        lambda: LumoAuth(base_url=server.origin, org_id="acme", api_key=value),
        lambda: LumoAuthAgent(base_url=server.origin, org_id="acme", api_key=f"agk_{value}"),
        lambda: LumoAuth(base_url=server.origin, org_id="acme", token_provider=lambda: value).permissions.check("a.b"),
        lambda: LumoAuth(base_url=server.origin, org_id="acme").auth.userinfo(value),
    ]
    for make in makers:
        with pytest.raises((LumoAuthConfigError, LumoAuthValidationError)) as info:
            make()
        assert_silent(info.value)
    assert server.seen == []


@pytest.mark.parametrize("value", [v for v in UNSENDABLE if not v.endswith("\u00e9")])
def test_a_client_secret_with_a_control_character_is_refused_and_not_shown(server: Server, value: str) -> None:
    agent = LumoAuthAgent(base_url=server.origin, org_id="acme", client_id="c", client_secret="s")
    makers: List[Callable[[], Any]] = [
        lambda: LumoAuth(base_url=server.origin, org_id="acme", client_id="c", client_secret=value),
        lambda: LumoAuthAgent(base_url=server.origin, org_id="acme", client_id="c", client_secret=value),
        lambda: DelegationChain(agent, app_client_id="app", app_client_secret=value),
    ]
    for make in makers:
        with pytest.raises(LumoAuthConfigError) as info:
            make()
        assert_silent(info.value)


def test_a_client_secret_outside_ascii_is_sent(server: Server) -> None:
    server.routes["/orgs/acme/api/v1/oauth/token"] = lambda h: send(h, b'{"access_token": "at", "expires_in": 60}')
    LumoAuthAgent(base_url=server.origin, org_id="acme", client_id="c", client_secret="s\u00e9cret").authenticate()
    seen = server.seen[0]
    basic = base64.b64decode(seen["headers"].get("Authorization", "Basic ").split(" ")[1]).decode()
    assert "s%C3%A9cret" in basic + seen["body"].decode() or "s\u00e9cret" in basic


# ── The address that gets a token ──────────────────────────────────────

ELSEWHERE = [
    "https://api.acme.example/x",
    "https://auth.example.com:8443/x",
    "https://auth.example.com.other.example/x",
    "https://auth.example.com@other.example/x",
    "http://auth.example.com/x",
    "https://other.example\\@auth.example.com/x",
]


@pytest.fixture()
def callers(fake_session: FakeSession) -> Dict[str, Callable[..., Any]]:
    """Every public method that takes an address and adds a token that the SDK holds."""
    base = "https://auth.example.com"
    agent = LumoAuthAgent(base_url=base, org_id="acme", client_id="c", client_secret="s")
    chain = DelegationChain(agent)
    chain.set_user_token("s", "user")
    calls: Dict[str, Callable[..., Any]] = {
        "api_request": lambda url, **kw: agent.api_request("GET", url, **kw),
        "chain": lambda url, **kw: chain.request("s", "GET", url, **kw),
        "escalation": lambda url, **kw: JITContext(agent, delegated_token="d").call_with_escalation("GET", url, **kw),
        "client": lambda url, **kw: HttpClient(base, token_provider=lambda: "tok").request("GET", url, raw=True, **kw),
    }
    try:
        from lumoauth.fastapi import SessionApiClient
    except ImportError:
        pass
    else:
        calls["session"] = lambda url, **kw: SessionApiClient("at", base_url=base).request("GET", url, **kw)
    fake_session.default_response = FakeResponse(200, {"access_token": "at-1", "expires_in": 3600})
    return calls


@pytest.mark.parametrize("url", ELSEWHERE)
def test_a_token_goes_to_no_other_origin(fake_session: FakeSession, callers: Any, url: str) -> None:
    for name, call in callers.items():
        for options in ({}, {"allowed_origins": []}, {"allowed_origins": ["https://api.example"]}):
            with pytest.raises((LumoAuthConfigError, LumoAuthValidationError)):
                call(url, **options)
            assert fake_session.calls == [], name


def test_a_token_goes_to_an_origin_that_the_caller_lists(fake_session: FakeSession, callers: Any) -> None:
    for name, call in callers.items():
        call("https://api.acme.example/x", allowed_origins=["https://api.acme.example"])
        _method, url, options = fake_session.last
        assert url == "https://api.acme.example/x", name
        assert options["headers"]["Authorization"].startswith("Bearer "), name


def test_a_full_address_of_lumoauth_needs_no_list(fake_session: FakeSession, callers: Any) -> None:
    for name, call in callers.items():
        call("https://auth.example.com/orgs/acme/api/v1/x")
        assert fake_session.last[1] == "https://auth.example.com/orgs/acme/api/v1/x", name


@pytest.mark.parametrize(
    "origins",
    ["https://api.acme.example", ["*"], ["api.acme.example"], ["http://api.acme.example"], [None],
     ["https://api.acme.example/"], ["https://api.acme.example/x"], ["https://u@api.acme.example"]],
)
def test_a_value_that_is_not_an_origin_is_refused(fake_session: FakeSession, callers: Any, origins: Any) -> None:
    for name, call in callers.items():
        with pytest.raises(LumoAuthValidationError, match="allowed_origins"):
            call("https://api.acme.example/x", allowed_origins=origins)
        assert fake_session.calls == [], name


def test_the_token_destination_cases_of_the_contract(fake_session: FakeSession, callers: Any) -> None:
    vector = load_vector("request-address.json")
    cases, listed = vector["token_destination"], vector["token_destination"]["allowed_origins"]
    assert cases["sent"] and cases["refused"] and cases["origins_not_valid"]
    for name, call in callers.items():
        for url in cases["refused"]:
            with pytest.raises((LumoAuthConfigError, LumoAuthValidationError)):
                call(url, allowed_origins=listed)
        for origin in cases["origins_not_valid"]:
            with pytest.raises(LumoAuthValidationError):
                call("https://auth.example.com/x", allowed_origins=[origin])
        assert fake_session.calls == [], name
    for name, call in callers.items():
        for url in cases["sent"]:
            url = url.replace(vector["base_url"], "https://auth.example.com")
            call(url, allowed_origins=listed)
            assert fake_session.last[1] == url, name


def test_an_allowed_origin_cannot_redirect_the_token(server: Server, other: Server) -> None:
    lumo = Server()
    try:
        lumo.routes["/orgs/acme/api/v1/oauth/token"] = lambda h: send(h, b'{"access_token": "at", "expires_in": 60}')
        agent = LumoAuthAgent(base_url=lumo.origin, org_id="acme", client_id="c", client_secret="s")
        for target in (f"{other.origin}/taken", "/moved"):
            server.routes["/x"] = lambda h, target=target: send(h, b"", 307, Location=target)
            answer = agent.api_request("GET", f"{server.origin}/x", allowed_origins=[server.origin])
            assert answer.status_code == 307
        assert [r["path"] for r in server.seen] == ["/x", "/x"] and other.seen == []
    finally:
        lumo.httpd.shutdown()
        lumo.httpd.server_close()


def test_an_api_key_goes_to_no_listed_origin(fake_session: FakeSession) -> None:
    listed = {"allowed_origins": ["https://api.acme.example"]}
    agent = LumoAuthAgent(org_id="acme", api_key="agk_key")
    with pytest.raises(LumoAuthConfigError):
        agent.api_request("GET", "https://api.acme.example/x", **listed)
    with pytest.raises(LumoAuthConfigError):
        JITContext(agent).call_with_escalation("GET", "https://api.acme.example/x", **listed)
    for http in (HttpClient("https://x", api_key="lmk_1"), HttpClient("https://x", api_key="lmk_1", token_provider=lambda: None)):
        with pytest.raises(LumoAuthConfigError):
            http.request("GET", "https://api.acme.example/x", **listed)
    assert fake_session.calls == []


def test_an_unsendable_header_of_a_call_is_refused_and_not_shown(server: Server) -> None:
    http = HttpClient(server.origin)
    for name in ("Authorization", "X-Custom"):
        with pytest.raises(LumoAuthValidationError, match=name) as info:
            http.request("GET", "/a", headers={name: f"{SECRET}\r\nX-Other: 1"})
        assert_silent(info.value)
    assert server.seen == []


# ── An empty credential is not "no credential" ─────────────────────────


@pytest.mark.parametrize("empty", ["", "  "])
def test_an_empty_credential_never_falls_back(
    fake_session: FakeSession, monkeypatch: pytest.MonkeyPatch, empty: str
) -> None:
    monkeypatch.setenv("LUMOAUTH_API_KEY", "lmk_env")
    monkeypatch.setenv("LUMOAUTH_AGENT_API_KEY", "agk_env")
    client = LumoAuth(org_id="acme", api_key="lmk_1", client_id="c", client_secret="s")
    agent = LumoAuthAgent(org_id="acme", client_id="c", client_secret="s")
    with_provider = LumoAuth(org_id="acme", token_provider=lambda: "tok")
    calls: List[Callable[[], Any]] = [
        lambda: LumoAuth(org_id="acme", api_key=empty),
        lambda: LumoAuthAgent(org_id="acme", api_key=empty),
        lambda: LumoAuth(org_id="acme", api_key="lmk_1", token_provider=lambda: empty).permissions.check("a.b"),
        lambda: client.auth.userinfo(empty),
        lambda: client.auth.token_exchange(empty),
        lambda: client.auth.token_exchange("subject", actor_token=empty),
        lambda: client.auth.register_client({"client_name": "x"}, initial_access_token=empty),
        lambda: with_provider.mcp.exchange("https://mcp.example.com", subject_token=empty),
        lambda: JITContext(agent, delegated_token=empty),
        lambda: DelegationChain(agent).set_user_token("s", empty),
    ]
    for index, call in enumerate(calls):
        with pytest.raises((LumoAuthConfigError, LumoAuthValidationError)):
            call()
        assert fake_session.calls == [], index


def test_a_token_provider_without_a_token_still_uses_the_api_key(fake_session: FakeSession) -> None:
    HttpClient("https://x", api_key="lmk_1", token_provider=lambda: None).request("GET", "/a")
    assert fake_session.last[2]["headers"]["X-API-Key"] == "lmk_1"


@pytest.mark.parametrize("empty", ["", "  "])
def test_an_empty_subject_is_not_the_caller(fake_session: FakeSession, empty: str) -> None:
    client = LumoAuth(org_id="acme", api_key="lmk_1")
    for call in (
        lambda: client.permissions.check("a.b", user_id=empty),
        lambda: client.permissions.check("a.b", agent_id=empty),
        lambda: client.jit.create_task(name="t", on_behalf_of=empty),
    ):
        with pytest.raises(LumoAuthValidationError):
            call()
    assert fake_session.calls == []


# ── Path parameters ────────────────────────────────────────────────────


@pytest.mark.parametrize("value", [".", "..", "", "  ", None])
def test_a_path_parameter_that_changes_the_route_is_refused(fake_session: FakeSession, value: Any) -> None:
    client = LumoAuth(org_id="acme", api_key="lmk_1")
    with pytest.raises(LumoAuthValidationError):
        client.jit.get_status(value)
    with pytest.raises(LumoAuthValidationError):
        client.abac.set_user_attribute(value, "role", "admin")
    assert fake_session.calls == []


def test_dots_inside_a_path_parameter_are_allowed() -> None:
    assert format_path("jit.request.status", org_id="acme", request_id="a..b")[1].endswith("/a..b/status")


def test_an_organization_that_is_a_dot_segment_is_refused() -> None:
    for call in (lambda: org_api_base("https://x", ".."), lambda: HttpClient("https://x", org_id="..").org_path("/me")):
        with pytest.raises(LumoAuthValidationError, match="org_id"):
            call()


# ── repr ───────────────────────────────────────────────────────────────


def test_no_access_token_or_secret_in_a_repr() -> None:
    fields = {"token_type": "Bearer", "expires_in": 60}
    mcp = McpToken(access_token=SECRET, scope=None, resource="https://mcp.example.com", **fields)
    assert SECRET not in repr(mcp) and mcp.access_token == SECRET
    names = {f for f in WorkloadAttestation.__dataclass_fields__}
    rest = {name: None for name in names - {"access_token", *fields}}
    attestation = WorkloadAttestation(access_token=SECRET, **fields, **rest)
    assert SECRET not in repr(attestation) and attestation.access_token == SECRET


def test_no_client_secret_in_the_repr_of_the_fastapi_configuration() -> None:
    pytest.importorskip("fastapi")
    from lumoauth.fastapi import LumoAuthFastAPI

    auth = LumoAuthFastAPI(base_url="https://x.example", organization="acme", client_id="c", client_secret=SECRET)
    assert SECRET not in repr(auth)


# ── client.api ─────────────────────────────────────────────────────────


@pytest.fixture()
def generated(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real generated client: the installed one, or the one beside this repository."""
    root = os.environ.get("LUMO_API_CLIENTS") or str(Path(__file__).resolve().parents[2] / "api-clients")
    monkeypatch.syspath_prepend(os.path.join(root, "python"))
    try:
        import lumoauth_api_client  # noqa: F401
    except ImportError as exc:
        pytest.skip(f"the generated client is not available: {exc}")


def _call_api(client: LumoAuth, path: str, params: Any = None, body: Any = None) -> Any:
    api = client.api
    request = api.param_serialize("POST", path, params, None, {"X-Extra": "extra-value"}, body, None, None, ["ApiKeyAuth"])
    return api.call_api(*request)


def _as_an_older_release(client: LumoAuth, url: str) -> Any:
    """The call of a generated client whose HTTP library still follows redirects."""
    return client.api.rest_client.pool_manager.request(
        "POST", url, body=SECRET, headers={"X-API-Key": "lmk_1"}, redirect=True
    )


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_generated_client_never_leaves_the_origin(
    generated: None, server: Server, other: Server, status: int
) -> None:
    client = LumoAuth(base_url=server.origin, org_id="acme", api_key="lmk_1")
    server.routes["/away"] = lambda h: send(h, b"", status, Location=f"{other.origin}/taken")
    with pytest.raises(LumoAuthNetworkError, match="another origin"):
        _as_an_older_release(client, f"{server.origin}/away")
    try:
        _call_api(client, "/away", body={"secret": SECRET})
    except LumoAuthNetworkError:
        pass  # an older release; a newer one returns the redirect answer
    assert len(server.seen) == 2 and other.seen == []
    with pytest.raises(LumoAuthNetworkError, match="another origin"):
        _as_an_older_release(client, f"{other.origin}/direct")
    assert other.seen == []


def test_a_redirect_on_the_origin_still_works_in_the_generated_client(generated: None, server: Server) -> None:
    client = LumoAuth(base_url=server.origin, org_id="acme", api_key="lmk_1")
    server.routes["/moved"] = lambda h: send(h, b"", 307, Location="/target")
    _as_an_older_release(client, f"{server.origin}/moved")
    assert [r["path"] for r in server.seen] == ["/moved", "/target"]


@pytest.mark.parametrize("value", [".", ".."])
def test_the_generated_client_refuses_a_dot_segment(generated: None, server: Server, value: str) -> None:
    client = LumoAuth(base_url=server.origin, org_id="acme", api_key="lmk_1")
    with pytest.raises(LumoAuthValidationError, match="request_id"):
        _call_api(client, "/jit/{request_id}/status", {"request_id": value})
    assert server.seen == []


# ── AAuth metadata ─────────────────────────────────────────────────────


def test_aauth_metadata_follows_a_limited_number_of_redirects(server: Server, other: Server) -> None:
    client = aauth_client(server.origin)
    path = "/.well-known/aauth-resource"
    server.routes[path] = lambda h: send(h, b"", 302, Location=f"{other.origin}/doc")
    assert client.discover_resource(server.origin) == {"ok": True}
    server.routes[path] = lambda h: send(h, b"", 302, Location=path)
    server.seen.clear()
    with pytest.raises(LumoAuthNetworkError, match="redirected more than"):
        client.discover_resource(server.origin)
    assert len(server.seen) == 6
