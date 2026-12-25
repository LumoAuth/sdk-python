"""A redirect never carries a credential or a body to another origin.

Rule 4 of ``sdk-contract/vectors/request-address.json``. The tests run two
HTTP servers on the loopback address and a real ``requests`` session.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

import pytest

from lumoauth import LumoAuth, LumoAuthAgent
from lumoauth.errors import LumoAuthApiError, LumoAuthNetworkError

API_KEY = "lmk_org_key_value_1"
AGENT_KEY = "agk_agent_key_value_1"
SECRET = "the-client-secret-1"
SUBJECT = "the-subject-token-1"
SECRETS = (API_KEY, AGENT_KEY, SECRET, SUBJECT, "custom-header-value-1")


class Server:
    """One loopback server. ``routes`` maps a path to ``(status, headers, body)``."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.routes: Dict[str, Tuple[int, Dict[str, str], Any]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                outer.requests.append(
                    {"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body}
                )
                status, headers, payload = outer.routes.get(self.path.split("?")[0], (200, {}, {"ok": True}))
                data = json.dumps(payload).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _answer

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def text(self) -> str:
        return json.dumps(self.requests)


@pytest.fixture()
def lumo():
    server = Server()
    yield server
    server.close()


@pytest.fixture()
def other():
    server = Server()
    yield server
    server.close()


def _client(lumo: Server, **options: Any) -> LumoAuth:
    options.setdefault("api_key", API_KEY)
    return LumoAuth(base_url=lumo.origin, org_id="acme", **options)


def _assert_nothing_arrived(other: Server) -> None:
    text = other.text()
    for secret in SECRETS:
        assert secret not in text, "a credential reached the second host"
    assert other.requests == [], "the second host received a request"


# ── Another origin: refused, and the second host receives nothing ────


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_get_with_an_api_key_is_not_redirected_to_another_origin(lumo, other, status):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (status, {"Location": other.origin + "/collect?x=1"}, {})
    with pytest.raises(LumoAuthNetworkError) as raised:
        _client(lumo).agents.me()
    text = str(raised.value)
    assert lumo.origin in text and other.origin in text
    assert "/collect" not in text and "x=1" not in text and API_KEY not in text
    assert lumo.requests[0]["headers"]["X-API-Key"] == API_KEY
    _assert_nothing_arrived(other)


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_post_with_a_form_is_not_redirected_to_another_origin(lumo, other, status):
    lumo.routes["/orgs/acme/api/v1/oauth/token"] = (status, {"Location": other.origin + "/oauth/token"}, {})
    client = _client(lumo, client_id="app-1", client_secret=SECRET)
    with pytest.raises(LumoAuthNetworkError):
        client.auth.token_exchange(SUBJECT, client_id="app-1", client_secret=SECRET, client_auth_method="client_secret_post")
    assert SUBJECT in lumo.requests[0]["body"]
    _assert_nothing_arrived(other)


def test_an_agent_key_is_not_redirected_to_another_origin(lumo, other):
    lumo.routes["/orgs/acme/api/v1/agents/ask"] = (307, {"Location": other.origin + "/ask"}, {})
    agent = LumoAuthAgent(base_url=lumo.origin, org_id="acme", api_key=AGENT_KEY)
    with pytest.raises(LumoAuthNetworkError) as raised:
        agent.ask("invoices:read")
    assert AGENT_KEY not in str(raised.value)
    _assert_nothing_arrived(other)


def test_a_dpop_proof_and_a_header_of_the_caller_do_not_reach_another_origin(lumo, other):
    pytest.importorskip("cryptography", reason="needs cryptography")
    from lumoauth.dpop import DpopProofSigner

    lumo.routes["/orgs/acme/api/v1/oauth/token"] = (307, {"Location": other.origin + "/t"}, {})
    client = _client(lumo)
    with pytest.raises(LumoAuthNetworkError):
        client._http.call(
            "oauth.token", auth=False, dpop=DpopProofSigner(),
            data={"grant_type": "client_credentials", "client_id": "a", "client_secret": SECRET},
            headers={"X-Custom": "custom-header-value-1"},
        )
    assert "DPoP" in lumo.requests[0]["headers"]
    _assert_nothing_arrived(other)


def test_another_port_and_another_scheme_are_other_origins(lumo, other):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {"Location": other.origin + "/orgs/acme/api/v1/agents/me"}, {})
    with pytest.raises(LumoAuthNetworkError):
        _client(lumo).agents.me()
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {"Location": lumo.origin.replace("http://", "https://") + "/x"}, {})
    with pytest.raises(LumoAuthNetworkError):
        _client(lumo).agents.me()
    _assert_nothing_arrived(other)


def test_api_request_of_an_agent_is_not_redirected_to_another_origin(lumo, other):
    lumo.routes["/orgs/acme/api/v1/oauth/token"] = (200, {}, {"access_token": "agent-access-token-1", "expires_in": 3600})
    lumo.routes["/documents/1"] = (302, {"Location": other.origin + "/documents/1"}, {})
    agent = LumoAuthAgent(base_url=lumo.origin, org_id="acme", client_id="agt_1", client_secret=SECRET)
    with pytest.raises(LumoAuthNetworkError):
        agent.api_request("GET", lumo.origin + "/documents/1")
    assert "agent-access-token-1" not in other.text()
    _assert_nothing_arrived(other)


# ── The same origin: followed, with the credential ───────────────────


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_on_the_same_origin_is_followed_with_the_credential(lumo, status):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (status, {"Location": "/moved/agents/me"}, {})
    lumo.routes["/moved/agents/me"] = (200, {}, {"identity": {"id": "agt_1"}})
    assert _client(lumo).agents.me() == {"identity": {"id": "agt_1"}}
    assert [r["path"] for r in lumo.requests] == ["/orgs/acme/api/v1/agents/me", "/moved/agents/me"]
    assert lumo.requests[1]["headers"]["X-API-Key"] == API_KEY


@pytest.mark.parametrize(
    "status, method, has_body",
    [(301, "GET", False), (302, "GET", False), (303, "GET", False), (307, "POST", True), (308, "POST", True)],
)
def test_the_method_rules_of_a_followed_redirect(lumo, status, method, has_body):
    lumo.routes["/orgs/acme/api/v1/agents/ask"] = (status, {"Location": lumo.origin + "/moved/ask"}, {})
    lumo.routes["/moved/ask"] = (200, {}, {"allowed": True})
    _client(lumo).agents.ask("invoices:read")
    second = lumo.requests[1]
    assert second["method"] == method and second["path"] == "/moved/ask"
    assert ("invoices:read" in second["body"]) is has_body
    if not has_body:
        assert second["body"] == "" and "Content-Type" not in second["headers"]


def test_a_followed_redirect_gets_a_new_dpop_proof_for_the_new_url(lumo):
    pytest.importorskip("cryptography", reason="needs cryptography")
    from lumoauth._jose import split_jws
    from lumoauth.dpop import DpopProofSigner

    lumo.routes["/orgs/acme/api/v1/oauth/token"] = (307, {"Location": "/moved/token"}, {})
    lumo.routes["/moved/token"] = (200, {}, {"access_token": "t", "token_type": "DPoP"})
    _client(lumo)._http.call("oauth.token", auth=False, dpop=DpopProofSigner(), data={"grant_type": "x"})
    proofs = [split_jws(r["headers"]["DPoP"])[1] for r in lumo.requests]
    assert proofs[0]["htu"] == lumo.origin + "/orgs/acme/api/v1/oauth/token"
    assert proofs[1]["htu"] == lumo.origin + "/moved/token" and proofs[1]["htm"] == "POST"
    assert proofs[0]["jti"] != proofs[1]["jti"]


def test_at_most_five_redirects_are_followed(lumo):
    for i in range(7):
        lumo.routes[f"/hop/{i}"] = (302, {"Location": f"/hop/{i + 1}"}, {})
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {"Location": "/hop/0"}, {})
    with pytest.raises(LumoAuthNetworkError):
        _client(lumo).agents.me()
    # The first request and five redirects.
    assert len(lumo.requests) == 6

    lumo.requests.clear()
    lumo.routes["/hop/4"] = (200, {}, {"identity": {}})
    assert _client(lumo).agents.me() == {"identity": {}}
    assert len(lumo.requests) == 6


def test_a_redirect_without_a_location_is_an_error_answer(lumo):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {}, {"error": "moved"})
    with pytest.raises(LumoAuthApiError):
        _client(lumo).agents.me()
    assert len(lumo.requests) == 1


def test_a_caller_that_allows_no_redirect_gets_the_redirect_as_an_error(lumo, other):
    lumo.routes["/token"] = (307, {"Location": "/moved/token"}, {})
    client = _client(lumo)
    with pytest.raises(LumoAuthApiError):
        client.auth.redeem_workload_grant("GRANT.JWT", "https://api.tickets.example", token_endpoint=lumo.origin + "/token")
    assert len(lumo.requests) == 1
    _assert_nothing_arrived(other)


def test_the_address_of_a_redirect_holds_its_own_query(lumo):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {"Location": "/moved/agents/me?page=2"}, {})
    lumo.routes["/moved/agents/me"] = (200, {}, {"identity": {}})
    _client(lumo)._http.call("agents.me", params={"first": "1"})
    assert [r["path"] for r in lumo.requests] == ["/orgs/acme/api/v1/agents/me?first=1", "/moved/agents/me?page=2"]


@pytest.mark.parametrize(
    "location",
    [
        "//{other}/collect",
        "http://{lumo}@{other}/collect",
        "http://{lumo}.other.example/collect",
        "\\\\{other}\\collect",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://{other}:notaport/collect",
    ],
)
def test_a_location_that_names_another_address_is_refused(lumo, other, location):
    location = location.format(lumo=lumo.origin[len("http://"):], other=other.origin[len("http://"):])
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (307, {"Location": location}, {})
    with pytest.raises(LumoAuthNetworkError) as raised:
        _client(lumo).agents.me()
    text = str(raised.value)
    assert "collect" not in text and "passwd" not in text and "alert" not in text and "@" not in text
    assert len(lumo.requests) == 1
    _assert_nothing_arrived(other)


def test_a_raw_answer_is_not_redirected_to_another_origin(lumo, other):
    lumo.routes["/orgs/acme/api/v1/agents/me"] = (302, {"Location": other.origin + "/collect"}, {})
    with pytest.raises(LumoAuthNetworkError):
        _client(lumo)._http.call("agents.me", raw=True)
    _assert_nothing_arrived(other)


def test_the_error_of_a_refused_redirect_holds_two_origins_and_nothing_else(lumo, other):
    lumo.routes["/orgs/acme/api/v1/oauth/token"] = (
        308, {"Location": f"http://user:pass-1@{other.origin[len('http://'):]}/steal?code=abc"}, {},
    )
    client = _client(lumo)
    with pytest.raises(LumoAuthNetworkError) as raised:
        client.auth.token_exchange(SUBJECT, client_id="app-1", client_secret=SECRET, client_auth_method="client_secret_post")
    error = raised.value
    for text in (str(error), repr(error)):
        assert lumo.origin in text and other.origin in text
        for part in ("steal", "code=abc", "pass-1", "user", "/orgs/", SECRET, SUBJECT, API_KEY):
            assert part not in text
    assert error.code == "NETWORK_ERROR"
    _assert_nothing_arrived(other)


def test_a_jit_token_is_not_redirected_to_another_origin(lumo, other):
    from lumoauth.jit import JITContext

    resource = Server()
    try:
        resource.routes["/documents/1"] = (307, {"Location": other.origin + "/documents/1"}, {})
        resource.routes["/documents/2"] = (307, {"Location": "/v2/documents/2"}, {})
        resource.routes["/v2/documents/2"] = (200, {}, {"id": 2})
        agent = LumoAuthAgent(base_url=lumo.origin, org_id="acme", api_key=AGENT_KEY)
        jit = JITContext(agent)
        with pytest.raises(LumoAuthNetworkError):
            jit.call("jit-token-value-1", "POST", resource.origin + "/documents/1", data={"title": "x"})
        assert "jit-token-value-1" not in other.text()
        _assert_nothing_arrived(other)

        # On the origin of the resource server the redirect is followed.
        answer = jit.call("jit-token-value-1", "POST", resource.origin + "/documents/2", data={"title": "x"})
        assert answer.status_code == 200
        assert resource.requests[-1]["headers"]["Authorization"] == "Bearer jit-token-value-1"
        assert "title" in resource.requests[-1]["body"]
        assert AGENT_KEY not in resource.text()
    finally:
        resource.close()


def test_a_signed_aauth_request_is_never_redirected(lumo, other):
    pytest.importorskip("cryptography", reason="needs cryptography")
    from lumoauth.aauth import AAuthClient

    private_pem, _ = AAuthClient.generate_keypair()
    aauth = AAuthClient(
        agent_identifier="https://my-agent.example.com", private_key_pem=private_pem,
        base_url=lumo.origin, org_id="acme",
    )
    lumo.routes["/orders"] = (307, {"Location": other.origin + "/orders"}, {})
    lumo.routes["/moved"] = (307, {"Location": "/orders-2"}, {})
    lumo.routes["/orgs/acme/api/v1/aauth/agent/token"] = (307, {"Location": other.origin + "/token"}, {})

    answer = aauth.signed_request("POST", lumo.origin + "/orders", auth_token="aauth-token-value-1", data={"n": 1})
    assert answer.status_code == 307
    # A redirect on the same origin is not followed either: the signature covers the address.
    assert aauth.signed_request("GET", lumo.origin + "/moved", auth_token="aauth-token-value-1").status_code == 307
    with pytest.raises(LumoAuthApiError):
        aauth.refresh("aauth-refresh-value-1", "resource-token-1", agent_token="agent-token-1")
    assert [r["path"] for r in lumo.requests] == ["/orders", "/moved", "/orgs/acme/api/v1/aauth/agent/token"]
    assert "aauth-token-value-1" not in other.text() and "aauth-refresh-value-1" not in other.text()
    _assert_nothing_arrived(other)
