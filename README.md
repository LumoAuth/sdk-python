# LumoAuth Python SDK

[![lumoauth on PyPI](https://img.shields.io/pypi/v/lumoauth.svg?label=lumoauth)](https://pypi.org/project/lumoauth/)
[![Python >= 3.9](https://img.shields.io/badge/python-%3E%3D3.9-blue.svg)](#requirements)
[![Typed](https://img.shields.io/badge/typing-typed-informational.svg)](#api-reference)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](#license)

The official Python SDK for [LumoAuth](https://lumoauth.dev). Use it to ask
LumoAuth whether a user or an AI agent may do something, to sign users in to a
FastAPI app, and to give an AI agent its own identity. Agent features include
push approvals, Just-in-Time (JIT) permissions, delegation and AAuth request
signing.

```python
from lumoauth import LumoAuth

client = LumoAuth(api_key="lmk_…", org_id="acme-corp")

if client.permissions.check("document.edit"):
    ...
```

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Core concepts](#core-concepts)
  - [Organization and base URL](#organization-and-base-url)
  - [Use a custom domain](#use-a-custom-domain)
  - [Credentials](#credentials)
  - [Scopes](#scopes)
- [Configuration](#configuration)
- [Guides](#guides)
  - [Check permissions](#check-permissions)
  - [Check relationships (Zanzibar)](#check-relationships-zanzibar)
  - [Attribute-based checks (ABAC)](#attribute-based-checks-abac)
  - [Sign users in with OAuth](#sign-users-in-with-oauth)
  - [Client authentication of an application](#client-authentication-of-an-application)
  - [Introspect a token](#introspect-a-token)
  - [Device sign-in](#device-sign-in)
  - [Pushed authorization requests](#pushed-authorization-requests)
  - [Rich authorization requests (`authorization_details`)](#rich-authorization-requests-authorization_details)
  - [Sign-in approved on the user's phone (CIBA)](#sign-in-approved-on-the-users-phone-ciba)
  - [Register a client (dynamic registration)](#register-a-client-dynamic-registration)
  - [Signed requests and responses (JAR and JARM)](#signed-requests-and-responses-jar-and-jarm)
  - [Client attestation](#client-attestation)
  - [FastAPI integration](#fastapi-integration)
  - [Agents](#agents)
  - [LumoAuth Guard: check every tool call of your agent](#lumoauth-guard-check-every-tool-call-of-your-agent)
  - [Token vault: tokens for outside APIs](#token-vault-tokens-for-outside-apis)
  - [Human approvals](#human-approvals)
  - [Just-in-Time permissions](#just-in-time-permissions)
  - [Delegation and token exchange](#delegation-and-token-exchange)
  - [Act for a user of your identity provider](#act-for-a-user-of-your-identity-provider)
  - [MCP tokens](#mcp-tokens)
  - [Workload Authorization Grant: tokens at another authorization server](#workload-authorization-grant-tokens-at-another-authorization-server)
  - [Transaction tokens: carry the user and the purpose through a call chain](#transaction-tokens-carry-the-user-and-the-purpose-through-a-call-chain)
  - [Identity assertions: access to another application without a second consent](#identity-assertions-access-to-another-application-without-a-second-consent)
  - [Private key JWT: sign in without a secret](#private-key-jwt-sign-in-without-a-secret)
  - [Workload attestation: sign in with the platform's token](#workload-attestation-sign-in-with-the-platforms-token)
  - [DPoP-bound tokens](#dpop-bound-tokens)
  - [Verify a LumoAuth token in your MCP server](#verify-a-lumoauth-token-in-your-mcp-server)
  - [Verify a JIT token in your API](#verify-a-jit-token-in-your-api)
  - [Verify requests from personal agents](#verify-requests-from-personal-agents)
  - [AAuth cryptographic identity](#aauth-cryptographic-identity)
  - [The generated API client](#the-generated-api-client)
- [Errors](#errors)
- [API reference](#api-reference)
- [Troubleshooting](#troubleshooting)
- [Versioning and compatibility](#versioning-and-compatibility)
- [Development](#development)
- [Changelog](#changelog)
- [License](#license)

## Requirements

- Python 3.9 to 3.13.
- One required dependency: `requests` 2.25 or later.
- Optional extras, which you install only for the features that need them:

| Extra | Install | Adds |
|---|---|---|
| `aauth` | `pip install "lumoauth[aauth]"` | Ed25519 signing for AAuth (`cryptography` 41 or later) |
| `dpop` | `pip install "lumoauth[dpop]"` | DPoP proofs (RFC 9449) for sender-constrained tokens (`cryptography` 41 or later) |
| `verify` | `pip install "lumoauth[verify]"` | Local verification of LumoAuth access tokens in your MCP or API server (`cryptography` 41 or later) |
| `fastapi` | `pip install "lumoauth[fastapi]"` | Login, callback and logout routes for FastAPI 0.110 or later, and the dependencies for resource servers and for requests from personal agents |
| `api` | `pip install "lumoauth[api]"` | The generated client for the full REST API, as `client.api` |
| `guard` | `pip install "lumoauth[guard]"` | LumoAuth Guard: set-up and the check of every tool call (`cryptography` 41 or later). Each framework has its own extra, see [LumoAuth Guard](#lumoauth-guard-check-every-tool-call-of-your-agent) |

## Install

```bash
pip install lumoauth
```

Extras combine:

```bash
pip install "lumoauth[aauth,fastapi]"
```

To work from a local checkout:

```bash
pip install -e ./sdk-python                # core only
pip install -e "./sdk-python[aauth,dev]"   # core, AAuth and the test tools
```

## Quick start

**Check a permission from a backend service.** This program asks LumoAuth
whether the owner of the API key holds the `document.edit` permission.

```python
from lumoauth import LumoAuth

client = LumoAuth(api_key="lmk_…", org_id="acme-corp")

if client.permissions.check("document.edit"):
    print("Allowed")
else:
    print("Denied")
```

**Give an AI agent its own identity.** The agent signs in with its client ID
and secret, then asks LumoAuth before it runs a tool.

```python
from lumoauth import LumoAuthAgent

agent = LumoAuthAgent()        # reads LUMOAUTH_* and AGENT_* environment variables
agent.authenticate()

if agent.is_allowed("document:read", context={"id": "doc_99"}):
    resp = agent.api_request("GET", "https://api.acme.com/documents/doc_99",
                             allowed_origins=["https://api.acme.com"])   # may get the agent's token
    print(resp.json())
```

Not sure which class to start with? Use this table.

| You are building… | Start with | Guide |
|---|---|---|
| A **backend service** that checks what users may do | `LumoAuth` | [Check permissions](#check-permissions) |
| A **FastAPI web app** with sign-in | `lumoauth.fastapi` | [FastAPI integration](#fastapi-integration) |
| An **AI agent** with its own identity | `LumoAuthAgent` | [Agents](#agents) |
| An agent that must **ask a person** before it acts | `require_approval` | [Human approvals](#human-approvals) |
| An agent that needs **short-lived access** to one resource | `JITContext` | [Just-in-Time permissions](#just-in-time-permissions) |
| An agent that acts **for a user**, or hands work to sub-agents | `DelegationChain` | [Delegation and token exchange](#delegation-and-token-exchange) |
| An agent with a **key pair** that signs each request | `AAuthClient` | [AAuth cryptographic identity](#aauth-cryptographic-identity) |
| An **API that personal agents call** | `client.poppy`, `LumoAuthPoppy` | [Verify requests from personal agents](#verify-requests-from-personal-agents) |

Services and web apps use `LumoAuth`. Autonomous agents use `LumoAuthAgent`.
The other agent helpers build on `LumoAuthAgent`.

## Core concepts

### Organization and base URL

Every LumoAuth customer has an **organization**, identified by a short slug
such as `acme-corp`. Most API routes include that slug, so pass it as
`org_id` or set `LUMOAUTH_ORG_ID`. A call that needs the slug raises
`LumoAuthConfigError` when it is missing.

The **base URL** is the LumoAuth region that hosts your organization:

- `https://app.lumoauth.dev` (the default)
- `https://eu.app.lumoauth.dev` for the EU region

An organization that serves LumoAuth on its own domain needs neither value.
See the next section.

### Use a custom domain

An organization can serve LumoAuth on its own domain, for example
`https://auth.acme.com`. Pass the domain as `custom_domain`, or set
`LUMOAUTH_CUSTOM_DOMAIN`.

```python
from lumoauth import LumoAuth

client = LumoAuth(custom_domain="auth.acme.com", api_key="lmk_…")

if client.permissions.check("document.edit"):   # POST https://auth.acme.com/api/v1/authz/check
    print("Allowed")

print(client.issuer)                            # https://auth.acme.com
```

- **The organization ID is not needed.** When you pass `org_id` too, the SDK
  never puts it in a path.
- **Paths have no `/orgs/...` segment.** The token endpoint is
  `/orgs/acme-corp/api/v1/oauth/token` on the platform host and
  `/api/v1/oauth/token` on the domain. A route without that segment, such as
  `/api/v1/authz/check`, keeps its path.
- **The issuer is the bare domain**, `https://auth.acme.com`.
  `client.issuer` returns it. OAuth and OpenID Connect tokens that LumoAuth
  issues through the domain name it in `iss`, and a client assertion names
  it in `aud`. AAuth is the one exception: see below.
- **The custom domain wins over `base_url`.** The SDK sends no request to
  the base URL.
- The value is a host name or an `https://` origin. `http://` is accepted
  only for `localhost`, `127.0.0.1` and `[::1]`. A value with a path, a
  query, a fragment or credentials raises `LumoAuthConfigError` when you
  create the client.

Every entry point takes the option:

| Entry point | With `custom_domain` |
|---|---|
| `LumoAuth`, and each namespace below it (`client.poppy` too) | Every call goes to the domain |
| `LumoAuthAgent` | Sign-in, the Ask API, MCP token exchange and `api_request()` use the domain. `JITContext`, `DelegationChain` and `require_approval()` follow their agent. |
| `AAuthClient` | The token endpoint and the issuer metadata are on the domain, and the request signature covers that URL. The AAuth issuer stays the platform address. |
| `verify_access_token()`, `AccessTokenVerifier` | The token must name the domain as its issuer. Leave `issuer` out. |
| `lumoauth.fastapi`: `lumo_auth_router()`, `require_access_token()` | Sign-in, token and userinfo addresses are on the domain. `LumoAuthPoppy` follows its client. |

`LumoAuth`, `LumoAuthAgent` and `AAuthClient` read `LUMOAUTH_CUSTOM_DOMAIN`.
The verification functions and the FastAPI helpers take the argument only.

```python
from lumoauth import LumoAuthAgent, verify_access_token

agent = LumoAuthAgent(custom_domain="auth.acme.com")   # reads LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET
agent.authenticate()                                   # POST https://auth.acme.com/api/v1/oauth/token


def verify(token: str):
    """In your MCP or API server: verify a token that the domain issued."""
    return verify_access_token(token, custom_domain="auth.acme.com",
                               resource="https://mcp.acme.com/mcp")
```

Local verification with a custom domain accepts exactly one issuer, the
domain. A token that names the platform issuer
(`https://app.lumoauth.dev/orgs/acme-corp/api/v1`) is refused with
`TOKEN_WRONG_ISSUER`.

**AAuth keeps the platform issuer.** LumoAuth names the AAuth issuer with
the platform address on every host:
`https://app.lumoauth.dev/orgs/acme-corp/api/v1`. On a custom domain
`AAuthClient` sends its requests to the domain, but AAuth tokens still name
the platform address in `iss`, and the agent still addresses it as the
audience. `AAuthClient.get_issuer()` returns that issuer:

```python
from lumoauth import AAuthClient

aauth = AAuthClient(
    agent_identifier="https://my-agent.example.com",
    private_key_pem=open("agent-key.pem").read(),
    custom_domain="auth.acme.com",
)
print(aauth.get_issuer())   # https://app.lumoauth.dev/orgs/acme-corp/api/v1
```

With a custom domain, `get_issuer()` reads the `issuer` member of the issuer
metadata document at `https://auth.acme.com/api/v1/.well-known/aauth-issuer`
and keeps the value. The SDK never builds the AAuth issuer from the domain.
Pass `issuer=` to `AAuthClient` to set it yourself.

A raw request takes a path: `agent.api_request()` and
`DelegationChain.request()`. On a custom domain, give the path without the
`/orgs/...` segment. A path that carries the segment of the client's own
organization still works when `org_id` is set, because the SDK removes that
segment. The SDK leaves every other path unchanged.

The generated client (`client.api`) also sends its requests to the domain,
without the segment. Its methods still take an `org_id` argument. Pass any
value: the SDK does not send it.

### Credentials

The SDK sends one credential with each request. LumoAuth accepts three kinds,
and each kind may call a different set of routes.

| Credential | How the SDK sends it | What it may call |
|---|---|---|
| **Organization API key** (`lmk_…`), passed as `api_key` | `X-API-Key` header | Permission checks, Zanzibar check and expand, and the admin API. Not ABAC, agents, JIT, approvals or userinfo. |
| **User access token**, returned by a user's sign-in | `Authorization: Bearer` | Calls about the signed-in user. Some routes also need a [scope](#scopes). |
| **Agent credential**: a client-credentials token, or an agent key (`agk_…`) | `Authorization: Bearer` | Agent routes: ask, me, approvals, JIT, token exchange. LumoAuth checks the agent's capabilities to determine what it may do. |

On `LumoAuth`, pass a user or agent token through `token_provider`. This is a
function with no arguments that returns the token. It runs before each
request, so it can return a refreshed token. When it returns a token, that
token wins over `api_key`.

```python
client = LumoAuth(org_id="acme-corp", token_provider=lambda: session["access_token"])
```

`LumoAuthAgent` manages its own token, so you do not pass one.

Token endpoint calls (`client.auth.exchange_code`, `refresh_token`,
`client_credentials`, `token_exchange` and `revoke`) authenticate with the
values in the form body. They never send the client's default credential.

The Personal Agent Protocol calls (`client.poppy`) authenticate with HTTP
Basic: the `client_id` and `client_secret` of a confidential application.
They never send the client's API key or token either. See
[Verify requests from personal agents](#verify-requests-from-personal-agents).

### Scopes

A user access token carries **scopes**, which the user granted at sign-in. LumoAuth
rejects a user token on some routes when the token lacks the right scope.

| Call | Scope that a user access token needs |
|---|---|
| `permissions.list()`, `permissions.list_slugs()` | `authz:read` |
| ABAC checks and attribute reads | `abac:read` |
| ABAC attribute writes | `abac:write` |
| `jit.pending()`, `JITContext.list_pending_requests()` (human review) | `jit:approve` |
| `agents.register()` | `admin:agents:write` |
| Permission checks, Zanzibar check and expand, `agents.ask()`, `agents.me()`, `auth.userinfo()` | none |

- The blanket `admin` scope satisfies all of the scopes in this table.
- A check about another user or agent (`user_id=…` or `agent_id=…`) needs
  the `authz:check` scope. API keys can hold
  `authz:check`.
- `agents.me()` returns an empty `capabilities` list to a user token that
  lacks `authz:read`.
- Organization API keys can never hold these user scopes. With an API key,
  `permissions.list()` fails with a 403 error.
- Agent credentials do not use scopes. LumoAuth checks the agent's
  capabilities instead.

When a scope is missing, LumoAuth answers with HTTP 403. The SDK raises
`LumoAuthPermissionDeniedError`, and its `required_scopes` attribute names the
missing scopes. See [Errors](#errors).

Request scopes when the user signs in. For example, an app that lists the
user's permissions requests `openid profile email authz:read`.

## Configuration

Every constructor argument falls back to an environment variable. Production
code can therefore keep credentials out of the source. An argument always has
priority over the environment, and an empty variable counts as unset. An empty
`api_key` argument raises `LumoAuthConfigError`, so a missing value never turns
into another credential.

An API key and an access token must be printable ASCII text. A client secret can
hold other characters, but no control character such as a line break. For any
other value the SDK raises `LumoAuthConfigError` or `LumoAuthValidationError`.
The message never contains the value.

| Variable | Used by | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | all clients | Base URL of your LumoAuth region | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | all clients | Organization slug | none; needed by org-scoped calls, unless a custom domain is set |
| `LUMOAUTH_CUSTOM_DOMAIN` | all clients | The organization's own domain, such as `auth.acme.com`. It wins over `LUMOAUTH_URL`. See [Use a custom domain](#use-a-custom-domain). | none |
| `LUMOAUTH_API_KEY` | `LumoAuth` | Organization API key, sent as `X-API-Key` | none |
| `LUMOAUTH_AGENT_CLIENT_ID` | `LumoAuthAgent` | The agent's OAuth client ID | none; not needed by an [enrolled agent](#start-without-a-secret-enroll-by-code) |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `LumoAuthAgent` | The agent's OAuth client secret | none |
| `LUMOAUTH_AGENT_PRIVATE_KEY` | `LumoAuthAgent` | PEM private key of an agent that signs in with [private key JWT](#private-key-jwt-sign-in-without-a-secret) | none |
| `LUMOAUTH_AGENT_KEY_ID` | `LumoAuthAgent` | The `kid` of that key | none |
| `LUMOAUTH_AGENT_API_KEY` | `LumoAuthAgent` | The key (`agk_…`) of an agent of the API key identity type | none |
| `LUMOAUTH_AGENT_PROFILE` | `LumoAuthAgent` | Name of the stored enrollment that the agent loads | `default` |
| `LUMOAUTH_HOME` | `LumoAuthAgent` | Directory of the stored enrollments | `~/.lumoauth` |
| `LUMOAUTH_REPORT_USAGE` | `LumoAuthAgent` | `1` or `true` switches [usage tracking](#track-the-usage-of-model-calls) on | off |
| `LUMOAUTH_AUDIENCE` | `require_access_token` | The resource identifier of your API, which an access token must name as its audience | none; required without `audience=` |
| `LUMOAUTH_CLIENT_ID` | `LumoAuth` | Client ID of an application, for the `client.poppy` calls and the application calls of `client.auth` | none; needed by `client.poppy` |
| `LUMOAUTH_CLIENT_SECRET` | `LumoAuth` | The secret of that application | none; needed by `client.poppy` and by a confidential client |

```python
# Explicit arguments…
client = LumoAuth(api_key="lmk_…", org_id="acme-corp", base_url="https://eu.app.lumoauth.dev")

# …or the environment
client = LumoAuth()
```

`LumoAuth` takes these keyword-only arguments:

| Argument | Type | Default | Meaning |
|---|---|---|---|
| `api_key` | `str` | `LUMOAUTH_API_KEY` | Organization API key |
| `base_url` | `str` | `LUMOAUTH_URL`, then `https://app.lumoauth.dev` | Base URL |
| `org_id` | `str` | `LUMOAUTH_ORG_ID` | Organization slug. Not needed with `custom_domain`. |
| `custom_domain` | `str` | `LUMOAUTH_CUSTOM_DOMAIN` | The organization's own domain, as a host name or an `https://` origin. It wins over `base_url`. |
| `token_provider` | `Callable[[], str \| None]` | none | Returns a bearer token for each request; wins over `api_key` |
| `timeout` | `float` | `30` | Request timeout in seconds |
| `skip_cert_validation` | `bool` | `False` | Turns off the checks of TLS certificates. Use it for local development only. |
| `client_id` | `str` | `LUMOAUTH_CLIENT_ID` | Client ID of an application. The `client.poppy` calls use it, and the `client.auth` calls that authenticate an application use it when they are given no other: `introspect`, the device and CIBA grants, `push_authorization_request`. |
| `client_secret` | `str` | `LUMOAUTH_CLIENT_SECRET` | The secret of that application. For `client.poppy` its allowed scopes must include `poppy:verify`. A call that names another `client_id` never uses it. |

`LumoAuthAgent` takes `base_url`, `org_id`, `custom_domain`, `client_id`,
`client_secret`, `private_key`, `key_id`, `api_key`, `dpop`, `profile`, `home`,
`traceparent_provider`, `report_usage_automatically` and
`skip_cert_validation`. Without a credential it loads a stored enrollment.
When it finds neither, the first call that needs a token raises
`LumoAuthConfigError`, and the message lists every place that the SDK looked in.

## Guides

### Check permissions

Use permission checks for role-based access control (RBAC). A permission is a
slug such as `document.edit`. Users receive permissions through their roles,
including roles that come from their groups.

```python
client.permissions.check("document.edit")                        # True or False
client.permissions.check("document.edit", user_id="01a176cb-4095-7bb1-b3fe-7a9b8943e0cf")  # about another user
client.permissions.check_any(["document.edit", "document.admin"])  # at least one
client.permissions.check_all(["document.read", "document.edit"])   # every one
client.permissions.check_bulk(["document.edit", "document.delete"])
```

- `check`, `check_any` and `check_all` return a `bool`. It is `True` only when
  the `allowed` member of the answer is the JSON boolean `true`. A failed call
  raises and never returns `True`.
- `check_detailed`, `check_any_detailed` and `check_all_detailed` return the
  full response as a `dict`, which includes `allowed`.
- `check_bulk` returns a `dict` whose `results` key maps each slug to a
  `bool`.
- Every check method accepts an optional `context` dict, which LumoAuth uses
  for attribute conditions.
- The SDK keeps no answer. Every check is a request to LumoAuth, so a
  permission that was revoked stops working at the next check. This holds
  for the Zanzibar checks, the ABAC checks and `ask()` too.

A check answers for the principal behind the credential. With an API key,
that principal is the user who created the key. To ask about another user,
pass `user_id` with the user's LumoAuth ID, which is a UUID (the `sub` claim
of that user's tokens). To ask about an agent, pass `agent_id` with its
`agt_…` ID. The SDK sends either one as `subject` in the request body.

Asking about someone else needs the `authz:check` scope. An organization API key (`lmk_…`) that is limited
to scopes needs `authz:check` among them. Without it, LumoAuth answers 403 with the code
`INSUFFICIENT_PERMISSIONS`. An ID that is not in your organization gets 404
with the code `SUBJECT_NOT_FOUND`.

To list every permission that the caller holds:

```python
result = client.permissions.list()        # {"permissions": [{"slug": …}, …], …}
slugs = client.permissions.list_slugs()   # {"document.edit", "document.read", …}
```

A user access token needs the `authz:read` scope for these two calls.
Organization API keys cannot hold that scope, so the calls fail with an API
key.

### Check relationships (Zanzibar)

Use relationship checks for relationship-based access control (ReBAC). A
check asks whether a subject has a relation to an object. Objects and
subjects are written as `namespace:id`, for example `document:readme` and
`user:bob`.

```python
client.zanzibar.check("document:readme", "viewer", "user:bob")   # True or False
client.zanzibar.check_detailed("document:readme", "viewer", "user:bob")  # full dict

# Shortcuts for common relations
client.zanzibar.is_viewer("document:readme", "user:bob")
client.zanzibar.is_editor("document:readme", "user:bob")
client.zanzibar.is_owner("folder:finance", "user:alice")
client.zanzibar.is_member("team:platform", "user:alice")
client.zanzibar.is_admin("org:acme", "user:alice")
```

The check is true when the relation exists directly or through an inherited
relation.

`expand` answers the opposite question: who has this relation?

```python
tree = client.zanzibar.expand("document:readme", "viewer")
# {"type": "union", "object": …, "relation": …, "children": […], "subjects": […]}
```

Expansion shows other subjects, so it needs the `authz:check` scope. A caller that may only check itself gets a 403
error.

### Attribute-based checks (ABAC)

Use ABAC when a decision depends on attributes of the user, of the resource
or of the request. An example is "finance staff may read internal documents".

```python
decision = client.abac.check("document", "read", "doc-123")
# {"allowed": True, "reason": …, "matchedPolicies": […], …}

if client.abac.is_allowed("document", "read", "doc-123"):
    ...

# Several checks in one request (at most 100)
result = client.abac.check_bulk(
    [
        {"resource_type": "document", "action": "read", "resource_id": "doc-1"},
        {"resource_type": "document", "action": "edit", "resource_id": "doc-2"},
    ],
    environment={"pep": {"ip": "10.0.0.8"}},
)
# {"results": [{"index": 0, "allowed": True, "reason": …, …}, …]}
```

`context` holds the environment attributes that your policies evaluate. The
SDK sends it as the request's `environment`. A bulk call takes one shared
`environment`, because LumoAuth applies the same environment to every check
in the call. An item may carry its own `context`, but every item that has one
must use the same value. Different contexts raise `LumoAuthValidationError`.
In that case, call `check()` once for each context.

**Request environment.** The environment keys `ip`, `userAgent`,
`requestMethod` and `requestPath` always describe the request that LumoAuth
received from your server. LumoAuth ignores values that you send under those
names and keeps them under `pep` instead. To pass the end user's IP address,
send it under `pep` and write your policies against `pep.ip`:

```python
client.abac.check("document", "read", "doc-123", context={"pep": {"ip": "10.0.0.8"}})
```

**Attributes.** Policies evaluate attributes, which you can read and set:

```python
client.abac.get_my_attributes()                                  # the caller's attributes
client.abac.set_user_attribute("user_42", "department", "finance")
client.abac.get_resource_attributes("document", "doc-123")
client.abac.set_resource_attribute("document", "doc-123", "classification", "internal")
client.abac.get_attribute_definitions(type="resource")           # "user", "resource" or "environment"
```

The ABAC routes need a user access token or an agent credential. A user
access token needs `abac:read` for checks and reads, and `abac:write` for
writes. Setting an attribute also needs the `abac.manage` permission.
Organization API keys are not accepted on the ABAC routes.

### Sign users in with OAuth

`client.auth` covers the OAuth 2.1 and OpenID Connect endpoints. For a
FastAPI app, the [FastAPI integration](#fastapi-integration) runs the whole
flow for you. For other frameworks, use these calls.

**1. Send the user to LumoAuth.** Build the authorization URL with a PKCE
challenge and a random `state`, and store both values in the user's session.

```python
import base64, hashlib, secrets

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
state = secrets.token_urlsafe(24)

url = client.auth.authorization_url(
    client_id="client_…",
    redirect_uri="https://app.example.com/callback",
    scope="openid profile email",
    state=state,
    code_challenge=challenge,           # code_challenge_method defaults to S256
)
```

**2. Handle the callback.** Check that `state` matches, then exchange the code
for tokens.

```python
tokens = client.auth.exchange_code(
    code,
    "https://app.example.com/callback",
    client_id="client_…",
    client_secret="…",                  # omit for a public client
    code_verifier=verifier,
)
# {"access_token": …, "refresh_token": …, "id_token": …, "scope": …, "expires_in": …}
```

**3. Use and refresh the tokens.**

```python
profile = client.auth.userinfo(access_token=tokens["access_token"])
fresh = client.auth.refresh_token(tokens["refresh_token"], client_id="client_…", client_secret="…")
client.auth.revoke(tokens["refresh_token"], token_type_hint="refresh_token", client_id="client_…")
```

`userinfo()` needs a bearer token. Pass `access_token`, or create the client
with a `token_provider`. An organization API key is not accepted there.

For machine-to-machine calls, use the client-credentials grant:

```python
tokens = client.auth.client_credentials("client_…", "secret", scopes=["documents:read"])
```

Add `resource` to get a token for one API. Its `aud` is then that address,
not the client ID:

```python
tokens = client.auth.client_credentials(
    "client_…", "secret", scopes=["documents:read"], resource="https://api.example.com"
)
```

When the application lists audience URIs, the address must be one of them or
start with one. LumoAuth refuses any other address with `invalid_target`.

### Client authentication of an application

Introspection, the device and CIBA grants and pushed authorization requests
authenticate your application as the token endpoint does. Give the client's
credentials once, when you create the client, or per call:

```python
client = LumoAuth(org_id="acme-corp", client_id="client_…", client_secret="…")
info = client.auth.introspect(token)                       # uses the configured client

info = client.auth.introspect(token, client_id="client_other", client_secret="…")
```

A call that names its own `client_id` uses only the credentials that it is
given, never the configured secret. Choose one method per call:

| Argument | Method | What is sent |
|---|---|---|
| `client_secret` | `client_secret_basic` (default) | HTTP Basic with the client ID and secret |
| `client_secret` + `client_auth_method="client_secret_post"` | `client_secret_post` | `client_id` and `client_secret` in the form |
| `client_assertion` | `private_key_jwt` | `client_id`, `client_assertion_type` and `client_assertion` in the form |
| `client_attestation` | `attest_jwt_client_auth` | The two attestation headers, and `client_id` in the form (see [Client attestation](#client-attestation)) |
| none, only `client_id` | public client | `client_id` in the form |

`client_assertion` takes a signed JWT, a `ClientAssertionSigner` or a
function without arguments that returns a new JWT. With a signer, the SDK
signs a new assertion for every request, with the issuer as `aud`. Use a
signer or a function for the polls of the device and CIBA grants: each
assertion works once, and the SDK rejects a single JWT there. A signer or a
function also gives the retry after a `use_dpop_nonce` answer a new
assertion (and a `ClientAttestation` a new proof): LumoAuth uses up the
assertion of the first attempt. A single JWT is sent again as it is there.

LumoAuth answers a failed client authentication with `invalid_client`. It
raises `LumoAuthAuthenticationError` for a `400` and for a `401` answer;
`status_code` tells them apart.

### Introspect a token

A resource server that receives an opaque token asks LumoAuth whether the
token is active (RFC 7662):

```python
info = client.auth.introspect(token, token_type_hint="access_token")
if not info.active:
    ...                                  # expired, revoked, unknown, or not for this client
print(info.sub, info.client_id, info.scopes, info.audiences, info.exp)
```

`{"active": false}` is a normal answer, so `introspect()` returns it as
`TokenIntrospection(active=False)` and raises nothing. LumoAuth answers
`active: true` only to the client that the token was issued to, or to a
resource that the token's `aud` names. An agent introspects with its own ID
and secret the same way. For an `at+jwt` access token,
[local verification](#verify-a-lumoauth-token-in-your-mcp-server) needs no
request.

### Device sign-in

A CLI, a TV or an agent on a host without a browser signs a person in with
the device authorization grant (RFC 8628). The application needs the grant
type `urn:ietf:params:oauth:grant-type:device_code`.

```python
client = LumoAuth(org_id="acme-corp", client_id="client_…")   # a public client
start = client.auth.device_authorization(scope=["openid", "offline_access"])
print(f"Open {start.verification_uri} and enter {start.user_code}")

tokens = client.auth.poll_device_token(start)      # blocks until the person answers
```

`poll_device_token()` waits `interval` seconds (5 when LumoAuth names none)
before each request. It adds 5 seconds for each `slow_down` answer, keeps
polling on `authorization_pending` and makes no request after `expires_in`.
The outcome:

| Outcome | Result |
|---|---|
| The person approved | The token response (`access_token`, `refresh_token`, …) |
| The person denied (`access_denied`) | `LumoAuthApprovalDeniedError` |
| `expired_token`, the deadline passed, or `cancel` was set | `LumoAuthApprovalTimeoutError` |
| Any other answer | The usual API error, such as `LumoAuthApiError` with `invalid_grant` |

A public client sends only `client_id`. A confidential client authenticates
as described in [Client authentication](#client-authentication-of-an-application);
with `private_key_jwt`, pass a `ClientAssertionSigner`, because each poll is
a new token request. `cancel=threading.Event()` stops the wait from another
thread. `dpop=` makes the token DPoP-bound. `sleep` and `clock` replace
`time.sleep` and `time.monotonic` in tests.

### Pushed authorization requests

With a pushed authorization request (RFC 9126), your server sends the
sign-in parameters to LumoAuth first. The browser then carries only the
client ID and a reference. This keeps the parameters away from the browser
and is required for an application with **Require PAR** and for FAPI 2.0.

```python
pushed = client.auth.push_authorization_request(
    {
        "redirect_uri": "https://app.example.com/callback",
        "scope": "openid profile",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
)   # uses the configured client_id and client_secret
url = client.auth.authorization_url(request_uri=pushed.request_uri)
# https://…/oauth/authorize?client_id=client_…&request_uri=urn:ietf:params:oauth:request_uri:…
```

The application authenticates as described in
[Client authentication](#client-authentication-of-an-application), and the
SDK sends `client_id` in the body too. `response_type` defaults to `code`.
A `request_uri` works once, for `expires_in` seconds (600). `dpop=` binds
the authorization code to a DPoP key. To push a signed request object,
see [Signed requests and responses](#signed-requests-and-responses-jar-and-jarm).
The [FastAPI integration](#fastapi-integration) does all of this with
`use_par=True`.

### Rich authorization requests (`authorization_details`)

A sign-in can ask for more than scopes (RFC 9396): a list of objects, each
with a `type` and the members of that type. LumoAuth accepts the types that
the organization defines and that the application may request, with the
common members `actions`, `locations`, `datatypes`, `identifier` and
`privileges`.

```python
details = [{"type": "payment_initiation", "actions": ["initiate"],
            "locations": ["https://bank.example.com/payments"], "identifier": "invoice-4711"}]
url = client.auth.authorization_url(client_id="client_…", redirect_uri=…, state=state,
                                    code_challenge=challenge, authorization_details=details)
```

`push_authorization_request()` (in `params` or as the argument),
`device_authorization()`, `backchannel_authorize()` and
`create_request_object()` take it the same way. A refused value comes back
as `invalid_authorization_details`: a `LumoAuthApiError` (400) from PAR and
the device call, and an error on the callback from the authorization
endpoint.

A token request can ask for a subset of the grant:
`exchange_code()`, `refresh_token()`, `poll_device_token()` and
`poll_backchannel_token()` take `authorization_details` too. `[]` asks for
none; without the argument the token carries the whole grant, and a refresh
keeps it. A wider set is refused with `invalid_authorization_details`.

```python
fresh = client.auth.refresh_token(tokens["refresh_token"], client_id="client_…", client_secret="…",
                                  authorization_details=[{"type": "payment_initiation", "actions": ["status"],
                                                          "identifier": "invoice-4711"}])
```
 The SDK sends it as one
compact JSON value, and inside a request object as a JSON array. It checks
only the shape: a non-empty list of objects, each with a non-empty `type`
(JSON text is accepted and checked). LumoAuth checks the types and their
members. What LumoAuth granted is in the token response
(`tokens["authorization_details"]`), in
`TokenIntrospection.authorization_details` and in
`AccessTokenClaims.authorization_details`; members that the SDK does not know
are kept. In the FastAPI router, pass `authorization_details=` as a list, or
as a function `(request) -> list | None` that chooses the details for each
sign-in. A query parameter of `/auth/login` never sets them.

### Sign-in approved on the user's phone (CIBA)

A call centre or a back office can ask a known user to approve a sign-in on
their own device: OpenID CIBA in poll mode. LumoAuth reaches the user by
push, or by an e-mail that links to the organization's sign-in requests
page. The application must be confidential and have CIBA turned on.

```python
started = client.auth.backchannel_authorize(
    login_hint="ada@acme.com",              # or id_token_hint=, or login_hint_token=
    scope="openid profile",
    binding_message="Code 4821",            # shown to the user; show it on your screen too
)
tokens = client.auth.poll_backchannel_token(started)
```

Name the user with exactly one hint. `requested_expiry` asks for another
lifetime in seconds, and `acr_values` for a stronger sign-in. Polling uses
the grant `urn:openid:params:grant-type:ciba` and the rules and errors of
[device sign-in](#device-sign-in): `access_denied` raises
`LumoAuthApprovalDeniedError`, `expired_token` and the deadline raise
`LumoAuthApprovalTimeoutError`. LumoAuth gives an unknown user an answer of
the same shape, which then expires, so the answer does not show whether the
user exists.

### Register a client (dynamic registration)

MCP clients and agents can register an OAuth client themselves (RFC 7591),
and read it back with the registration access token (RFC 7592):

```python
reg = client.auth.register_client(
    {
        "client_name": "Acme MCP client",
        "application_type": "native",                 # loopback or custom-scheme redirect URIs
        "redirect_uris": ["http://127.0.0.1:33418/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "none",
    },
    initial_access_token=os.environ.get("LUMOAUTH_INITIAL_ACCESS_TOKEN"),
)
save_secret(reg.client_id, reg.client_secret, reg.registration_access_token)  # shown once
config = client.auth.get_client_configuration(reg)     # or (client_id, registration_access_token)
```

The request sends `initial_access_token` as a bearer token when you give one.
Otherwise it sends the client's API key, which needs the scope
`admin:clients:register`. Without either, registration works only when the
organization allows open registration. `ClientRegistration` leaves
`client_secret` and `registration_access_token` out of its `repr`, so a
printed or logged result shows neither. LumoAuth rejects unsupported
metadata with `invalid_client_metadata` (a `LumoAuthApiError`); a web client
needs https redirect URIs.

### Signed requests and responses (JAR and JARM)

High-assurance and FAPI 2.0 "Advanced" applications sign the authorization
request with their own key (JAR, RFC 9101) and ask LumoAuth to sign the
response (JARM). Register the application's public key set first, for
example `ClientAssertionSigner.jwks()`. Needs `cryptography`
(`pip install "lumoauth[verify]"`).

```python
from lumoauth import ClientAssertionSigner, DpopProofSigner, LumoAuth

key = ClientAssertionSigner.from_pem(open("app-key.pem").read(), key_id="app-key-1", alg="PS256")
client = LumoAuth(org_id="acme-corp", client_id="client_…")
dpop = DpopProofSigner()

request = client.auth.create_request_object(
    {
        "redirect_uri": "https://app.example.com/callback",
        "scope": "openid profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "response_mode": "query.jwt",          # ask for a signed response
    },
    key=key,
)
pushed = client.auth.push_authorization_request({"request": request}, client_assertion=key, dpop=dpop)
redirect(client.auth.authorization_url(request_uri=pushed.request_uri))

# In the callback: the only parameter is `response`.
answer = client.auth.verify_authorization_response(query["response"], expected_state=state)
if answer.error:
    raise RuntimeError(answer.error_description or answer.error)
tokens = client.auth.exchange_code(
    answer.code, "https://app.example.com/callback",
    client_id="client_…", client_assertion=key, code_verifier=verifier, dpop=dpop,
)
```

`create_request_object()` signs a JWT with the header
`typ: oauth-authz-req+jwt`, `alg` and `kid`. Its claims are the parameters,
plus `client_id`, `iss` (the client ID), `aud` (the issuer), `iat`, `nbf`,
`exp` (5 minutes by default, `lifetime` at most 600 seconds) and a random
`jti`. `key` is a `ClientAssertionSigner` (its `alg` and `key_id` are then
the defaults), a `cryptography` private key or a PEM text. LumoAuth accepts
RS256 to RS512, PS256 to PS512 and ES256 to ES512 (PS256 is the FAPI choice
for RSA); the SDK rejects EdDSA, HMAC and `none`.

`verify_authorization_response()` checks the signature against the
organization's keys (read through its discovery document and cached), `alg`,
`iss`, `aud` (your client ID), `exp` and `state`. It returns
`AuthorizationResponse` with `code`, `state`, `iss`, `error` and
`error_description`; an error answer of LumoAuth comes back in `error`. A
rejected response raises `LumoAuthTokenError` with one of these codes:
`RESPONSE_MALFORMED`, `RESPONSE_BAD_ALG`, `RESPONSE_BAD_SIGNATURE`,
`RESPONSE_WRONG_ISSUER`, `RESPONSE_WRONG_AUDIENCE`, `RESPONSE_EXPIRED`,
`RESPONSE_STATE_MISMATCH`, `TOKEN_UNKNOWN_KEY` or `TOKEN_KEYS_UNAVAILABLE`.
Outside a client, use `lumoauth.jarm.AuthorizationResponseVerifier` or
`verify_authorization_response(response, client_id=…, issuer=…)`.

A FAPI 2.0 application authenticates with its key, not a secret, and its
tokens are DPoP-bound. `exchange_code()` and `refresh_token()` therefore take
`client_assertion` and `client_attestation` too.

### Verify an ID token

The ID token says who signed in to your application. Send a random `nonce` with
the sign-in, keep it in the session, and verify the token before you read it:

```python
url = client.auth.authorization_url(redirect_uri=redirect_uri, state=state,
                                    extra={"nonce": nonce})
...
who = client.auth.verify_id_token(tokens["id_token"], nonce=session["nonce"])
who.sub, who.claims.get("email")
```

`verify_id_token()` checks the signature against the organization's keys (read
through its discovery document and cached), `alg` (RS*, PS* and ES* only), `typ`,
`iss`, `aud` (your client ID), `azp`, `exp`, `iat` and `sub` with 60 seconds of
leeway, and the `nonce` when you pass it. An access token or a logout token is
refused. It returns `IdTokenClaims` (`sub`, `iss`, `aud`, `exp`, `iat`, `nonce`,
`azp`, `auth_time`, `acr`, `amr`, `sid`, and every claim in `claims`). A refused
token raises `LumoAuthTokenError` with one of these codes: `ID_TOKEN_MALFORMED`,
`ID_TOKEN_WRONG_TYPE`, `ID_TOKEN_BAD_ALG`, `ID_TOKEN_BAD_SIGNATURE`,
`ID_TOKEN_WRONG_ISSUER`, `ID_TOKEN_WRONG_AUDIENCE`, `ID_TOKEN_WRONG_AZP`,
`ID_TOKEN_MISSING_CLAIM`, `ID_TOKEN_EXPIRED`, `ID_TOKEN_NOT_YET_VALID`,
`ID_TOKEN_NONCE_MISMATCH`, `TOKEN_UNKNOWN_KEY` or `TOKEN_KEYS_UNAVAILABLE` (the
keys cannot be read now: try again later, the token is not refused).
Outside a client, use `lumoauth.IdTokenVerifier` or
`lumoauth.verify_id_token(token, client_id=…, issuer=…)`. Needs `cryptography`
(`pip install "lumoauth[verify]"`).

### Client attestation

With attestation-based client authentication (`attest_jwt_client_auth`),
every installed copy of an app, or every agent instance, has its own key
pair instead of a shared secret. Your attester signs a Client Attestation
JWT for the instance and its public key (`cnf.jwk`). For each request, the
instance proves that it holds the key with a new proof of possession. The
application needs **Attestation-based client auth** turned on, with the
attester's issuer and key set. Needs `cryptography`.

```python
from lumoauth import ClientAttestation

attestation = ClientAttestation(attestation_jwt, instance_key)   # from your attester; instance_key stays on the device
tokens = client.auth.client_credentials(attestation.client_id, client_attestation=attestation,
                                        scopes=["reports:send"])
info = client.auth.introspect(token, client_attestation=attestation)
```

A `ClientAttestation` signs a new proof for each request:

- header `typ: oauth-client-attestation-pop+jwt` and `alg`, signed with the
  instance key (RS256 to RS512, PS256 to PS512, ES256 to ES512; LumoAuth
  accepts no EdDSA proof);
- `iss` = the client ID (the attestation's `sub`), `aud` = the issuer as the
  only value, `iat`, `exp` (60 seconds by default, `lifetime` at most 600),
  a random `jti`, and `challenge` when you pass one.

It checks the attestation first: `typ`, `sub`, and that `cnf.jwk` is the
public key of `instance_key`. The SDK sends the attestation as it is and
never signs one: that is the attester's job. Every call that authenticates
an application takes `client_attestation=`: `client_credentials`,
`token_exchange`, `exchange_code`, `refresh_token`, `introspect`,
`push_authorization_request` and the device and CIBA calls. The SDK sends
`client_id` in the body too, as LumoAuth needs it.
`client.auth.client_attestation_headers(attestation, instance_key, challenge=…)`
returns the two headers for one request of your own; a proof works once.

### FastAPI integration

> Requires `pip install "lumoauth[fastapi]"`.

`lumo_auth_router()` adds three routes under the prefix that you choose:
`/login`, `/callback` and `/logout`. Together they run the OAuth 2.0
authorization-code flow with PKCE.

```python
import os
from fastapi import Depends, FastAPI
from starlette.middleware.sessions import SessionMiddleware
from lumoauth.fastapi import User, get_current_user, lumo_auth_router, require_auth

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=os.environ["LUMOAUTH_SECRET"])
app.include_router(
    lumo_auth_router(
        base_url="https://app.lumoauth.dev",
        organization="acme-corp",
        client_id=os.environ["LUMOAUTH_CLIENT_ID"],
        client_secret=os.environ["LUMOAUTH_CLIENT_SECRET"],
        callback_path="/auth/callback",
    ),
    prefix="/auth",
)

@app.get("/api/me")
def me(user: User = Depends(require_auth())):
    return user.model_dump()

@app.get("/")
def home(user: User | None = Depends(get_current_user)):
    return {"signed_in": user is not None}
```

How it works:

1. `/auth/login` creates a PKCE verifier and a `state` value and stores them
   in the session. Then it redirects the browser to LumoAuth.
2. LumoAuth redirects back to `callback_path`. The route checks `state`,
   exchanges the code, fetches the user's profile from `/userinfo`, and stores
   the tokens and the profile in the session.
3. `/auth/logout` deletes the LumoAuth data from the session and revokes the
   refresh token. Then it sends the browser to LumoAuth's end-session
   endpoint with the ID token as `id_token_hint`. LumoAuth ends the user's
   session there and redirects to `post_logout_redirect`. The route accepts
   GET and POST, with the rule against cross-site sign-out below.

The app **must** add `SessionMiddleware`. The router keeps its state in the
session under the key `__lumoauth`, never in URLs. Without the middleware,
`/auth/login` answers with HTTP 500 and the error `session_middleware_missing`.

**Sign-out.** LumoAuth redirects back only to a registered address. Add the
absolute form of `post_logout_redirect` to the application's
**Post-logout redirect URIs** (in the portal: **Applications**, your
application, **Configuration**, **Logout**). A relative value such as the
default `/` is made absolute with the address of the request, so with the app
on `http://localhost:8000` you register `http://localhost:8000/`. When the
address is not registered, the user stays on LumoAuth's signed-out page. Keep
`openid` in `scope`: without an ID token LumoAuth asks the user to confirm the
sign-out. To sign the user out of your app only and leave the LumoAuth session
open, pass `end_session_on_logout=False`. The next sign-in then completes
without the sign-in page. The refresh token is revoked in both cases.

For your own sign-out route, `client.auth.end_session_url(id_token_hint=…,
post_logout_redirect_uri=…, state=…)` builds the same address.

**Sign-out from another site.** Another site could link to `/auth/logout`
and sign the user out of your app and of LumoAuth (logout CSRF). The route
therefore follows this rule:

| Request | Result |
|---|---|
| GET with `Sec-Fetch-Site: same-origin` or `none` (a link in your app, a typed address) | Signs out at once |
| Any other GET (from another site, or a browser that sends no `Sec-Fetch-Site`) | A small page with one sentence and a **Sign out** button that POSTs to the route; nothing changes until the user presses it. The page sends `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff` |
| POST whose `Origin` is your app (or, without `Origin` or with `Origin: null`, with `Sec-Fetch-Site: same-origin`) | Signs out |
| Any other POST | `403`, nothing changes |

A sign-out form on a page of your app works as before. Behind a proxy that
ends TLS, run uvicorn with `--proxy-headers` (and `--forwarded-allow-ips`),
so that the app sees its public origin. `logout_allowed_origins=
["https://portal.acme.com"]` accepts a POST from another trusted origin too
(default: none). The ID token stays the `id_token_hint` of every sign-out.
If you add a `Content-Security-Policy` to your pages yourself, leave
`form-action` out of the one on this route: browsers check it on every
redirect after the form's POST, and the redirect to LumoAuth's end-session
endpoint would be blocked.

**Call an API with the user's access token.** Create the configuration
yourself, so that the router and the `access_token` dependency share it:

```python
from lumoauth.fastapi import LumoAuthFastAPI

lumo = LumoAuthFastAPI(
    base_url="https://app.lumoauth.dev",
    organization="acme-corp",
    client_id=os.environ["LUMOAUTH_CLIENT_ID"],
    client_secret=os.environ["LUMOAUTH_CLIENT_SECRET"],
)
app.include_router(lumo.router(), prefix="/auth")

@app.get("/api/documents")
def documents(token: str = Depends(lumo.access_token)):
    ...  # send "Authorization: Bearer {token}" to your API
```

`lumo.access_token` returns the access token of the session. When the token
expires in less than 60 seconds, the dependency first gets a new one with the
refresh token and stores it in the session. It answers 401 when nobody is
signed in, and when the token has expired and cannot be refreshed. The
LumoAuth data of the session is then deleted, so the user signs in again. The
router never refreshes a token by itself: `get_current_user` and
`require_auth` read only the session.

**When LumoAuth gives no result.** The routes and the dependency ask LumoAuth
in four places: the pushed authorization request, the token request and the
userinfo request of the callback, and the refresh. A failure there is not the
fault of the person in the browser, so the answer never holds LumoAuth's
status, error code or message. The reason is in the `lumoauth.fastapi` log at
level `WARNING`.

| What happened at LumoAuth | The answer to the caller |
|---|---|
| No connection, a timeout, a status 5xx or 429 | `503` `temporarily_unavailable`, with LumoAuth's `Retry-After` when it is a whole number of seconds. A session stays. |
| LumoAuth refused the application's client credential or request (a status 4xx), or its answer could not be read | `502` `server_error`. After a refused refresh the LumoAuth data of the session is deleted. |
| The code of the callback was refused (`invalid_grant`) | `400` `invalid_grant`: the person starts the sign-in again |
| The refresh token was refused (`invalid_grant`) | `401` `token_expired`, and the LumoAuth data of the session is deleted |

Each of these answers carries `Cache-Control: no-store`, and no handler of
yours runs. A `LumoAuthConfigError`, such as a missing package, is raised as
it is, and FastAPI answers it with `500`.

**What the session holds.** After sign-in the session holds the profile from
`/userinfo` and these token values: the access token and its expiry time, the
refresh token, the granted scopes, and the ID token for the sign-out (not kept
with `end_session_on_logout=False`). Know these limits of Starlette's
`SessionMiddleware`:

- It keeps the session in a cookie that is signed but not encrypted. Anybody
  who gets the cookie can read the tokens. Pass `https_only=True` outside
  local development, so that the browser sends the cookie over HTTPS only.
- A browser keeps no cookie larger than 4096 bytes and gives no error. With
  the default scopes the cookie is about 3.2 KB. More scopes and more claims
  make the tokens larger. When the cookie passes the limit, the router logs a
  warning on the `lumoauth.fastapi` logger, and the sign-in does not stick.
  Then request fewer scopes, or use a session middleware that keeps the data
  on the server.
- LumoAuth replaces the refresh token at each refresh, and a used refresh
  token is refused. A second use also revokes every token of that sign-in. The
  dependency makes one refresh per refresh token in each process, and requests
  that arrive with the old cookie shortly after get the same new token. When
  the app runs in several processes, two requests at the moment of a refresh
  can reach two processes. Use a session middleware that keeps the data on the
  server for such an app.

For an organization on its own domain, pass `custom_domain="auth.acme.com"`
in place of `base_url` and `organization`.

`callback_path` must match a redirect URI that is registered on the OAuth
client. Add `?return_to=/dashboard` to the login URL to choose the page that
opens after sign-in. The router accepts only paths on the same site. For
anything else it uses `post_login_redirect`.

**Sign-in parameters for one sign-in.** The login route passes these query
parameters on to LumoAuth, and no others:

| Parameter | Use |
|---|---|
| `acr_values` | Ask for a stronger sign-in, such as `urn:lumoauth:acr:mfa` (step-up) |
| `max_age` | Ask for a sign-in that is at most this many seconds old; `0` asks for a new one |
| `resource` | The absolute https URL of the API that the access token is for (RFC 8707) |
| `login_hint` | The address to fill in on the sign-in page |
| `prompt` | `login`, `consent`, `select_account` or `none` |

For example, when your API answers 401 with `insufficient_user_authentication`
and asks for multi-factor sign-in, redirect to the login route with those
values:

```python
from urllib.parse import urlencode
from fastapi.responses import RedirectResponse

@app.get("/payouts/step-up")
def step_up():
    query = urlencode({"acr_values": "urn:lumoauth:acr:mfa", "max_age": 300,
                       "resource": "https://api.example.com", "return_to": "/payouts"})
    return RedirectResponse(f"/auth/login?{query}")
```

The new tokens replace the old ones in the session. A malformed value is
answered with 400 `invalid_request`. These parameters can only ask for a
stricter sign-in or give a hint; LumoAuth checks `resource` against the
application.

**Pushed authorization requests.** With `use_par=True` the login route first
sends the sign-in parameters to LumoAuth with the client's credentials
(RFC 9126). The browser then gets an address with only `client_id` and
`request_uri`. Turn it on for an application with **Require PAR** or a FAPI
2.0 profile; LumoAuth rejects such an application's sign-in without it.

```python
app.include_router(
    lumo_auth_router(base_url=..., organization=..., client_id=..., client_secret=..., use_par=True),
    prefix="/auth",
)
```

When LumoAuth rejects the pushed request, the login route answers `502`
`server_error`, and the log names LumoAuth's error. When LumoAuth cannot
answer, the route answers `503` `temporarily_unavailable`. A public client (no
`client_secret`) pushes with its `client_id` alone.

**Signed authorization responses.** With `response_mode="query.jwt"` (or
`"jwt"`) the login route asks LumoAuth to sign the response (JARM). The
callback then accepts only the `response` parameter. It verifies the
signature, `iss`, `aud` (the client ID), `exp` and the `state` of this
sign-in before it uses the code, and rejects a plain `code` with `400`. A
rejected response is answered with `400` `invalid_response`. When the keys of
LumoAuth cannot be read, the answer is `503`. The callback route takes GET
requests, so `form_post.jwt` and `fragment.jwt` are rejected when you create
the router. Install `lumoauth[fastapi,verify]`.

**FAPI 2.0.** The router runs a FAPI 2.0 "Advanced" sign-in when you give it
the application's key and a DPoP key:

```python
from lumoauth import ClientAssertionSigner
from lumoauth.dpop import DpopKey
from lumoauth.fastapi import LumoAuthFastAPI, SessionApiClient

key = ClientAssertionSigner.from_pem(open("app-key.pem").read(), key_id="app-key-1", alg="PS256")
lumo = LumoAuthFastAPI(
    base_url=..., organization=..., client_id=...,
    client_assertion=key,            # private_key_jwt: a new assertion for every request
    request_object_key=key,          # the sign-in parameters as a signed request object (JAR)
    use_par=True,                    # ... sent by a pushed authorization request
    response_mode="query.jwt",       # a signed response (JARM), verified by the callback
    dpop=DpopKey.from_pem(open("dpop-key.pem").read()),
)
app.include_router(lumo.router(), prefix="/auth")

@app.get("/orders")
def orders(api: SessionApiClient = Depends(lumo.api_client)):
    return api.request("GET", "https://api.example.com/orders",
                       allowed_origins=["https://api.example.com"]).json()
```

- `client_assertion` (a `ClientAssertionSigner`, or a function that returns
  a new assertion) authenticates PAR, the code exchange, the refresh and the
  revocation at sign-out. `client_attestation` (a `ClientAttestation`) is the
  other choice.
- `request_object_key` signs the parameters (a `ClientAssertionSigner`, a
  `cryptography` key or a PEM text); only the request object is pushed.
- `dpop` (`True`, a `DpopKey` or a `DpopProofSigner`) adds a DPoP proof to
  PAR, the code exchange, the refresh and userinfo, so the tokens are
  DPoP-bound. With several worker processes, load the same key in each one:
  a token is bound to one key.
- `Depends(lumo.api_client)` gives a `SessionApiClient` for your API calls
  with the user's token. It refreshes the token like `access_token`, signs a
  new DPoP proof for each request (`ath`, the latest nonce of that origin)
  and retries a `use_dpop_nonce` answer once. `api.headers(method, url)`
  builds the headers for your own HTTP client. Without `dpop` it sends
  `Bearer`.
- Every request that LumoAuth answers with `use_dpop_nonce` is sent again
  with a new assertion or attestation proof.
- When you create the router, it rejects a `client_secret` next to a key, a
  single signed assertion or a ready header pair (each works once), and a
  `request_object_key` without `use_par`.
- The ID token stays in the session across a refresh (when the refresh
  answer has none), so the sign-out still sends `id_token_hint`.

| Name | Purpose |
|---|---|
| `lumo_auth_router(...)` | Builds the router. See the [API reference](#lumoauthfastapi) for every argument. |
| `get_current_user` | Dependency that returns the signed-in `User`, or `None`. |
| `require_auth(scopes=None)` | Dependency that answers 401 when nobody is signed in, and 403 when the granted scopes lack one of `scopes`. |
| `User` | Pydantic model of the `/userinfo` claims: `sub`, `email`, `email_verified`, `name`, `given_name`, `family_name`, `picture`. Extra claims are kept. |
| `LumoAuthFastAPI` | The configuration. `lumo.router()` builds the router from it, and `Depends(lumo.access_token)` gives a route the user's access token, refreshed when it expires. |

The router requests `openid profile email` by default. Pass the `scope`
argument to request more, for example
`scope="openid profile email authz:read"` when the app lists the user's
permissions or reads roles from `agents.me()`.

### Agents

An agent is a program, such as a program that runs tools for an LLM, that has its own identity
in LumoAuth. `LumoAuthAgent` signs the agent in with the OAuth 2.0
client-credentials grant and refreshes its token before the token expires.

#### Sign in

```python
from lumoauth import LumoAuthAgent

agent = LumoAuthAgent(client_id="agt_…", client_secret="…", org_id="acme-corp")
agent.authenticate()        # raises when LumoAuth refuses the credentials

print(agent.access_token)   # the current bearer token
print(agent.token_scopes)   # the scopes that LumoAuth granted
```

- `authenticate(scopes=None)` returns `True`, and it raises when the sign-in
  fails: `LumoAuthAuthenticationError` for wrong credentials, another
  `LumoAuthApiError` for any other answer, and `LumoAuthNetworkError` when
  LumoAuth cannot be reached. It never returns `False`. Without `scopes`,
  LumoAuth grants the agent's registered defaults.
- You do not have to call `authenticate()`. Every method that needs a token
  signs the agent in first, and it raises the same errors. No request of the
  agent goes out without a token.
- `LumoAuthAgent(dpop=True)`, or `dpop=DpopKey.from_pem(...)`, binds the
  token to a key that the agent holds. See
  [DPoP-bound tokens](#dpop-bound-tokens).
- An agent of the API key identity type passes its key:
  `LumoAuthAgent(api_key="agk_…")`, or `LUMOAUTH_AGENT_API_KEY`. The key is
  the credential of every request to LumoAuth, so the agent makes no token
  request and uses no DPoP. An agent has one method: a secret, a private key
  or an API key. `authenticate()` returns `True` without a request. Such an
  agent has no access token: `agent.access_token` is `None`, and no call of
  the SDK returns the key. `api_request()` of such an agent raises for a URL outside
  LumoAuth, because the key does not expire as an access token does. The calls
  that exchange the agent's access token raise `LumoAuthConfigError` for such
  an agent: `get_mcp_credential()`, `request_workload_grant()`,
  `request_transaction_token()` and the delegation calls. They need an agent
  that signs in with a client secret, a private key or an enrollment. The key
  is never part of an error, a log line or `repr(agent)`.
- Every other method calls `ensure_authenticated()` first. That method signs
  in again when the token is missing or within 60 seconds of expiry. It
  returns `True` or raises.

#### Start without a secret: enroll by code

An agent can get its identity with no secret in an environment file. The
machine creates a key pair, a signed-in person approves a code in the portal,
and the private key never leaves the machine.

```python
from lumoauth import LumoAuthAgent

agent = LumoAuthAgent.enroll(["invoices:read", "invoices:send"])   # reads LUMOAUTH_URL and LUMOAUTH_ORG_ID
if agent.is_allowed("invoices:read"):
    ...
```

The first run writes three lines to standard error and waits:

```text
Open this link to approve the agent: https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK
Code: BCDF-GHJK
Key fingerprint: 0wrS-NmDS-VqtN-9lFD. Approve only when the page shows the same fingerprint.
```

A person opens the link, compares the fingerprint, reviews the capabilities
and approves. `enroll()` then stores the enrollment and returns a ready agent.
Every later run finds the stored enrollment, makes no request for it and
shows nothing. `LumoAuthAgent()` without a credential loads it too.

- **What is stored.** Two files in
  `<home>/agents/<deployment>/<organization>/`: `default.key.pem` (the private
  key) and `default.json` (public values such as the agent ID and the issuer).
  `<home>` is `LUMOAUTH_HOME`, else `.lumoauth` in your home directory. On
  Linux and macOS the directories have mode 0700 and the files mode 0600, from
  the moment they are created. On Windows the files are in your profile
  directory, and the SDK sets no access list of its own. The SDK uses no
  key store of the operating system.
- **How the agent signs in.** With a client assertion that it signs with the
  stored key, and with a DPoP proof on every request. LumoAuth issues only
  DPoP-bound tokens to an enrolled agent. Install the key support with
  `pip install "lumoauth[dpop]"`.
- **Several agents on one machine.** `profile="billing"`, or
  `LUMOAUTH_AGENT_PROFILE`, names the enrollment. The default is `default`.
- **Your own interface.** `on_code=` receives an `EnrollmentCode`
  (`user_code`, `verification_uri`, `verification_uri_complete`,
  `key_fingerprint`, `expires_in`) in place of the three lines. Always show
  the fingerprint.
- **Capabilities.** An entry is a scope such as `"invoices:read"`, or an
  object with `scope`, `risk`, `label` and `checked`. The approver sees the
  list and can change it. `delegation=True` asks that the agent may act on
  behalf of the approver.
- **Enroll again.** `enroll()` never overwrites a stored enrollment. Pass
  `replace=True`, or delete the two files.

`enroll()` raises `LumoAuthApprovalDeniedError` when the person refuses, and
`LumoAuthApprovalTimeoutError` when the code expires first. It stores nothing
in both cases. Run the first call in a terminal: it waits for a person. An
agent that has no credential and no stored enrollment does not start an
enrollment by itself. Its first call that needs a token raises
`LumoAuthConfigError`, and the message names the values that were looked for.

`LumoAuthAgent()` refuses a stored enrollment that it cannot trust, with
`LumoAuthConfigError`: a key file that other users can read (the message says
`chmod 600`), a key file of another user, a file that it cannot read, or a
configured client ID that is not the enrolled agent. It never changes to
another credential silently. A client secret or a private key that you pass,
or set in the environment, still wins over a stored enrollment in
`LumoAuthAgent()`. `enroll()` always returns the enrolled agent.

A tool that shows the code in its own interface can make the two requests
itself:

```python
from lumoauth import ClientAssertionSigner, EnrollmentPending, LumoAuth

client = LumoAuth(org_id="acme-corp")
key = ClientAssertionSigner.generate("ES256")
start = client.agents.start_enrollment(["invoices:read"], key=key)
show(start.shown)                                           # never show or log start.enrollment_code
answer = client.agents.poll_enrollment(start.enrollment_code)   # no faster than start.interval seconds
if not isinstance(answer, EnrollmentPending):
    ...  # EnrollmentResult: LumoAuth delivers it once, so store it now
```

#### Capabilities, budget and identity

A **capability** is something that an administrator allowed the agent to do,
such as `web:search`. A **budget** limits the agent's calls, model tokens
and cost per hour, day and month. LumoAuth does not see your model calls, so
token and cost limits count only the usage that you report, with
`report_usage()` or with
[usage tracking](#track-the-usage-of-model-calls).

```python
info = agent.get_agent_info()      # sub, name, agent_id, capabilities, budget_policy, …

if agent.has_capability("web:search"):
    ...

resp = llm.chat(messages)
agent.report_usage(tokens=resp.usage.total_tokens, cost_usd=0.0042)

if agent.is_budget_exhausted():    # any limit reached: the next Ask, token or JIT request gets 429
    raise SystemExit("Budget spent")

me = agent.get_identity()          # GET /agents/me
print(me["identity"]["id"], me["capabilities"], me["workspace"])
```

`get_agent_info()` reads the userinfo endpoint and keeps the result in the
agent object. `has_capability()`, `get_budget_status()` and
`is_budget_exhausted()` read that copy and make no request, so they do not
see a capability that was removed after the reading. Call `get_agent_info()`
for a new reading. They are a check in your own program, not a decision of
LumoAuth: `ask()` is a new request each time, and LumoAuth decides it with
the capabilities and the budget that the agent has at that moment.
`is_budget_exhausted()` returns `False` when the agent has no budget policy
or when LumoAuth reports that the budget is not spent. It raises when the
agent info cannot be read, and `LumoAuthValidationError` when the budget has a
shape that the SDK cannot read. Neither case is read as "not spent".

`has_capability()` matches names the way the server does. Write a capability
as `<resource>:<action>`, such as `invoices:read`. LumoAuth refuses the dot
form (`invoices.read`) when you register a capability or request a scope.
The match compares ASCII letters in lower case and reads a `.` as `:` only
when it compares, so a dotted permission slug such as `invoices.read` matches
the held `invoices:read`. A `-` is part of a name, so `invoices-read` is a
different capability. A held wildcard such as `invoices:*` covers
`invoices:read`, but not `invoices` itself. The same
rules are available as `normalize_capability()`, `capability_covers()` and
`any_capability_covers()`, and `AccessTokenClaims.has_capability()` uses them
for a verified token. The check reads only the agent's registered list.
`ask()` also applies your policies and the token's scope.

#### Ask before you act

The Ask API answers the question "may I do this?" for one action. Call it
before an LLM runs a tool. LumoAuth records the decision in the audit log
either way.

```python
result = agent.ask("document:read", context={"id": "doc_99"})
# {"allowed": True, "action": "document:read", "reason": …, "decided_by": …, "audit_id": …, "context": {…}}

def dispatch_tool(tool_name: str, args: dict):
    if not agent.is_allowed(tool_name, context=args):
        return {"error": f"The agent may not run {tool_name}"}
    ...  # run the tool
```

`is_allowed()` returns `True` only when the `allowed` member of the answer is
the JSON boolean `true`. A missing member, or a value of another type such as
`"true"` or `1`, gives `False`. A failed call raises (`LumoAuthApiError`,
`LumoAuthNetworkError`), so an error is never read as permission. The same
rule holds for `client.agents.is_allowed()`, `client.permissions.check()`,
`check_any()`, `check_all()`, `client.zanzibar.check()` and
`client.abac.is_allowed()`.

As with ABAC, the keys `ip`, `userAgent`, `requestMethod` and `requestPath`
in the context describe the real request. Values that you send under those
names are moved under `pep`.

#### Trace context

Every request that the SDK sends to LumoAuth carries a W3C `traceparent`
header. LumoAuth's audit entries for the request then carry the trace ID of
the work that caused it. You write no code for this. The value comes from the
first of these sources that gives a valid value:

1. The `traceparent` argument of the call. `ask()`, `is_allowed()`,
   `client.agents.ask()` and `client.mcp.authorize_tool()` have one.
2. The function that you set on the client: `traceparent_provider=`. The SDK
   calls it for each request.
3. The current span of the OpenTelemetry API, when your application has
   `opentelemetry-api` installed and a span is active. The SDK reads the API
   only and does not depend on an OpenTelemetry package.
4. A new trace that the SDK starts, with the flags `00`.

All requests of one call carry one trace ID: the create call and the status
calls of `require_approval()`, the requests of `LumoAuthAgent.enroll()`, and
every request of one `JITContext`. An invalid value is never sent. A
`traceparent` header that you set on a request yourself is kept.

```python
from lumoauth import LumoAuthAgent, new_traceparent, trace_id_of

traceparent = new_traceparent()                  # one trace for several SDK calls
agent = LumoAuthAgent(traceparent_provider=lambda: traceparent)
print("trace id:", trace_id_of(traceparent))

agent.ask("document:read", traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")   # for one call
```

`LumoAuth`, `LumoAuthAgent` and `AAuthClient` take `traceparent_provider=`.
`JITContext`, `DelegationChain` and `require_approval()` follow their agent.
`is_valid_traceparent(value)` tells whether the SDK would send a value.

#### Track the usage of model calls

`track_usage()` adds up the token counts of your model calls and reports the
total to LumoAuth with later calls. Usage tracking is off by default: until
you switch it on, `track_usage()` keeps no total and makes no request.

```python
agent = LumoAuthAgent(report_usage_automatically=True)   # or LUMOAUTH_REPORT_USAGE=1

answer = llm.chat(messages)
agent.track_usage(answer, cost_usd=0.0042)   # or a token count: agent.track_usage(1234)

agent.flush_usage()                          # before the process ends
```

- `track_usage(usage, cost_usd=0.0)` takes a token count, or the answer of a
  model call. `tokens_from_usage(answer)` reads the count from the usage
  members of the common answer shapes (`usage.total_tokens`,
  `usage.input_tokens` + `usage.output_tokens`, `usage.prompt_tokens` +
  `usage.completion_tokens`, `usageMetadata.totalTokenCount`,
  `usage_metadata`). An answer of another shape counts as 0 tokens.
- The SDK reports only whole numbers of tokens and the cost. It never reads or
  sends the text of a prompt or of an answer.
- The total is reported when 60 seconds have passed since the first usage that
  is still pending, when the pending tokens reach 100000, and when you call
  `flush_usage()`. The 60 seconds are checked on a `track_usage()` call. The
  SDK starts no timer and no thread.
- A failed report never raises from `track_usage()`. The total is kept and
  sent with the next report, and the SDK waits 60 seconds before the next
  automatic attempt. `flush_usage()` always makes the request and raises when
  it fails.
- A negative count or cost raises `LumoAuthValidationError`, also with usage
  tracking off.
- `LUMOAUTH_REPORT_USAGE` switches tracking on only with the value `1` or
  `true`. The constructor option has priority over the environment.

The explicit `report_usage()` call works with or without usage tracking.

#### Report tool calls

A **receipt** tells LumoAuth which tool an agent called, how the call was
decided and how it ended. LumoAuth writes one audit entry for each receipt and
marks the entry as reported by the agent. The SDK sends receipts only when you
call `report_tool_calls()`.

```python
from lumoauth import ToolCallReceipt

recorded = agent.report_tool_calls([
    ToolCallReceipt.for_call("github__create_issue", "approved", arguments=args,
                             server_id="github", outcome="succeeded", duration_ms=840),
    ToolCallReceipt(tool="shell__exec", decision="blocked"),
])
```

- A receipt never holds the arguments or the result of a call. `for_call()`
  stores only the SHA-256 digest of the arguments, and `ToolCallReceipt` has no
  member for a result or an error message.
- `arguments_sha256(arguments)` computes that digest on your machine. Every
  LumoAuth SDK gives the same digest for the same arguments, so you can match
  two calls in the audit log without storing what they carried.
- The fields are `tool`, `decision`, `server_id`, `outcome`, `duration_ms`,
  `arguments_sha256`, `audit_id`, `occurred_at`, `error_code`, `action_id`,
  `task_id` and `traceparent`. A decision is
  `allowed`, `approved`, `denied`, `refused`, `expired` or `blocked`. An outcome
  is `succeeded`, `failed` or `not_run`.
- After a decision of `denied`, `refused`, `expired` or `blocked` the call did
  not run, so the SDK sends the outcome `not_run`. The outcome `succeeded` or
  `failed` with such a decision raises `LumoAuthValidationError`.
- `audit_id` is the `audit_id` of the `ask()` answer for the call: 16
  lower-case hex characters. `occurred_at` defaults to the time at which you
  created the receipt.
- `action_id` is the `action_id` of the LumoAuth decision that the call ran
  under (`act_` and 24 lower-case hex characters). `task_id` is the task that
  the call belongs to. `traceparent` is the W3C `traceparent` of this one
  call, for a report that you send later or in a batch.
- `error_code` is a short code of letters, digits, `_`, `.`, `:` and `-`, such
  as `E_TIMEOUT`. Never put an error message in it. The SDK checks these
  formats before any request, and its error does not repeat the value.
- A receipt can also be a mapping with the same members. A mapping may hold
  `arguments`: the SDK then sends their digest and not the arguments. A member
  with another name raises `LumoAuthValidationError`.
- The SDK checks every receipt before the first request. It sends a list of
  more than 50 receipts in requests of 50, in order, and returns the number
  that LumoAuth recorded. It does not repeat a failed request and keeps no
  queue.

#### Ask a user for authorization

An agent can ask a named user for authorization while the user is somewhere
else. The user approves on another device, and for some requests a reviewer
approves too. The agent then gets a short-lived JIT token for exactly what was
approved.

```python
grant = agent.require_user_authorization(
    {"type": "email_access", "actions": ["send"], "identifier": "board@acme.com"},
    login_hint="ada@acme.com",
    binding_message="Send Q3 report to board list",
)
send_report(token=grant.access_token)   # runs only after the approval
```

`require_user_authorization()` returns only after an approval, with a
`UserAuthorization`: `access_token`, `token_type`, `expires_in`,
`authorization_details` (the approved list), `jit_request_id` and `task_id`.
Every other outcome raises: `LumoAuthApprovalDeniedError` for a denial,
`LumoAuthApprovalTimeoutError` when the request expired, and the usual error
classes for a failed call. There is no refresh token.

- `authorization_details` is one object with a `type`
  ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)). Name the user with
  exactly one of `login_hint` and `id_token_hint`.
- `binding_message` is a short text that the user sees with the request, at
  most 255 characters. `requested_expiry` is the number of seconds that the
  request stays open, and `requested_ttl` the number of seconds that the token
  lasts.
- `on_pending=` takes a function that the SDK calls after each pending answer
  with LumoAuth's text. The text says whether the user or a reviewer still has
  to answer, and it can be `None`.
- The two steps are also available on their own.
  `start_user_authorization(...)` returns a `BackchannelAuthorization` with
  `auth_req_id`, `interval` and `expires_in`. `poll_user_authorization(started)`
  asks once and returns the `UserAuthorization` or a `UserAuthorizationPending`.
  Wait `interval` seconds between polls, and 5 seconds more after a pending
  answer with `slow_down`. A request ID works once: do not poll again after a
  token answer.

This is a different call from the
[application CIBA](#sign-in-approved-on-the-users-phone-ciba): the agent
authenticates as itself, and `authorization_details` is required.

#### Authenticated HTTP requests

`api_request()` adds the agent's bearer token to a request. It accepts a path
that it appends to the base URL, or a full URL. It returns a
`requests.Response`.

```python
resp = agent.api_request("GET", f"/orgs/{agent.org_id}/api/v1/agents/me")
resp = agent.api_request("POST", "https://api.acme.com/search", data={"query": "Q4 revenue"},
                         allowed_origins=["https://api.acme.com"])
```

The token goes to LumoAuth only. A URL with another origin raises
`LumoAuthConfigError`, and nothing is sent. To call your own API, list its
origin in `allowed_origins`:

- An entry is an exact origin: scheme, host and port, without a path. It must
  use `https`, except on `localhost`, `127.0.0.1` and `[::1]`.
- Write the list in your code. Never build it from the URL of the call, because
  that URL can come from a model or from the result of a tool.
- A redirect answer of a listed origin is returned and not followed.
- An API key goes to LumoAuth only, also when the list names another origin.

`DelegationChain.request()`, `JITContext.call_with_escalation()` and
`SessionApiClient.request()` have the same rule and the same argument.
`JITContext.call()` sends the token that you pass to the address that you pass.

#### Require a capability with a decorator

`@require_capability` raises `PermissionError` when the agent lacks the named
capability. The method runs only after `has_capability()` answered `True`.
When the check itself fails, its error is raised and the method does not run.

```python
from lumoauth import LumoAuthAgent, require_capability

class ResearchAgent(LumoAuthAgent):
    @require_capability("web:search")
    def search(self, query: str) -> dict:
        return self.api_request("POST", "https://api.acme.com/search", data={"query": query},
                                allowed_origins=["https://api.acme.com"]).json()
```

#### Register the agent

`register()` creates or updates the agent's record in the organization. It
identifies the agent by the client ID of this instance.

```python
agent.register(
    "Research assistant",
    description="Answers questions about finance reports",
    capabilities=["web:search", "documents:read"],
    jwks_uri="https://agent.example.com/.well-known/jwks.json",   # needed for AAuth
)
```

The lower-level `client.agents.register(name, client_id=…, …)` does the same
with any credential. A user access token needs the `admin:agents:write` scope
for it.

### LumoAuth Guard: check every tool call of your agent

The Guard is a check outside the model on every tool call that goes through
your wrapped tools. It allows the call, asks a person, or blocks it. It reads
the tool's name, its description, your label and the arguments, and what
LumoAuth grants the agent. It never reads what the model says about the call.

The Guard is not a sandbox, and it does not detect injected text. A tool that
you did not wrap, and code that calls a tool's function directly, are not
checked.

Set it up once. The command enrolls the agent by code, so no secret goes into
an environment file, and it ends with three results: a read that ran, a write
that waits for a person, and a destructive call that was blocked.

```bash
pip install "lumoauth[guard]"
python -m lumoauth.guard setup --url https://app.lumoauth.dev/orgs/acme/portal
```

Then wrap the tool list:

```python
from lumoauth.guard import guard_tools

tools = guard_tools([get_weather, send_email, delete_customer])
```

`guard_tools` takes plain functions and the tools of a framework that has an
adapter. The framework is imported only when one of its tools is in the list.

| Framework | Support | Install | Tested from |
|---|---|---|---|
| LangGraph and LangChain | Supported | `pip install "lumoauth[langgraph]"` | `langchain-core` 1.0, `langgraph` 1.0 |
| OpenAI Agents SDK | Experimental | `pip install "lumoauth[openai-agents]"` | `openai-agents` 0.25.0 |
| Pydantic AI | Experimental | `pip install "lumoauth[pydantic-ai]"` | `pydantic-ai-slim` 2.16 |
| CrewAI | Experimental | `pip install "lumoauth[crewai]"` | `crewai` 1.15.16 |
| Claude Agent SDK | Experimental | `pip install "lumoauth[claude-agent-sdk]"` | `claude-agent-sdk` 0.2.177 |
| Google ADK | Experimental | `pip install "lumoauth[google-adk]"` | `google-adk` 1.16.0 |
| LlamaIndex | Experimental | `pip install "lumoauth[llamaindex]"` | `llama-index-core` 0.14.7, `llama-index-workflows` 2.22.2 |
| Plain functions | Supported | `pip install "lumoauth[guard]"` | |

**Supported** means that the tests of the adapter run in CI before every
release, and that a reference application uses it. For LangGraph and LangChain that
application is the
[LangGraph agent starter](https://examples.lumoauth.dev/starters/langgraph-agent/).
It shows one tool call that is allowed, one that is blocked and one that asks
a person.

**Experimental** means that the adapter has tests in this repository, which
run only where its framework is installed. CI does not install these
frameworks, and no reference application uses the adapter. Its interface can
change in a minor version. Test it with the version of the framework that you
use before you rely on it.

What you get:

- **Six tiers.** Every tool is `read`, `write`, `execute`, `external`,
  `destructive` or `admin`, from your label, else from its name, else from its
  description. A tool that the Guard does not recognise is `execute`.
- **Rules in LumoAuth.** The agent's capabilities decide: `tier:read` allows
  every reading tool of yours, `tool:send_email` allows one tool. Change them
  on the agent's page; the running agent follows at its next refresh.
- **Approvals for one exact call.** The Guard writes the approval text from
  the tool name and the arguments. It binds the approval to a SHA-256 digest
  of the call and runs only that call. Changed arguments at resume are
  refused. A refusal stays a refusal, also when the agent gets the capability
  while the run waits. A LumoAuth approval is redeemed for that digest before
  the tool runs.
- **Protected files.** No capability lets a tool open the Guard's own files or
  a credential store such as `~/.ssh`. The Guard checks the paths in the
  arguments in every form in which a program can open them. A person must
  always approve a write to files that run code later, such as `.git/hooks`
  or `.mcp.json`.
- **A kill switch.** Suspend the agent in LumoAuth: its next tool call is
  blocked at most `refresh_seconds` later (60 by default, 30 at least). An
  agent that cannot reach LumoAuth runs for at most 360 seconds on its last
  answer, and then every call is blocked.
- **Budgets.** `max_steps` and `timeout_seconds` of the agent's budget apply to
  one run (`with guard.run():`, or the framework's own run).
- **Reporting is off by default.** Receipts and token counts are sent only
  when you say yes in set-up or in the settings.

A call that does not run raises a `GuardError` (`ToolBlocked`,
`ApprovalDenied`, `ApprovalTimeout`, `ApprovedCallChanged`, `BudgetExceeded`
and others). Each adapter gives `error.for_model()` to the model as the
result of the tool call, so the run goes on.

Commands: `python -m lumoauth.guard setup | status | selftest | lock | unlock`.
The documentation has one page for each framework:
https://docs.lumoauth.dev/agents/guard

### Token vault: tokens for outside APIs

An agent calls an outside API (Google, GitHub, Slack, …) with a token that
LumoAuth keeps in its token vault. An administrator adds the connection in
the portal and names the agents that may use it; for a user-delegated
connection, each user links their account and allows the agent.

```python
agent = LumoAuthAgent()
for connection in agent.list_connections():
    print(connection["connection_id"], connection["name"], connection["user_delegated"])

token = agent.get_connection_token("conn_1f3a9c2b7d8e4a5f6b0c1d2e", user_id="alice@acme.com")
requests.get("https://www.googleapis.com/drive/v3/files", headers={"Authorization": f"Bearer {token.access_token}"})
```

`get_connection_token()` returns `ConnectionToken` (`access_token`,
`token_type`, `expires_at`, `expires_at_datetime`, `scopes`, `raw`). The
access token is not in its `repr`, and the SDK never logs it. LumoAuth
refreshes a token that is about to expire before it answers; refresh tokens
never leave LumoAuth. Leave out `user_id` for a machine connection.

| Code | Class | Meaning |
|---|---|---|
| `grant_not_found` | `LumoAuthNotFoundError` | The user has not linked this connection |
| `connection_not_found` | `LumoAuthNotFoundError` | No connection with this ID |
| `agent_not_allowed` | `LumoAuthPermissionDeniedError` | The connection does not allow this agent |
| `delegation_not_permitted` | `LumoAuthPermissionDeniedError` | The agent may not act on behalf of users |
| `delegation_not_allowed` | `LumoAuthPermissionDeniedError` | The user did not allow this agent on their account |
| `insufficient_scope` | `LumoAuthPermissionDeniedError` | The agent's token was narrowed with `scope`; use the full credential |
| `grant_revoked`, `grant_expired`, `refresh_failed` | `LumoAuthApiError` (409) | The user must link the account again |
| `budget_exceeded` | `LumoAuthBudgetExceededError` | The agent's budget is spent |

`client.agents.list_connections()` and `client.agents.get_connection_token()`
make the same calls with any agent credential of a `LumoAuth` client.

### Human approvals

Before an action that cannot be undone, ask a person. `require_approval()`
sends a push notification to the person's phone and waits. It returns only
when the person approved. Every other outcome raises, so the line after the
call runs only after an approval.

Pass the call that is about to run as `call`. The approval is then valid for
that one call, with those arguments, and for one run.

```python
from lumoauth import LumoAuthAgent, require_approval

agent = LumoAuthAgent()

arguments = {"vendor": "INV-7741", "amount": "4500.00", "currency": "USD"}
require_approval(
    agent,
    task_id="wire-2026-05-07-001",
    reason="Wire $4,500 to vendor INV-7741",
    call={"name": "send_wire", "arguments": arguments},
    on_behalf_of="ada@acme.com",
    impact="high",                       # "low", "medium" (default), "high" or "critical"
)
send_wire(**arguments)                   # runs only after an approval
```

`require_approval()` does three things in this one call:

1. It calculates the digest of the name and the arguments on this machine, and
   sends only the digest. LumoAuth never receives the arguments.
2. It waits for the person's answer.
3. After an approval it redeems one use at LumoAuth, and returns only then.
   LumoAuth counts the use, so a second redemption of this approval is refused.

`agent.approvals.require(...)` and `client.approvals.require(...)` are the
same call with the same arguments.

| Outcome | What `require_approval()` does |
|---|---|
| The person approved, and LumoAuth counted the use | Returns an `ApprovalResult` whose `status` is `"approved"` |
| The person approved, and LumoAuth refused the redemption | Raises `LumoAuthApiError`; `err.code` is `grant_used`, `call_mismatch`, `amount_mismatch` or `grant_not_active` |
| The request or the use would pass a limit that the organization set | Raises `LumoAuthLimitExceededError` (`err.limit`, `err.retry_after`) |
| Too many requests of the agent are pending already | Raises `LumoAuthTooManyPendingApprovalsError` (`err.pending`, `err.max_pending`) |
| The person denied | Raises `LumoAuthApprovalDeniedError` |
| The request expired | Raises `LumoAuthApprovalTimeoutError` (`err.result.status` is `"expired"`) |
| `timeout_s` passed while the request was pending | Raises `LumoAuthApprovalTimeoutError` (`err.result.status` is `"pending"`) |
| The status is `cancelled`, missing or unknown to this SDK version | Raises `LumoAuthApprovalDeniedError`; the message names the status |
| No push prompt reached the person | Raises `LumoAuthApprovalNotDeliveredError` and does not poll |
| The answer has no approval token | Raises `LumoAuthValidationError` and does not poll |
| LumoAuth answered with an error, or could not be reached | Raises the usual error (`LumoAuthPermissionDeniedError`, `LumoAuthApiError`, `LumoAuthNetworkError`, …) |

The result is an `ApprovalResult` with these fields: `status`, `token`,
`task_id`, `impact`, `reason`, `responded_at` and `approved_by`, and the
property `approved`. After an approval, `approved_by` is
`{"user_id": "<the user's UUID>"}`: the ID is a string. LumoAuth does not
return the user's email. The result also has `delivery`, `approval_url`,
`max_uses`, `uses_remaining`, `redeemable_until` and `authorization_details`
when LumoAuth answered them. `redemption` is the use that the call redeemed:
an `ApprovalRedemption` with `use`, `max_uses`, `uses_remaining` and
`expires_at`.
`LumoAuthApprovalDeniedError` and `LumoAuthApprovalTimeoutError` carry the last
answer as `err.result`.

```python
from lumoauth import LumoAuthApprovalDeniedError, LumoAuthApprovalTimeoutError

try:
    approval = require_approval(agent, task_id="t-1", reason="Delete project X",
                                on_behalf_of="ada@acme.com")
except LumoAuthApprovalDeniedError:
    print("Not approved. Nothing was deleted.")
except LumoAuthApprovalTimeoutError as err:
    print("Nobody answered in time:", err.result.status)   # "expired" or "pending"
else:
    delete_project("X")
```

**Ask the owner of the agent.** Leave `on_behalf_of` out, and LumoAuth asks
the user who is set as the agent's owner. The agent then names nobody, and
the SDK sends no `on_behalf_of` member. `approval.approval_url` is the page
where the owner answers, and `approval.delivery` says how the owner was reached.

```python
def show_link(created):
    print("Waiting for the owner:", created["approval_url"])

require_approval(agent, task_id="email-summary-doc-001",
                 reason="Email the summary of doc-001 to the finance team",
                 call={"name": "send_email", "arguments": {"to": "finance@acme.com", "doc": "doc-001"}},
                 on_created=show_link)
```

`on_created` is called once with the answer of the create call, before the
wait starts.

**The call.** `call` is a dict with `name` and `arguments`. The name is the
name of the tool or action, with 1 to 128 characters. The arguments are a
dict; leave them out for a call without arguments. A JSON string, a number
that is not finite and an object of another type raise
`LumoAuthValidationError` before any request. Write an amount of money as a
string, because the digest treats every number as a floating-point number.

`call_digest(name, arguments)` gives the same digest when you need it
yourself, for example in the code that runs the call:

```python
from lumoauth import call_digest

call_digest("create_refund", {"order_id": "order_8841", "amount": "50.00", "currency": "USD"})
# "cdb69efee075576200f287e74c491964f528c8adb20ba9aaaad28df9db5d4652"
```

The order of the keys does not change the digest. A changed name or a
changed argument gives another digest, and LumoAuth then refuses the
redemption with `call_mismatch`.

**State the action as facts.** `authorization_details` carries the action as
one object: `type`, `actions`, `identifier`, `amount`, `currency` and
`max_uses`. LumoAuth builds the approval card from it and checks limit rules
with it. Write an amount as a string, such as `"50.00"`: the SDK sends the
object unchanged. `expires_in` is the number of seconds that the request
stays open.

```python
arguments = {"order_id": "order_8841", "amount": "50.00", "currency": "USD"}
require_approval(
    agent, task_id="refund-order-8841", reason="The customer reported a damaged item",
    on_behalf_of="ada@acme.com", impact="high", expires_in=300,
    authorization_details={"type": "refunds", "actions": ["create"], "identifier": "order_8841",
                           "amount": "50.00", "currency": "USD"},
    call={"name": "create_refund", "arguments": arguments},
)
create_refund(**arguments)
```

With `call`, the SDK sends a copy of your object that also holds the digest.
Without `call`, the redemption states the `amount` and the `currency` of your
object, and LumoAuth refuses an amount above the approved one.

**More than one use, or an action in another process.** Pass `redeem=False`,
and `require_approval()` returns after the approval without a redemption.
Call `approvals.redeem()` yourself right before each run. It returns only
after LumoAuth answered `redeemed: true`, and it raises in every other case.

```python
approval = require_approval(
    agent, task_id="refunds-batch-7", reason="Three refunds of 20.00 USD each",
    authorization_details={"type": "refunds", "actions": ["create"],
                           "amount": "20.00", "currency": "USD", "max_uses": 3},
    redeem=False,
)
for order in orders:
    agent.approvals.redeem(approval.token, amount="20.00", currency="USD")   # raises unless redeemed
    create_refund(order, "20.00")
```

- `redeem(token, *, call=None, call_sha256=None, amount=None, currency=None)`
  returns an `ApprovalRedemption`: `use`, `max_uses`, `uses_remaining`,
  `expires_at`, `authorization_details`, `call_sha256`, `amount` and `currency`.
- An error answer raises `LumoAuthApiError` with the code `not_approved`,
  `call_mismatch`, `amount_mismatch`, `grant_used`, `grant_not_active`,
  `call_required` or `amount_required`. `limit_exceeded` raises
  `LumoAuthLimitExceededError`. An answer without `redeemed: true` raises
  `LumoAuthApprovalDeniedError`.
- The SDK never repeats a redeem call, because a second call spends a second
  use. Do not run the action after any error of this call, also after a timeout.
- Redeem within the time that `redeemable_until` of the status names. After
  it, ask again.
- An amount as a number raises `LumoAuthValidationError` before any request.

**Limits.** An organization can set limit rules for an agent, such as an
amount per day. A request or a redemption that would pass a limit raises
`LumoAuthLimitExceededError`. LumoAuth also refuses a new request while too
many requests of the agent are pending, and the SDK raises
`LumoAuthTooManyPendingApprovalsError`. Both are a `LumoAuthRateLimitError`,
and the SDK repeats neither request.

```python
from lumoauth import LumoAuthLimitExceededError, LumoAuthTooManyPendingApprovalsError

try:
    require_approval(agent, task_id="refund-order-8842", reason="Refund order 8842",
                     call={"name": "create_refund", "arguments": arguments})
except LumoAuthLimitExceededError as err:
    print(err, err.limit, err.retry_after)        # the server's text, the limit, seconds or None
except LumoAuthTooManyPendingApprovalsError as err:
    print(err, err.pending, err.max_pending, err.retry_after)
```

**The outcome as a value.** `request_approval_and_wait()` creates the request,
waits and returns the outcome. It takes `call` too, and it never redeems. Its
result has the status `approved`, `denied`, `expired`, or `pending` when your
`timeout_s` passed first. It does not raise for a denial, so check `approved`
before you act, and call `approvals.redeem()` right before the action:

```python
from lumoauth import request_approval_and_wait

call = {"name": "delete_project", "arguments": {"project": "X"}}
outcome = request_approval_and_wait(agent, task_id="t-1", reason="Delete project X",
                                    on_behalf_of="ada@acme.com", call=call)
if outcome.approved:
    agent.approvals.redeem(outcome.token, call=call)   # raises unless redeemed
    delete_project("X")
else:
    print("Not approved:", outcome.status)
```

`approved` is `True` only for the exact status `approved`. For a status that
is not one of the four, the call raises `LumoAuthValidationError`. For a
request that was not delivered and for a failed call, it raises as
`require_approval()` does. `agent.approvals.request_and_wait(...)` is the same
call.

**When no push prompt is sent.** Some users have no enrolled push device.
LumoAuth then cannot ask them on their phone, so the approval cannot happen
in this call:

- When LumoAuth can email the user, it sends a plain notice and answers
  HTTP 202 with the status `email_fallback_sent`. The email has no approval
  link and no sign-in link. LumoAuth gives the same answer for a user who
  does not exist, so the answer reveals nothing about the account.
- When the email fails too, LumoAuth answers HTTP 428 with the error
  `no_enrolled_device`.

Both calls raise `LumoAuthApprovalNotDeliveredError` in both cases. They never
poll, and they never treat the request as approved. Its `reason` field is
`"email_fallback_sent"` or `"no_enrolled_device"`. Its `task_id` field holds
the task ID when the response has one. Tell the user to check their email or
to enroll the LumoAuth app, and try again later:

```python
from lumoauth import LumoAuthApprovalNotDeliveredError

try:
    approval = require_approval(agent, task_id="t-1", reason="Delete project X",
                                on_behalf_of="ada@acme.com")
except LumoAuthApprovalNotDeliveredError as err:
    if err.reason == "email_fallback_sent":
        print("No push device. We emailed the user; ask them to enroll the app.")
    else:  # "no_enrolled_device"
        print("No push device, and the email failed.")
```

LumoAuth refuses a test token from the portal with a 403 error and the code
`test_token_not_accepted`. Use the agent's real credentials.

For finer control, use the steps one at a time. On a 202 answer, `create()`
does not raise. It returns the status `email_fallback_sent` with
`approval_token` set to `None`, so check the status before you poll. On a 428
answer, `create()` raises `LumoAuthApprovalNotDeliveredError`. `wait()`
returns the last status as a value for every status, so check that it is
`"approved"` before you act.

```python
created = agent.approvals.create(task_id="t-1", reason="Delete project X", on_behalf_of="ada@acme.com")
if created["status"] == "email_fallback_sent":
    ...  # no token: tell the user to check their email
status = agent.approvals.get_status(created["approval_token"])
final = agent.approvals.wait(created["approval_token"], timeout_s=120)
if final["status"] == "approved":
    agent.approvals.redeem(created["approval_token"])   # raises unless LumoAuth counted the use
    ...
```

### Just-in-Time permissions

JIT permissions let an agent ask for exactly the access that it needs, at the
moment that it needs it. The access is short-lived. The flow has four steps:

1. Create a **task**, which groups the work.
2. Request a permission. The request uses
   [RFC 9396 authorization details](https://www.rfc-editor.org/rfc/rfc9396).
3. Exchange the approved request for a **JIT token**.
4. Complete the task. LumoAuth then revokes every JIT token of the task.

`JITContext` runs these steps. As a context manager, it completes the task
when the block ends, even after an exception.

```python
from lumoauth import LumoAuthAgent, JITContext

agent = LumoAuthAgent()
agent.authenticate()

with JITContext(agent) as jit:
    jit.create_task(name="Analyse Q4 financial report", task_type="analysis")

    result = jit.request_permission(
        {
            "type": "file_access",
            "actions": ["read"],
            "identifier": "quarterly_report_q4_2024.pdf",
            "locations": ["https://storage.acme-corp.com/finance/"],
        },
        justification="User asked: 'What were our Q4 revenues?'",
    )

    if result["status"] == "approved":
        token = jit.get_token(result["request_id"])
        resp = jit.call(token, "GET", "https://storage.acme-corp.com/finance/quarterly_report_q4_2024.pdf")
        print(f"Read {len(resp.content)} bytes")
    elif result["status"] == "denied":
        print("Denied:", result.get("deny_reason"))
```

**Request results.** `request_permission()` returns a `dict` with
`request_id`, `status` and `risk_level`. `status` is `approved`, `pending` or
`denied`. LumoAuth approves low-risk requests at once. A high-risk request
stays pending until a person approves or denies it. The status is a value:
check that it is `approved` before you call `get_token()`. LumoAuth issues a
token only for an approved request, and `get_token()` raises
`LumoAuthApprovalDeniedError`, without a request, for a request that this
context saw end with another status.

**Waiting for a person.** By default `request_permission()` polls until a
person decides, or until `poll_timeout` seconds pass. On timeout it returns
the `pending` result. Pass `wait_for_approval=False` to return at once, then
poll the `status_url` in the result yourself.

```python
result = jit.request_permission(
    {"type": "database_access", "actions": ["write"], "identifier": "users_table"},
    justification="Update the email address of user 42",
    ttl=300,             # token lifetime in seconds; LumoAuth allows at most 900
    poll_interval=5,
    poll_timeout=300,
)
```

**Automatic escalation on 403.** A protected API can answer 403 with an
`Insufficient-Authorization-Details` header. That header names the permission
that is missing. `call_with_escalation()` reads the header, requests the
permission, gets a JIT token and retries the call once.

The API names the permission and also receives the JIT token. Your code
therefore has to list the permissions that this API may ask for:

```python
with JITContext(agent) as jit:
    jit.create_task(name="Ad-hoc data access")
    resp = jit.call_with_escalation(
        "GET",
        "https://api.acme-corp.com/v1/documents/doc_9982",
        allowed_details=[
            {"type": "document_access", "actions": ["read"], "identifier": "doc_9982"},
        ],
        allowed_origins=["https://api.acme-corp.com"],   # may get the agent's token
        justification="User asked for a summary of doc_9982",
    )
```

- What the API asks for must be no broader than one entry. Both must have the
  same `type` and name the same members. Every value of a list, such as
  `actions`, must be in the list of the entry. Every other value must be equal.
- A permission without a member that the entry names is refused, because it is
  wider. A member that the entry does not name is refused too. `"*"` has no
  special meaning in this list.
- For any other rule, pass a function as `allow_details=`. It gets
  `(details, origin)`, and only `True` allows the permission.
- Without `allowed_details` or `allow_details`, a 403 answer that names a
  permission raises `LumoAuthConfigError`. Calls that need no permission work
  without them.
- The method returns the original 403 response when the permission is not
  allowed or not approved. Check `status_code` of the result.
- The first attempt carries the agent's token. List the origin of the API in
  `allowed_origins`, or the call raises `LumoAuthConfigError`.
- The URL must use `https`, except on `localhost`, `127.0.0.1` and `[::1]`.
  Redirects are not followed.
- The default justification names the origin of the API, so a reviewer can see
  who asked.

**On behalf of a user.** Call `jit.delegate_on_behalf_of(user_token)` before
`create_task()`. The later requests then act as the user, through the agent.
The call raises when LumoAuth refuses the exchange, so the context never goes
on with the agent's own token in place of the delegated one.

**A task inside another task.** When one agent hands a part of its work to
another agent, pass the first task's ID to the second:
`jit.create_task(name="summarize", task_type="analysis", parent_task_id=parent_id)`.
LumoAuth records the new task below the parent, so the audit log shows both
tasks as one chain. `jit.parent_task_id` holds the parent that LumoAuth
recorded. `client.jit.create_task(parent_task_id=...)` takes the same argument.

**Without the context manager.** Call `jit.create_task(...)`, and call
`jit.complete_task()` in a `finally` block.

**Reviewing requests.** `jit.list_pending_requests(user_token=...)` and
`client.jit.pending()` list the requests that are pending review by a person.
`jit.evaluate_task(task_id, user_token=...)` runs the risk evaluation of a task
now: LumoAuth suspends the task when a risk rule applies, and the `action` of
the answer is `continue`, `suspended` or `none`. It does not close the task.
These are reviewer calls. They need the access token of a user who holds
`jit.approve`, with the `jit:approve` scope. LumoAuth does not accept an
agent's own token for them, so without `user_token` the calls of an agent's
context raise `LumoAuthConfigError` before any request. Each item in the
list is one request, read from the `data` field of the response.

**Redeem a grant before the action.** A valid JIT token shows that the action
was approved. It does not show whether the action was done already.
`jit.redeem()` asks LumoAuth to count one use, and it returns only after
LumoAuth counted it. Call it in the code that runs the action, right before
the action. That code is your API or your MCP server.

```python
from lumoauth import LumoAuth

lumo = LumoAuth(org_id="acme-corp")          # no credential: the JIT token is the credential

def create_refund_tool(jit_token: str, arguments: dict):
    lumo.jit.redeem(token=jit_token, call={"name": "create_refund", "arguments": arguments})
    return create_refund(**arguments)        # runs only after LumoAuth counted the use
```

- With `token`, the SDK sends the JIT token as `Authorization: Bearer` to
  LumoAuth only. It sends no credential of the client and no DPoP proof.
- Code that runs beside the agent uses the agent's own credential and the
  `grant_id` of the token answer: `agent.jit.redeem(grant_id=..., call=...)`.
  An agent with an API key can make this call.
- `call` is the call that is about to run. The SDK sends its digest
  (`call_digest()`), never the arguments. Pass `call_sha256=` when you hold
  the digest. A grant that carries an amount and no call takes `amount=` (a
  string such as `"50.00"`) and `currency=` (such as `"USD"`).
- The result is a `JitRedemption`: `grant_id`, `agent_id`, `task_id`,
  `authorization_details`, `call_sha256`, `amount`, `currency`, `use`,
  `max_uses`, `uses_remaining` and `expires_at`.
- Every other answer raises, and the action must not run. `err.code` is
  `call_required`, `amount_required`, `call_mismatch`, `amount_mismatch`,
  `grant_used` or `grant_not_active`. A limit rule raises
  `LumoAuthLimitExceededError`. An answer without `redeemed: true` raises
  `LumoAuthApprovalDeniedError`.
- The SDK sends one request and never repeats it, because a second request
  could spend a second use.

### Delegation and token exchange

Delegation lets an agent act for a user, and lets it hand work to sub-agents.
It uses [RFC 8693 token exchange](https://www.rfc-editor.org/rfc/rfc8693). The
delegated token is a JWT with an `act` claim, which records who acts for
whom.

`DelegationChain` runs the whole flow for one or more sessions. The person
consents to an **application** of your organization, never to the agent: an
agent does not start a sign-in. Pass the application's client ID, its secret
when it is confidential, and one of its registered redirect URIs:

```python
from lumoauth import LumoAuthAgent, DelegationChain

agent = LumoAuthAgent()
agent.authenticate()

chain = DelegationChain(
    agent,
    redirect_uri="https://app.example.com/callback",   # registered on the application
    app_client_id="client_…",                          # the application, not the agent
    app_client_secret="…",                             # only for a confidential application
)

# 1. Send the person to the consent page (PKCE S256 and a random state)
url = chain.get_consent_url("session_1", scopes=["documents:read"], offline_access=True)

# 2. The application redeems the code of the callback
chain.handle_consent_callback("session_1", code, state=returned_state)

# 3. Exchange for a delegated token, and use it
token = chain.exchange("session_1", scopes=["documents:read"])
resp = chain.request("session_1", "GET", "https://api.acme.com/documents/abc",
                     allowed_origins=["https://api.acme.com"])
```

- The URL asks for `openid` plus your scopes, and `offline_access` when you
  pass `offline_access=True`. The application must be allowed these scopes,
  and the agent must hold the scopes as capabilities; otherwise the exchange
  issues no scope (`400 invalid_scope`).
- `handle_consent_callback()` redeems the code with the application's client
  ID, its secret and the PKCE verifier. The agent's credentials play no part.
  The person's tokens are the application's tokens, and the application also
  refreshes them.
- Without `app_client_id`, `get_consent_url()` and
  `handle_consent_callback()` still use the agent's ID, as earlier releases
  did, and issue a `FutureWarning`: LumoAuth refuses that request.

Already hold a user token from another sign-in? Skip the consent step:

```python
chain.set_user_token("session_1", user_access_token)
token = chain.exchange("session_1")
```

A session belongs to one person at a time. A new `set_user_token()` or
`handle_consent_callback()` for the same session ID removes the delegated token
of the session. The next `request()` exchanges the new user token. Call
`exchange()` again first when you narrow the scopes. An expired delegated token
is replaced with the same scopes and the same `resource`.

**Audience.** Pass `resource`, the absolute https URL of the target API, to
bind the token to that API. LumoAuth puts it in the token's `aud` claim.
Without `resource`, the token is bound to the acting agent's own ID. LumoAuth
does not set `aud` from the `audience` parameter.

```python
token = chain.exchange("session_1", resource="https://api.acme.com")
```

**Nested delegation.** A chain can go from the user to an orchestrator agent
to a specialist agent. A chain holds at most five actors
(`MAX_DELEGATION_DEPTH`); LumoAuth refuses a deeper exchange with 400
`invalid_request`.

```python
sub_agent = LumoAuthAgent(client_id="agt_specialist", client_secret="…")
sub_agent.authenticate()

nested = chain.delegate_to_sub_agent("session_1", sub_agent.access_token, scopes=["documents:read"])

DelegationChain.get_subject(nested)         # "user:alice"
DelegationChain.parse_actor_chain(nested)   # ["agent:orchestrator", "agent:specialist"]
```

`get_subject` and `parse_actor_chain` read the JWT without checking its
signature. Use them to inspect a token, not to trust one.

**Revocation.** `chain.revoke("session_1")` revokes the person's refresh
token as the application (`/oauth/revoke` with `app_client_id` and its
secret). That ends the whole grant, including every delegated token that the
agent got from it, and returns `True`. It needs a consent with
`offline_access=True`. Without a refresh token or without `app_client_id`,
nothing can be revoked at LumoAuth: the agent's own credentials cannot revoke
the application's token. `revoke()` then only forgets the session here, logs
a warning and returns `False`. The delegated token stays valid until it
expires (at most the lifetime of the person's token). The person can also end
it on their account page, under "AI agents acting for you".

**Housekeeping.** `chain.revoke_all()`, `chain.active_sessions` and
`chain.has_delegation("session_1")`.

**Low-level token exchange.** `client.auth.token_exchange()` sends an RFC 8693
request directly. Declare the type of each token that you send. LumoAuth
checks the token against the declared type and answers `invalid_grant` when
they differ.

| Constant (in `lumoauth.resources.auth`) | Use it for |
|---|---|
| `ACCESS_TOKEN_TYPE` (the default) | A LumoAuth access token |
| `JWT_TOKEN_TYPE` | An `at+jwt` access token, or a JWT from an external workload |
| `ID_TOKEN_TYPE` | An OpenID Connect ID token |
| `REFRESH_TOKEN_TYPE` | A refresh token. LumoAuth refuses it as the subject when an agent acts for a user. |

```python
from lumoauth.resources.auth import ID_TOKEN_TYPE

tokens = client.auth.token_exchange(
    id_token,
    subject_token_type=ID_TOKEN_TYPE,
    actor_token=agent.access_token,
    resource="https://api.acme.com",
)
```

The subject of an exchange must still be active. LumoAuth answers
`invalid_grant` for a deactivated or blocked user, for a suspended agent, and
for a JIT token used as the subject.

**Exchange as an application.** An agent that sends its own token as
`actor_token` needs no client authentication. A confidential application
(with token exchange turned on in its settings) authenticates as at the token
endpoint: `client_id` with `client_secret`, sent as HTTP Basic, or with
`client_auth_method="client_secret_post"` in the form body. A
`private_key_jwt` application passes `client_assertion` (from
`ClientAssertionSigner.create()`) instead of the secret.

```python
tokens = client.auth.token_exchange(
    user_access_token,
    resource="https://api.acme.com",
    client_id="client_…",
    client_secret="…",
)
```

### Act for a user of your identity provider

Your users sign in at the identity provider that you already have. LumoAuth
can accept a token of that provider as proof of the user that an agent acts
for. The feature is called "Users from your identity provider". The user needs
no LumoAuth sign-in and gives no second consent.

An administrator registers the issuer for the organization first. The
registration holds the exact issuer string, the issuer's keys, at least one
accepted audience and the agents that may use the issuer. It also holds the
scopes that a token for such a user may carry at most.

The agent then exchanges the user's token for a LumoAuth access token:

```python
import requests
from lumoauth import LumoAuthAgent

agent = LumoAuthAgent()

token = agent.token_for_user(
    outside_jwt,                       # the user's token of your identity provider
    scope=["invoices:read"],
    resource="https://api.acme.com",
)

url = "https://api.acme.com/invoices"
response = requests.get(url, headers=token.headers("GET", url), timeout=30)
```

`scope` and `resource` are optional. `scope` is a list, or one string with
spaces. `resource` is the one API that the token is for
([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).

The call is one token exchange
([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) at the token endpoint of
the organization. The agent signs in first when it holds no token. The form
has these members:

| Member | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | The user's token of your identity provider, unchanged |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
| `actor_token` | The agent's own access token, which authenticates the agent |
| `actor_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `scope` | Only when you pass `scope`: the values joined with one space |
| `resource` | Only when you pass `resource` |

When the agent's token is bound to a DPoP key, the request carries a proof of
that key. LumoAuth then binds the new token to the same key.

The result is a `UserToken`:

| Member | What it holds |
|---|---|
| `access_token` | The LumoAuth access token for the user. It is left out of `repr` |
| `token_type` | `Bearer` or `DPoP` |
| `expires_in` | The lifetime in seconds, or `None` when the answer names none |
| `scope`, `scopes` | The granted scopes as one string, and as a tuple |
| `issued_token_type` | The RFC 8693 type of the issued token |
| `resource` | The `resource` that you passed, or `None` |
| `headers(method, url)` | The `Authorization` header of one request, with a new `DPoP` proof for a bound token |

The SDK keeps neither token. Each call is one exchange, so call it again when
the token expires.

**What the token says.** Its `sub` is the LumoAuth id of the external user,
and its `act` is the agent. The claim `subject_origin` holds the issuer and
the subject of the token of your identity provider. LumoAuth matches an
external user by issuer and subject only, never by email address. Such an
account cannot sign in to LumoAuth, and it can hold no administrator access.

An API that verifies the token reads the claim as a typed value:

```python
from lumoauth import verify_access_token

claims = verify_access_token(
    bearer_token,
    issuer="https://app.lumoauth.dev/orgs/acme-corp/api/v1",
    resource="https://api.acme.com",
)

claims.sub                  # the LumoAuth id of the external user
claims.actor                # "agent_agt_…": the agent that acts
if claims.subject_origin:   # None for a user who signed in to LumoAuth itself
    claims.subject_origin.iss    # the issuer of your identity provider
    claims.subject_origin.sub    # the user's id at your identity provider
```

`claims.is_external_user` is `True` when the claim is present. A
`subject_origin` claim that is not an object with the two strings `iss` and
`sub` gives `None`.

**When the call fails.** Three kinds of input are refused before any request,
with `LumoAuthValidationError`: a `subject_token` that is empty or not a JWT
(three parts, joined by dots), a `scope` that is not text, and more than one
`resource`. The SDK checks only the form of the token. LumoAuth checks its
signature, its issuer and its audience. An agent with an API key raises
`LumoAuthConfigError`, because it has no access token to exchange. When
LumoAuth refuses the exchange, the SDK raises `LumoAuthApiError` or one of its
subclasses:

```python
from lumoauth import LumoAuthApiError

try:
    token = agent.token_for_user(outside_jwt, resource="https://api.acme.com")
except LumoAuthApiError as err:
    err.code                     # the OAuth error, such as "invalid_grant"
    err.message                  # the error_description of LumoAuth
    err.body.get("error_uri")    # the page that explains the refusal
```

### MCP tokens

An agent that calls a secured MCP server exchanges its token first:

```python
credential = agent.get_mcp_credential("https://mcp.example.com/mcp")   # raises on failure
mcp_token = credential.access_token
mcp_token = client.mcp.get_token("https://mcp.example.com/mcp", subject_token=token)  # raises on failure
```

The server ID is the MCP server's https URL. It is the server's
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource identifier. Both
calls send it as the `resource` parameter, and LumoAuth sets the token's `aud`
to it. The MCP server can then check that the token was issued for it. The
calls also send the ID as `audience`, which LumoAuth ignores.

The ID must be an absolute `https` URL with no fragment. LumoAuth accepts
`http` only for localhost and private hosts. Any other value, such as
`urn:mcp:financial-data`, raises `LumoAuthValidationError` before the SDK
sends a request. `get_mcp_token()` raises this error too, and does not
return `None` for it.

`agent.get_mcp_token()` returns only the token string, and `None` when
LumoAuth refuses the exchange. It then logs the error and issues a
`FutureWarning` with the reason. Returning `None` is deprecated: a later
major release will raise. Use `get_mcp_credential()`, which raises the typed
error now.

The token names exactly one MCP server. Pass the Resource URI that is
registered for that server. The token works only at that MCP server, and
LumoAuth's own API rejects it. If the MCP server requires DPoP, make the
exchange DPoP-bound: create the agent with `dpop=True`, or pass a
`DpopProofSigner` as `dpop=` to `client.mcp.get_token()`. See
[DPoP-bound tokens](#dpop-bound-tokens).

`agent.get_mcp_credential()` returns the whole answer as an `McpToken`
(`access_token`, `token_type`, `expires_in`, `scope`), and its
`headers(method, url)` builds the request headers for the MCP server, with
the DPoP proof when the token needs one. `client.mcp.exchange()` does the
same on a plain client.

#### Check a tool from an MCP server

An MCP server can ask LumoAuth whether a caller may run one tool. The
server must not forward the caller's token, because the MCP specification
(revision 2026-07-28) forbids token passthrough. The server signs in with
its own client credentials and the scope `mcp:authorize` instead. An
administrator must list the server's client as a tool authorizer of the
MCP server.

```python
from lumoauth import LumoAuth

lumo = LumoAuth(org_id="acme-corp")
cc = lumo.auth.client_credentials("mcp-server-client", "…", scopes=["mcp:authorize"])
server = LumoAuth(org_id="acme-corp", token_provider=lambda: cc["access_token"])

# claims: the verified MCP token of the caller
subject_type = "agent" if claims["sub"].startswith("agent_") else "user"
decision = server.mcp.authorize_tool(
    "mcp_0123456789abcdef01234567",   # the registered MCP server id
    subject_type,
    claims["sub"],
    "send_payment_reminder",
)
if not decision.allowed:
    ...  # refuse the tool call
```

- The first argument is the id of the MCP server in LumoAuth (`mcp_…`).
  It is not the Resource URI.
- For a user, pass the `sub` of the MCP token. For an agent, pass the
  `sub` (`agent_agt_…`) or the agent id (`agt_…`).
- The method returns `McpToolDecision(allowed, subject_type, subject_id,
  resource_type, resource_id)`. The `resource_id` has the form
  `<server id>/<tool>`.
- A deny returns `allowed=False` and does not raise. A 403 without a
  decision, such as `insufficient_scope`, raises
  `LumoAuthPermissionDeniedError`. An unknown server raises
  `LumoAuthNotFoundError`.
- A tool name or server id that is empty, or that contains `/`, `:`, `#`
  or `*`, raises `LumoAuthValidationError`. So does one with a control
  character, such as a line feed or a tab, and one of more than 80 bytes in
  UTF-8. The SDK sends no request in that case, and it never shortens a name.

The token from `client_credentials()` expires. Request a new one before
it does, or wrap the call in your own token cache.

#### Check a tool as an agent

An agent can ask the same question about itself, with its own credential:

```python
decision = agent.authorize_mcp_tool("mcp_0123456789abcdef01234567", "send_payment_reminder")
if decision.allowed:
    ...  # call the tool
```

The method returns `AgentMcpToolDecision(allowed, agent_id, resource_type,
resource_id)`. A deny returns `allowed=False` and does not raise. The
server id must name an active MCP server. Otherwise the call raises
`LumoAuthNotFoundError` (`unknown_server`). `client.agents.authorize_mcp_tool()`
does the same on a `LumoAuth` client that holds an agent token or an
`agk_` key.

### Workload Authorization Grant: tokens at another authorization server

An agent often needs a token from an authorization server that is not its own, for
example the one in front of a partner's MCP server. With a
[Workload Authorization Grant](https://docs.lumoauth.dev/agents/workload-authorization-grant)
the agent needs no client registration and no secret there. LumoAuth signs a
short statement that names the agent, the grant. The other authorization server
trusts your organization and gives the agent an access token for the grant.

The agent makes two calls:

```python
agent = LumoAuthAgent()

# 1. Ask LumoAuth for a grant for that authorization server
grant = agent.request_workload_grant("https://auth.tickets.example")

# 2. Present the grant there and get an access token for one resource
token = agent.redeem_workload_grant(
    grant,
    "https://tickets.example/mcp",
    token_endpoint="https://auth.tickets.example/oauth/token",
)
access_token = token["access_token"]
```

Before the first call works, an administrator does two things in the portal under
**AI Agents → Agents → Agent platforms**: lists the authorization server with the agents that
get a grant for it, and switches **Issue grants for your own agents** on.

The first argument of `request_workload_grant()` is the issuer identifier of the
other authorization server. Pass it exactly as it is listed in the portal. A
trailing slash counts. `scopes=` asks for some of the scopes that are listed for
that server. Without it the grant carries all of them. The call returns a
`WorkloadGrant` with `grant`, `expires_in`, `scope` and `audience`.

`redeem_workload_grant()` sends the grant with one `resource`, the API or MCP
server that the token is for. The grant is the only credential of this call. The
SDK sends no client ID, no secret and no API key with it. `token_endpoint` is the
token endpoint of the other authorization server, an absolute `https` URL. Without
it the grant goes to the token endpoint of your own organization.

A grant is valid for a few minutes and works once. The answer never holds a
refresh token. When the access token expires, request a new grant and redeem it.

Three things to know:

- Use the agent's normal token. LumoAuth refuses a grant request that comes with a
  scope-narrowed agent token (`authenticate(scopes=[...])`).
- An agent that was created with `dpop=True` sends a DPoP proof with both calls, and
  the access token is bound to the agent's key when the other server supports DPoP.
  Check `token["token_type"]` and send the token with `agent.dpop_headers()` when it
  is `"DPoP"`.
- LumoAuth answers `invalid_target` when the authorization server is not listed or
  the agent is not named for it, and `invalid_scope` for a scope that is not listed.
  Both raise `LumoAuthApiError` with that `code`.

On a plain client the same calls are `client.auth.request_workload_grant(subject_token, audience)`,
which takes the agent's access token, and `client.auth.redeem_workload_grant(grant, resource)`.

**Your organization as the authorization server.** When your organization accepts the
agents of another platform (the platform is registered under **AI Agents → Agents → Agent platforms**),
an agent of that platform redeems its grant at your token endpoint. With this SDK that is
`client.auth.redeem_workload_grant(grant, resource)` on a client that is configured for
your organization, without `token_endpoint`.

### Transaction tokens: carry the user and the purpose through a call chain

The entry service of a call chain exchanges the token of an incoming request
for a **transaction token**. The transaction token is a signed JWT that lasts
300 seconds. It carries the user, the scope, the purpose and the requesting
workload to the services behind the entry service. An administrator switches
transaction tokens on for the organization.

```python
from lumoauth import LumoAuth, verify_transaction_token

# In the entry service
client = LumoAuth(client_id="gateway-client", client_secret="…", org_id="acme-corp")
txn = client.auth.request_transaction_token(
    incoming_access_token, purpose="schedule-meeting", scopes=["calendar:read"]
)
requests.post(internal_url, headers={"Txn-Token": txn.token}, json=body)

# In an internal service
claims = verify_transaction_token(request.headers["Txn-Token"], issuer=ISSUER)
print(claims.txn, claims.sub, claims.purp, claims.scopes, claims.requesting_workload)
```

- `request_transaction_token(subject_token, *, purpose=None, scopes=None)`
  returns a `TransactionToken` with `token`, `expires_in` and
  `issued_token_type`. `purpose` is 1 to 64 printable ASCII characters without
  a space. `scopes` can only name scopes that the subject token holds.
- The subject token is an access token by default. Pass
  `subject_token_type=ID_TOKEN_TYPE` or `JWT_TOKEN_TYPE` for another kind. A
  refresh token raises `LumoAuthValidationError`.
- LumoAuth sets the audience and the lifetime, so the call has no argument
  for them. An answer that is not a transaction token raises
  `LumoAuthValidationError`.
- An agent makes the same call as itself:
  `agent.request_transaction_token(subject_token, purpose=...)`.
- `verify_transaction_token(token, *, issuer=None, custom_domain=None)` checks
  the header type `txn_token+jwt`, the signature with the organization's keys,
  the issuer, the audience (the issuer followed by `/txn`) and the times. It
  returns `TransactionTokenClaims` or raises `LumoAuthTokenError`. No check can
  be switched off.
- A transaction token is not an access token. `verify_access_token()` raises
  for a transaction token, and `verify_transaction_token()` raises for an
  access token. Send it in a header of its own, such as `Txn-Token`, and never
  as a bearer token.
- The API errors are `invalid_request` (transaction tokens are not switched
  on), `unauthorized_client` (the application has no token exchange) and
  `invalid_scope` (a scope that the subject token does not hold).

### Identity assertions: access to another application without a second consent

With Cross App Access, an application exchanges the user's ID token for an
**identity assertion** (ID-JAG) that names the authorization server of another
application. It presents the assertion there and gets an access token, and the
user sees no second consent screen. LumoAuth can take both roles, and an
administrator switches each role on for the organization.

```python
client = LumoAuth(client_id="agent-app", client_secret="…", org_id="acme-corp")

# 1. At the identity provider: an assertion for the other authorization server
assertion = client.auth.request_identity_assertion(
    id_token, "https://auth.wiki-app.example.com", scopes=["mcp:read"],
    resource="https://mcp.wiki-app.example.com",
)

# 2. At the organization that the assertion names: an access token
wiki = LumoAuth(client_id="agent-app-at-wiki", client_secret="…", org_id="wiki-app")
tokens = wiki.auth.redeem_identity_assertion(assertion)
```

- `request_identity_assertion(id_token, audience, *, scopes=None, resource=None)`
  returns an `IdentityAssertion` with `assertion`, `expires_in`, `scope` and
  `audience`. The audience is the issuer of the other authorization server,
  exactly as its discovery document publishes it. The SDK sends it unchanged,
  so a trailing slash counts.
- `redeem_identity_assertion(assertion, *, scopes=None, dpop=None)` returns the
  token answer. `scopes` asks for fewer scopes than the assertion carries, and
  `dpop=` binds the access token to a key. The answer has no refresh token:
  when the access token expires, request a new assertion and redeem it.
- An assertion works once and lasts five minutes. The SDK does not cache it and
  does not repeat a redeem call after an error.
- Both calls need a client credential: a client secret, or `client_assertion=`.
  A client without one raises `LumoAuthConfigError` before any request.
- The API errors are `invalid_target` (no policy for the audience),
  `invalid_scope`, `invalid_grant` (a replayed or expired assertion, an unknown
  issuer, or a user who cannot be matched), `unauthorized_client` and
  `access_denied`.

### Private key JWT: sign in without a secret

An agent registered with the **Private key JWT** identity type has no client
secret. Whenever it needs a token, it signs a short-lived JWT (a client
assertion, [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) with its
private key. Only the public key is registered.

```python
from lumoauth import ClientAssertionSigner, LumoAuthAgent

signer = ClientAssertionSigner.generate("ES256", key_id="agent-2026-11")
open("agent-private-key.pem", "w").write(signer.to_pem())   # keep it in your secret store
print(signer.jwks())                                        # paste this into the agent's public keys

agent = LumoAuthAgent(
    client_id="agt_0123456789abcdef",
    private_key=open("agent-private-key.pem").read(),        # or set LUMOAUTH_AGENT_PRIVATE_KEY
    key_id="agent-2026-11",                                  # or set LUMOAUTH_AGENT_KEY_ID
)
agent.authenticate()
```

Every token request carries a new assertion: `iss` and `sub` are the agent ID,
`aud` is the organization's issuer identifier (`{base_url}/orgs/{org_id}/api/v1`,
or the bare domain with `custom_domain=`), `exp` is 60 seconds ahead and `jti` is random.
`ClientAssertionSigner` signs with ES256, ES384, ES512, EdDSA, RS256 to RS512 or
PS256 to PS512. Pass either `client_secret` or `private_key`, not both. Combine
it with `dpop=` to also bind the tokens to a key.

### Workload attestation: sign in with the platform's token

An agent registered with the **Workload** identity type has no secret
either. Its runtime (GitHub Actions, AWS, Azure, Google Cloud, Kubernetes or
SPIFFE) gives the workload an OIDC token. LumoAuth checks that token against
the identity registered on the agent and issues a short-lived access token
for the agent.

```python
import os

import requests
from lumoauth import LumoAuth

AGENT_ID = "agt_0123456789abcdef"
AUDIENCE = f"https://app.lumoauth.dev/orgs/acme-corp/api/v1/agents/{AGENT_ID}"


def github_oidc_token() -> str:
    """A new OIDC token of the GitHub Actions job, for the agent's audience."""
    answer = requests.get(
        os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"],
        params={"audience": AUDIENCE},
        headers={"Authorization": f"Bearer {os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']}"},
        timeout=10,
    )
    answer.raise_for_status()
    return answer.json()["value"]


lumo = LumoAuth(org_id="acme-corp")   # no credential needed
result = lumo.agents.attest(AGENT_ID, github_oidc_token(), scopes=["orders:read"])

api = LumoAuth(org_id="acme-corp", token_provider=lambda: result.access_token)
```

- `result` is a `WorkloadAttestation`: `access_token`, `token_type`,
  `expires_in` (900 seconds), `scope` and `scopes`, and `identity` (the
  verified workload: `provider`, `subject`, `issuer`).
- `scopes` asks for fewer values than the agent's capabilities. Each value
  must be covered by a capability, or LumoAuth answers 400 `invalid_scope`.
  Without it the token carries every capability.
- `dpop=` (a `DpopProofSigner`) binds the token to a key. An agent
  registered with DPoP-bound tokens needs it. With `dpop=`, pass the function
  instead of one token: `attest(AGENT_ID, github_oidc_token, dpop=signer)`.
  When LumoAuth asks for a DPoP nonce, it has already used the first OIDC
  token, so the SDK's retry needs a new one; a token given as a string is
  sent again and refused.
- The request carries no credential of the client: the OIDC token is the
  proof. A refused token raises `LumoAuthAuthenticationError` with the code
  `attestation_rejected`. LumoAuth gives this one answer for an unknown
  agent, an inactive agent and a token that failed verification.
- Each token counts against the agent's budget. A spent budget raises
  `LumoAuthBudgetExceededError`.
- LumoAuth accepts each OIDC token once. Fetch a new one for every
  attestation: a token file that the platform has not renewed yet, such as
  a Kubernetes projected token, is refused the second time. Attest again
  before the access token expires.

### DPoP-bound tokens

[DPoP](https://www.rfc-editor.org/rfc/rfc9449) (RFC 9449) binds a token to a
key that the agent holds. A stolen token is then useless without the key. An
MCP server registered with "Require DPoP" accepts only such tokens.

```python
from lumoauth import LumoAuthAgent
from lumoauth.dpop import DpopKey

key = DpopKey.generate()                      # ES256 (P-256); DpopKey.generate("EdDSA") for Ed25519
open("dpop.pem", "w").write(key.to_pem())     # keep it between runs, or use dpop=True for an ephemeral key

agent = LumoAuthAgent(dpop=DpopKey.from_pem(open("dpop.pem").read()))
agent.authenticate()
print(agent.token_type)                       # "DPoP"

cred = agent.get_mcp_credential("https://mcp.example.com/mcp")
headers = cred.headers("POST", "https://mcp.example.com/mcp")
# {"Authorization": "DPoP <token>", "DPoP": "<proof with ath>"}
requests.post("https://mcp.example.com/mcp", headers=headers, json=body)
```

- The client-credentials sign-in, every MCP token exchange and every request
  that the agent makes to LumoAuth's own API carry a DPoP proof. The proof
  names the method (`htm`), the URL without its query (`htu`), the time
  (`iat`), a fresh `jti`, and the hash of the token (`ath`) when a token is
  sent with it.
- When LumoAuth answers `use_dpop_nonce` with a `DPoP-Nonce` header, the SDK
  retries once with that nonce and remembers the latest nonce for each
  origin.
- `agent.token_type` and `McpToken.token_type` are `"DPoP"` for a bound
  token and `"Bearer"` otherwise. A bound token travels as `Authorization:
  DPoP …`, never as `Bearer`.
- Call `headers()` once per request. A proof is good for one request only.
- For an endpoint that the SDK does not wrap,
  `agent.dpop_headers("POST", url)` gives the `Authorization` and `DPoP`
  headers for the agent's own token, and `agent.dpop_proof("POST", url)`
  gives a bare proof. Workload attestation takes a signer:
  `client.agents.attest(..., dpop=signer)`.
- On a plain `LumoAuth` client, pass a signer to the token-endpoint flows:
  `client.auth.client_credentials(..., dpop=signer)`,
  `client.auth.token_exchange(..., dpop=signer)` and
  `client.mcp.get_token(..., dpop=signer)`.

DPoP needs the `cryptography` package: `pip install "lumoauth[dpop]"`.

### Verify a LumoAuth token in your MCP server

An MCP server, or any API, that receives a LumoAuth access token verifies it
locally. No call to LumoAuth is needed for each request: the SDK fetches the
organization's signing keys once and caches them.

```python
from lumoauth import verify_access_token

claims = verify_access_token(token, issuer="https://app.lumoauth.dev/orgs/acme-corp/api/v1",
                             resource="https://mcp.example.com/mcp")
if not claims.has_scope("tools:read"): ...
```

- `issuer` is the organization issuer, `{base_url}/orgs/{org}/api/v1`. The
  SDK reads `{issuer}/.well-known/openid-configuration` for the `jwks_uri`
  and caches the keys for at most 10 minutes. An unknown `kid` causes one more
  read, at most once in 30 seconds.
- When the keys cannot be read, the SDK uses the old keys until one hour after
  the last read that worked. After that it raises `LumoAuthTokenError` with the
  code `TOKEN_KEYS_UNAVAILABLE`. It tries again after 30 seconds.
- For an organization on its own domain, pass `custom_domain="auth.acme.com"`
  and leave `issuer` out. The issuer is then the bare domain, and the SDK
  reads the discovery document below `https://auth.acme.com/api/v1`. See
  [Use a custom domain](#use-a-custom-domain).
- `resource` is your server's resource URI. The token's `aud` must contain it.
- The checks: the signature (RS256, PS256 or ES256 against the JWKS), the
  `typ` header (`at+jwt`), `iss`, `aud`, `exp` and `nbf` (60 seconds of
  leeway by default), and `sub`. A test token (`token_use: "test"`) is
  refused. `alg: none` and HMAC algorithms are refused. An RSA key must have
  2048 to 8192 bits.
- A token with a `cnf` claim but no `jkt` raises the code
  `TOKEN_UNSUPPORTED_BINDING`. It is bound to something that the SDK cannot
  check, such as a client certificate.
- `AccessTokenClaims` has `sub`, `scopes`, `has_scope()`, `has_scopes()`,
  `missing_scopes()`, `is_agent`, `agent_id`, `roles`, `capabilities`,
  `has_capability()`, the delegation chain (`act`, `act_chain`, `actor`,
  `is_delegated`), `cnf`, `is_dpop_bound`, `exp`, `nbf`, `jti`, the raw
  `claims` and `header` dicts, and `token`, the verified token itself.
- Every failure raises `LumoAuthTokenError`. Its `code` is stable:
  `TOKEN_EXPIRED`, `TOKEN_WRONG_AUDIENCE`, `TOKEN_WRONG_ISSUER`,
  `TOKEN_WRONG_TYPE`, `TOKEN_BAD_SIGNATURE`, `TOKEN_UNKNOWN_KEY`,
  `TOKEN_TEST_TOKEN`, `DPOP_REQUIRED`, `DPOP_KEY_MISMATCH`, `DPOP_REPLAYED`
  and more. `www_authenticate` is a ready-made challenge for a 401 answer.

**DPoP-bound tokens.** A token with `cnf.jkt` must arrive as
`Authorization: DPoP …` with a `DPoP` proof. Pass what the request carried,
and the verifier checks the proof: its key matches `cnf.jkt`, its `htm` and
`htu` match the request, its `ath` matches the token, its `iat` is recent,
and its `jti` was not seen before (a process-local replay cache with a
300-second window; pass `replay_cache=` with a `check_and_add(key, ttl)`
method to share one between workers).

```python
from lumoauth import DpopRequest, verify_access_token

claims = verify_access_token(
    token,
    issuer=issuer,
    resource="https://mcp.example.com/mcp",
    dpop=DpopRequest(method=request.method, url=str(request.url),
                     proof=request.headers.get("DPoP"), scheme=scheme),   # scheme: "Bearer" or "DPoP"
    require_dpop=True,      # refuse tokens that are not DPoP-bound
)
```

Hold an `AccessTokenVerifier(issuer, resource, ...)` yourself to control the
JWKS cache (`jwks=` for pinned keys, `fetch=` for your own HTTP) and the replay
cache. The module-level function keeps one verifier per issuer and resource.

The rules of a proof are the same in every LumoAuth SDK:

- `jti` is a string of 16 to 512 characters.
- `iat` is at most 60 seconds ahead of your clock and at most 60 seconds
  behind it. `proof_max_age=` allows an older proof, up to 300 seconds, which
  is LumoAuth's own limit. A higher value raises `LumoAuthConfigError`.
- A `jti` that was seen before with the same key is refused. The replay cache
  keeps each value for `proof_max_age` plus 60 seconds. A proof is refused
  when the cache cannot record it.

**FastAPI.** `require_access_token()` does all of this as a dependency, so
your API accepts LumoAuth access tokens with one line of set-up:

```python
from fastapi import Depends, FastAPI
from lumoauth.fastapi import require_access_token, AccessTokenClaims

app = FastAPI()
auth = require_access_token(audience="https://api.acme.com")   # reads LUMOAUTH_URL and LUMOAUTH_ORG_ID

@app.get("/orders")
def orders(caller: AccessTokenClaims = Depends(auth)):
    return {"sub": caller.sub, "scopes": caller.scopes}
```

- **The audience is required.** `audience` is the Resource URI of this API:
  the value that a client sends as `resource` when it asks for a token, and
  that the token carries in `aud`. For a registered MCP server it is the
  server's Resource URI. Pass it, or set `LUMOAUTH_AUDIENCE`; the option wins.
  Without it, `require_access_token()` raises `LumoAuthConfigError` when the
  application starts. A token for another audience is refused, also when
  LumoAuth signed it. This covers a token for LumoAuth's own API and a token
  for another API of your organization.
- **The issuer** comes from `base_url` and `org_id` (`LUMOAUTH_URL`,
  `LUMOAUTH_ORG_ID`), or from `custom_domain` (`LUMOAUTH_CUSTOM_DOMAIN`). You
  can pass `issuer=` in their place.
- **The checks** run in your process: `typ` is exactly `at+jwt`, the
  algorithm is asymmetric, the signature matches the organization's key set,
  and `iss`, `aud`, `exp` and `nbf` are right (`clock_skew` is at most 60
  seconds). A test token and an opaque token are refused. The dependency never
  asks UserInfo whether a token is valid.
- **DPoP.** A token with `cnf.jkt` must arrive as `Authorization: DPoP …`
  with a proof for this request, at most 60 seconds old and not used before.
  `require_dpop=True` refuses every token that is not DPoP-bound. Behind a
  proxy that changes the host or the scheme, set
  `public_origin="https://api.acme.com"`. The `htu` check then uses that
  origin with the path of the request.
- **Scopes.** `scopes=["orders:write"]` requires those scopes on every
  request. They are compared exactly.
- **The caller.** The dependency returns `AccessTokenClaims`, built from the
  verified claims only: `sub`, `scope`, `scopes`, `client_id`, `is_agent`,
  `agent_id`, `act_chain`, `roles`, `capabilities` and
  `authorization_details`. `caller.token` is the token itself, for a call that
  your API makes as the caller. It is not part of `repr`.

| Answer | When |
|---|---|
| 401, `WWW-Authenticate: Bearer` | The request has no `Authorization` header |
| 401, `WWW-Authenticate: Bearer error="invalid_token"` | The token is refused. The header is `DPoP error="invalid_token"` for a DPoP-bound token. |
| 403, `error="insufficient_scope"` with the scope list | The token lacks a required scope |
| 503, `temporarily_unavailable` | LumoAuth's signing keys cannot be read. No token is accepted meanwhile. |

The body and the header name the error code and nothing more, and they never
repeat the token. The reason is in the `lumoauth.fastapi` log: a refused token
at level `INFO`, with a stable code such as `TOKEN_WRONG_AUDIENCE`, and an
unreadable key set at level `WARNING`. Pass
`resource_metadata="https://api.acme.com/.well-known/oauth-protected-resource"`
when you serve protected resource metadata. The challenge then names it.

The replay cache of DPoP proofs is in the memory of one process. With several
workers, pass `replay_cache=` with a `check_and_add(key, ttl)` method that
they share. Verification needs the `cryptography` package:
`pip install "lumoauth[verify]"`.

### Verify a JIT token in your API

A JIT token is the approval of one [Just-in-Time request](#just-in-time-permissions).
It is not an access token: its header `typ` is `JWT`, its `aud` is the
organization slug, and the approval is in `permissions.authorization_details`.
`verify_access_token()` refuses it. Use `verify_jit_token()`:

```python
from lumoauth import LumoAuthTokenError, verify_jit_token

try:
    approval = verify_jit_token(
        jit_token,
        issuer="https://app.lumoauth.dev/orgs/acme-corp/api/v1",
        caller=claims,   # the verified access token of the same request, optional
    )
except LumoAuthTokenError as err:
    ...  # err.code: JIT_TOKEN_INVALID or JIT_TOKEN_NOT_FOR_CALLER

if not approval.covers("file_access", actions=["read"], identifier="report_2024.pdf"):
    ...  # the approval does not allow this action
```

The checks:

- The signature verifies with a key of the organization's JWKS (RS256 to
  RS512, PS256 to PS512, ES256 to ES512; `kid` required).
- `iss` is the organization's issuer, `aud` is the organization slug (taken
  from the issuer, or from `org_id=`; with `custom_domain=` pass `org_id`),
  `jit` is `true`, and `exp`, `nbf` and `iat` hold with 60 seconds of leeway.
- `permissions` names the agent (`agent_id`) and holds at least one approved
  entry.
- With `caller`: the token's `sub` is the caller's `sub`, and its agent is the
  caller's agent (`act.sub` of a delegated token, else `sub`). An approval
  that an agent got for itself is refused in a call that it makes for a user,
  and the reverse.

`approval.covers()` applies the matching of RFC 9396: the same `type` (or
`*`), every requested action and location (or `*`), and the same
`identifier` (or `*`). The result also has `subject`, `agent_id`, `exp`,
`jti`, `task_id`, `request_id` and `claims`. The token is not checked for
revocation: for an action with consequences, also introspect it, as
[the JIT guide](https://docs.lumoauth.dev/agents/jit#validate-a-jit-token-in-your-api)
describes. `JitTokenVerifier(issuer, *, org_id=None, custom_domain=None,
jwks=None, fetch=None, clock_skew=60)` keeps its own key cache.

### Verify requests from personal agents

A personal agent that uses the
[Personal Agent Protocol](https://personalagentprotocol.org) sends a
`Poppy-Session` header to your API, not to LumoAuth. The SDK forwards the
method, the public URL and the protocol headers of each request to LumoAuth.
LumoAuth then answers who the request is from: the personal agent, its user,
the Session and, for a signed-in request, the account.

The calls authenticate as one of your organization's confidential
applications, with its client ID and secret over HTTP Basic:

- The application's allowed scopes must include `poppy:verify`. Add the
  scope under **Applications**, on the application that your API uses.
- Pass the credentials as `client_id` and `client_secret`, or set
  `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET`.
- These calls never send the client's API key or bearer token.

The [guide to Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify)
describes the endpoints in full.

#### Protect FastAPI routes

> Requires `pip install "lumoauth[fastapi]"`.

`LumoAuthPoppy` gives you a dependency for the routes that personal agents
call. Save this program as `shop.py` and run it with `uvicorn shop:app`.

```python
import os

from fastapi import Depends, FastAPI
from lumoauth import LumoAuth, PoppyVerification
from lumoauth.fastapi import LumoAuthPoppy

app = FastAPI()

lumo = LumoAuth(
    org_id="acme-corp",
    client_id=os.environ["LUMOAUTH_CLIENT_ID"],
    client_secret=os.environ["LUMOAUTH_CLIENT_SECRET"],
)
# The address that personal agents call, for example https://shop.example.com
poppy = LumoAuthPoppy(lumo, public_origin=os.environ["LUMOAUTH_POPPY_PUBLIC_ORIGIN"])
poppy.install(app)

CATALOG = [{"sku": "trail-socks-3", "name": "Trail socks, pack of 3", "price": 18}]
ORDERS = {}  # account id -> list of orders


@app.get("/api/catalog")
def catalog(who: PoppyVerification = Depends(poppy.session())):
    # Signed out or signed in. Store Session state, such as a cart, under who.session.id.
    return {"items": CATALOG, "signed_in": who.signed_in}


@app.get("/api/orders")
def orders(who: PoppyVerification = Depends(poppy.session("orders:read"))):
    # Signed in, and the access token has the scope. who.account.sub is the user's id.
    return {"orders": ORDERS.get(who.account.sub, [])}
```

- **`public_origin` comes from your configuration.** It is the address
  that personal agents call. The helper builds the URL from `public_origin`
  and from the raw path of the request, as the client sent it. It never
  reads the `Host` or `X-Forwarded-*` headers. Behind a proxy that removes a
  path prefix, put the prefix in `public_origin`, for example
  `https://example.com/shop`. A missing `public_origin` raises
  `LumoAuthConfigError` when you create the helper.
- **`poppy.session(required_scope=None, *, resource=None, allow_replay=False)`**
  builds the dependency. `required_scope` is a space-separated string or a
  list. The dependency returns the `PoppyVerification` and also stores it as
  `request.state.poppy`. It does not read the request body.
- **A refusal is relayed unchanged.** When LumoAuth refuses a request, the
  route does not run. The personal agent gets the response that LumoAuth
  wrote for it: its status, each of its headers and its body. `poppy.install(app)`
  registers the handler that sends this response. Call it on every FastAPI
  application that has such routes, including a mounted application.
- **An SDK error is never relayed.** LumoAuth may be unreachable, the
  protocol may be switched off for the organization (LumoAuth then answers
  404), or LumoAuth may answer 401, 403 or 429 about your own application. The
  route does not run, and the personal agent gets `503` with
  `{"error": "temporarily_unavailable", "error_description": "Requests from
  personal agents cannot be verified right now."}` and `Cache-Control:
  no-store`. The cause is logged as a warning on the `lumoauth.fastapi`
  logger and is not sent to the personal agent.
- **Use one dependency per route.** LumoAuth accepts a Session JWT for one
  verification. A service that checks one request in several places passes
  `allow_replay=True`.

A verified `PoppyVerification` has these attributes:

| Attribute | Meaning |
|---|---|
| `active` | `True` for a verified request, `False` for a refusal |
| `client_id`, `client_name` | The personal agent. The `client_id` is what LumoAuth checked. |
| `user_id` | The agent's stable name for its user at your company. It is not an account. |
| `agent_id` | Set when the personal agent runs several agents for one user; otherwise `None` |
| `session` | `PoppySessionInfo(id, sid, is_new, started_at)` |
| `signed_in`, `account` | Whether the request carried a valid access token, and `PoppyAccount(sub, scope, scopes, aud, exp, token_type)` or `None` |
| `version`, `extensions` | The `Poppy-Version` of the request, and its extensions as name and version |
| `raw` | The decoded answer of LumoAuth |

Use `account.sub` to find account data. Never use `user_id` for that,
because the personal agent chose that value.

#### Verify a request without the helper

`client.poppy.verify_request()` works with any framework. Pass the method,
the public URL and the headers of the request. You may pass every header:
the SDK sends only `Poppy-Session`, `Poppy-Version`, `Poppy-Extensions`,
`Authorization` and `DPoP`, so no cookie and no API key leaves your service.

```python
import os

from lumoauth import LumoAuth

lumo = LumoAuth(org_id="acme-corp")  # reads LUMOAUTH_CLIENT_ID and LUMOAUTH_CLIENT_SECRET
PUBLIC_ORIGIN = os.environ["LUMOAUTH_POPPY_PUBLIC_ORIGIN"].rstrip("/")  # for example https://shop.example.com


def handle(method, raw_path, headers):
    """Takes the method, raw path and headers of a request. Returns status, headers and JSON body."""
    who = lumo.poppy.verify_request(
        method,
        PUBLIC_ORIGIN + raw_path,
        headers,
        required_scope="orders:read",
    )
    if not who.active:
        # The response that the personal agent must get, unchanged.
        refusal = who.response
        if refusal.body is None:
            return refusal.status, refusal.headers, None
        return refusal.status, {**refusal.headers, "Content-Type": "application/json"}, refusal.body
    return 200, {"Content-Type": "application/json"}, {"account": who.account.sub}
```

- A refusal is a result with `active=False`. It does not raise. It has
  `error`, `error_description`, `scope` and `response`, a
  `PoppyResponse(status, headers, body)`. Send that response unchanged. When
  `body` is `None`, send no body and no `Content-Type`.
- Any other failure raises: `LumoAuthAuthenticationError` (401),
  `LumoAuthPermissionDeniedError` (403, the application lacks
  `poppy:verify`), `LumoAuthNotFoundError` (404, the protocol is switched
  off), `LumoAuthRateLimitError` (429) or `LumoAuthNetworkError`. These
  errors are about your own application. Answer the personal agent with a
  5xx status and never relay them.
- A 200 answer that is neither a verified result nor a well-formed refusal
  raises `LumoAuthValidationError`. The SDK never returns it as verified.
- Without a client ID and secret, the call raises `LumoAuthConfigError`
  before it sends a request.
- `build_poppy_verify_body(public_origin, method, target, headers, ...)`
  builds the request body without any I/O. It applies the URL rules: it
  removes trailing slashes from the origin, appends the raw path, and drops
  the query. Use it to see what the SDK sends for a request.

In a FastAPI route that calls `poppy.verify(request)` itself,
`poppy_refusal_response(who)` builds the response for a refusal:

```python
from fastapi import Request
from lumoauth.fastapi import poppy_refusal_response

@app.get("/api/cart")
def cart(request: Request):
    who = poppy.verify(request)
    if not who.active:
        return poppy_refusal_response(who)
    return {"session": who.session.id}
```

#### Look up and end a Session

Sometimes you must know the state of a Session when the personal agent sent
no request. The main case is a website that joined a browser to a Session:
ask LumoAuth on each page request.

```python
status = lumo.poppy.get_session_status(who.client_id, who.session.sid)

if status.status != "active":        # "active", "ended" or "unknown"
    ...  # drop the cookie: the browser is a visitor again
elif not status.signed_in:
    ...  # keep the Session, and treat the browser as signed out
```

`get_session_status()` returns `PoppySessionStatus(status, user_id, agent_id,
account, signed_in, last_seen_at)`. An unknown Session is a result with
`status="unknown"`, not an error.

End a Session when your own rules require it, for example after a fraud
signal. The user stays signed in, and the personal agent starts a new Session.

```python
ended = lumo.poppy.end_session(who.client_id, who.session.sid)
# True; False when the Session had ended before
```

An unknown Session raises `LumoAuthNotFoundError`. Both calls raise
`LumoAuthValidationError` for an empty argument, before they send a request.

### AAuth cryptographic identity

AAuth extends OAuth 2.1 with a cryptographic identity for the agent. The agent
holds an Ed25519 private key and signs each HTTP request with
[RFC 9421 HTTP message signatures](https://www.rfc-editor.org/rfc/rfc9421).
The tokens that it receives are bound to that key, so a stolen token is
useless without the key.

> Requires `pip install "lumoauth[aauth]"`.

**1. Create a key pair once.** Store the private key securely. Publish the
JWKS at `https://<agent>/.well-known/jwks.json` and register it with the
agent (see [Register the agent](#register-the-agent)).

```python
from lumoauth import AAuthClient

private_pem, jwks = AAuthClient.generate_keypair()   # the JWKS key ID is "key-1"
```

**2. Create a client and request tokens.** You need a resource token from the
target resource, and an agent token. The scope of the auth token comes from
the resource token: LumoAuth ignores the `scope` argument of
`request_authorization()`.

```python
client = AAuthClient(
    agent_identifier="https://my-agent.example.com",
    private_key_pem=open("agent-key.pem").read(),
    org_id="acme-corp",
)

result = client.request_authorization(
    resource_token=resource_tok,
    scope="read write",
    agent_token=agent_tok,
    redirect_uri="https://my-agent.example.com/callback",
)

if result.get("authorization_required"):
    # Send the user to result["auth_url"]. When they return, redeem the code.
    # redirect_uri must match the URI that received the code.
    tokens = client.exchange_code(code, "https://my-agent.example.com/callback", agent_token=agent_tok)
else:
    tokens = result    # pre-approved: the tokens came back directly
```

**3. Call the protected resource.** `signed_request()` sends the token as a
Bearer token and adds the signature headers.

```python
resp = client.signed_request(
    "POST",
    "https://api.example.com/v1/actions",
    auth_token=tokens["auth_token"],
    data={"action": "analyse", "target": "report_q4"},
)
```

**4. Refresh.** A refresh needs a resource token from the same resource as
the original grant. LumoAuth does not rotate the refresh token. The optional
`scope` argument only narrows: a scope outside the grant is refused with
`invalid_scope`.

```python
new_tokens = client.refresh(tokens["refresh_token"], fresh_resource_tok, agent_token=agent_tok)
```

**Discovery.** `client.discover_issuer()` and
`client.discover_resource("https://api.example.com")` fetch the `.well-known`
metadata documents. `client.get_issuer()` returns the AAuth issuer. It is the
`iss` of AAuth tokens and the audience that the agent addresses, for example
in the `aud` of its agent token. The AAuth issuer is always the platform
address, `{base_url}/orgs/{org_id}/api/v1`, also for an organization on its
own domain. See [Use a custom domain](#use-a-custom-domain).

The Python SDK signs AAuth requests and obtains tokens. It does not verify
AAuth tokens on the resource side. It also does not wrap the `exchange`
request type, the consent route, the agent metadata document, the issuer JWKS
or token revocation.

### The generated API client

The namespaces above cover the common calls. For any other route, `client.api`
returns the generated OpenAPI client. It uses the same base URL and
credentials. With a `token_provider`, it asks for the token on each request,
so refreshed agent tokens keep working.

```bash
pip install "lumoauth[api]"
```

```python
client = LumoAuth(api_key="lmk_…", org_id="acme-corp")
client.api   # a configured lumoauth_api_client.ApiClient
```

`client.api` sends requests only to the origin of the base URL. A redirect to
another origin raises `LumoAuthNetworkError`, also with an older release of the
generated client. A path parameter that is `.` or `..` raises
`LumoAuthValidationError`.

Without the extra, `client.api` raises `LumoAuthConfigError`.

## Errors

Every failure raises a subclass of `LumoAuthError`. Catch the class that you
care about.

```
LumoAuthError                        .message, .code
├── LumoAuthApiError                 any non-2xx response: .status_code, .body
│   ├── LumoAuthAuthenticationError  401, or the body code invalid_client: the credential is missing, invalid or expired
│   ├── LumoAuthPermissionDeniedError 403, or the body code unauthorized_client or access_denied: not allowed; .required_scopes
│   ├── LumoAuthNotFoundError        404: the resource does not exist
│   └── LumoAuthRateLimitError       429: too many requests; .retry_after (seconds)
│       ├── LumoAuthBudgetExceededError the body code budget_exceeded (429): the agent's budget is used up
│       ├── LumoAuthLimitExceededError the body code limit_exceeded (429): the use would pass a limit of the organization; .limit
│       └── LumoAuthTooManyPendingApprovalsError the body code too_many_pending_approvals (429); .scope, .max_pending, .pending
├── LumoAuthValidationError          bad input, or a response of the wrong shape; .issues
│   └── LumoAuthTokenError           an access token or DPoP proof failed local verification; .code says why
├── LumoAuthConfigError              missing or invalid configuration
├── LumoAuthNetworkError             no HTTP response (DNS, TLS, timeout)
├── LumoAuthApprovalDeniedError      a person denied an approval
├── LumoAuthApprovalTimeoutError     nobody answered an approval in time
└── LumoAuthApprovalNotDeliveredError no push prompt was sent; .reason, .task_id
```

- `code` is the `code` or `error` field of the response body when it has one.
  Otherwise it is the class default, such as `PERMISSION_DENIED`.
- The SDK never retries a request by itself: a 429 raises at once.
  `retry_after` comes from the `Retry-After` header, as a number of seconds or
  as an HTTP date (then the seconds until that date). It is `None` when the
  answer has no such header.
- A 429 whose body code is `budget_exceeded` raises
  `LumoAuthBudgetExceededError`: a limit of the agent's budget is reached.
  `retry_after` is the number of seconds until the spent window starts again.
  The class is a `LumoAuthRateLimitError`, so an `except
  LumoAuthRateLimitError` clause catches it too.
- A 429 whose body code is `limit_exceeded` raises
  `LumoAuthLimitExceededError`: a request for an approval or a redemption
  would pass a limit that the organization set. `limit` is the limit object of the
  answer. `retry_after` is the `retry_after` of the body, else the header,
  and `None` for a limit per task.
- A 429 whose body code is `too_many_pending_approvals` raises
  `LumoAuthTooManyPendingApprovalsError`, with `scope`, `max_pending` and
  `pending`. Both classes are a `LumoAuthRateLimitError`, and their message is
  the server's description.
- Six body codes choose the class whatever the HTTP status is. The OAuth
  endpoints answer the first three with `400` or `401` (RFC 6749 §5.2):
  `invalid_client` raises `LumoAuthAuthenticationError`,
  `unauthorized_client` and `access_denied` raise
  `LumoAuthPermissionDeniedError`, `budget_exceeded` raises
  `LumoAuthBudgetExceededError`, `limit_exceeded` raises
  `LumoAuthLimitExceededError`, and `too_many_pending_approvals` raises
  `LumoAuthTooManyPendingApprovalsError`. `status_code` keeps the status. The polls of
  the device and CIBA grants raise `LumoAuthApprovalDeniedError` for
  `access_denied` instead.
- `message` comes from `error_description`, `message`, `detail` or `error`.
- `body` is the decoded response body.

```python
import time
from lumoauth import LumoAuthPermissionDeniedError, LumoAuthRateLimitError

try:
    client.permissions.list()
except LumoAuthRateLimitError as err:
    time.sleep(err.retry_after or 1)
except LumoAuthPermissionDeniedError as err:
    if err.required_scopes:
        print("Sign the user in again with these scopes:", err.required_scopes)
    else:
        print("Not allowed:", err.message)
```

**Missing scopes.** When a route needs a scope that the token lacks, LumoAuth
answers with HTTP 403 and this body:

```json
{"error": "forbidden", "message": "Insufficient scope: …", "status": 403,
 "details": {"required_scopes": ["authz:read"], "granted_scopes": ["…"]}}
```

The SDK raises `LumoAuthPermissionDeniedError`. Its `required_scopes` is
`["authz:read"]` and its `code` is `forbidden`. For any other 403,
`required_scopes` is an empty list.

**Redirects.** The SDK follows a redirect only to the origin (scheme, host
and port) of the request, and at most five times. A redirect to another
origin raises `LumoAuthNetworkError`, and the SDK sends no second request,
because the headers and the body of a request can hold a credential.

**Size and time of an answer.** An answer has at most 32 MiB, counted after
decompression. For discovery documents, key sets and AAuth metadata the limit is
1 MiB. The timeout covers the whole answer with its body. Otherwise the SDK
raises `LumoAuthNetworkError`. The answers of `client.api` have no size limit.

**Proxies and `~/.netrc`.** The SDK uses the proxies and the CA bundle that the
environment names. It never uses an entry of `~/.netrc` or the `auth` of a
`requests` session in place of its own credential.

**Compatibility with older code.** Earlier releases raised built-in
exceptions. To keep old `except` clauses working:

- `LumoAuthApiError` is also a `RuntimeError`.
- `LumoAuthConfigError` and `LumoAuthValidationError` are also a `ValueError`.
- `LumoAuthNetworkError` is also a `ConnectionError`.

## API reference

### `LumoAuth`

```python
LumoAuth(*, api_key=None, base_url=None, org_id=None, token_provider=None,
         timeout=30, skip_cert_validation=False, client_id=None, client_secret=None,
         custom_domain=None)
```

#### `client.auth`

| Method | What it does | Credential |
|---|---|---|
| `authorization_url(*, client_id=None, redirect_uri=None, scope="openid profile email", state=None, response_type="code", code_challenge=None, code_challenge_method=None, prompt=None, access_type=None, extra=None, request_uri=None, authorization_details=None)` | Builds the URL for the authorization-code flow; with `request_uri` it carries only `client_id` and `request_uri`. `client_id` defaults to the configured one | none (no request) |
| `push_authorization_request(params, *, client_id=None, client_secret=None, client_assertion=None, client_attestation=None, client_auth_method="client_secret_basic", dpop=None)` | RFC 9126 pushed authorization request; `params` are the authorization parameters or a signed `request`; returns `PushedAuthorizationRequest` (`request_uri`, `expires_in`, `raw`) | [client authentication](#client-authentication-of-an-application) |
| `exchange_code(code, redirect_uri, *, client_id, client_secret=None, code_verifier=None, dpop=None, client_assertion=None, client_attestation=None, authorization_details=None)` | Exchanges an authorization code for tokens | form body; or `private_key_jwt` / attestation |
| `refresh_token(refresh_token, *, client_id, client_secret=None, scopes=None, dpop=None, client_assertion=None, client_attestation=None, authorization_details=None)` | Refreshes an access token | the same |
| `client_credentials(client_id, client_secret=None, scopes=None, dpop=None, *, client_assertion=None, resource=None, client_attestation=None)` | Client-credentials grant; `dpop` (a `DpopProofSigner`) makes the token DPoP-bound; `resource` (RFC 8707) becomes the token's `aud`; one of `client_secret`, `client_assertion` (a JWT, a `ClientAssertionSigner` or a function) and `client_attestation` | form body, or the attestation headers |
| `token_exchange(subject_token, *, actor_token=None, audience=None, scopes=None, subject_token_type=ACCESS_TOKEN_TYPE, actor_token_type=ACCESS_TOKEN_TYPE, resource=None, dpop=None, client_id=None, client_secret=None, client_assertion=None, client_auth_method="client_secret_basic", client_attestation=None)` | RFC 8693 token exchange; `resource` becomes `aud`; `dpop` binds the new token; `client_id` with `client_secret` or `client_assertion` authenticates an application | form body, or HTTP Basic |
| `request_transaction_token(subject_token, *, purpose=None, scopes=None, subject_token_type=ACCESS_TOKEN_TYPE, client_id=None, client_secret=None, client_assertion=None, client_auth_method="client_secret_basic", client_attestation=None, dpop=None)` | Exchanges the token of an incoming request for a transaction token; returns `TransactionToken` (`token`, `expires_in`, `issued_token_type`) | [client authentication](#client-authentication-of-an-application) |
| `request_identity_assertion(id_token, audience, *, scopes=None, resource=None, client_id=None, client_secret=None, client_assertion=None, client_auth_method="client_secret_basic", client_attestation=None)` | Exchanges the user's ID token for an identity assertion (ID-JAG) for another authorization server; returns `IdentityAssertion` (`assertion`, `expires_in`, `scope`, `audience`) | a client credential |
| `redeem_identity_assertion(assertion, *, scopes=None, client_id=None, client_secret=None, client_assertion=None, client_auth_method="client_secret_basic", client_attestation=None, dpop=None)` | Presents an identity assertion at this organization; returns the token answer, with `refresh_token` always `None` | a client credential |
| `revoke(token, *, token_type_hint=None, client_id=None, client_secret=None, client_assertion=None, client_attestation=None)` | Revokes an access or refresh token | form body; or `private_key_jwt` / attestation |
| `introspect(token, *, token_type_hint=None, client_id=None, client_secret=None, client_assertion=None, client_attestation=None, client_auth_method="client_secret_basic")` | RFC 7662 introspection; returns `TokenIntrospection` (`active`, `scope`, `scopes`, `client_id`, `sub`, `username`, `token_type`, `exp`, `iat`, `nbf`, `iss`, `aud`, `audiences`, `jti`, `act`, `raw`); `active=False` is a result, not an error | [client authentication](#client-authentication-of-an-application) |
| `device_authorization(*, client_id=None, scope=None, resource=None, client_secret=None, client_assertion=None, client_attestation=None, client_auth_method="client_secret_basic")` | Starts the RFC 8628 device grant; returns `DeviceAuthorization` (`device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `interval`, `raw`) | public `client_id`, or [client authentication](#client-authentication-of-an-application) |
| `poll_device_token(device_code, *, interval=None, expires_in=None, client_id=None, …, dpop=None, cancel=None, sleep=None, clock=None)` | Polls the token endpoint until the person answered (`slow_down` adds 5 s); returns the tokens; raises `LumoAuthApprovalDeniedError` or `LumoAuthApprovalTimeoutError` | the same |
| `backchannel_authorize(*, login_hint=None, id_token_hint=None, login_hint_token=None, scope="openid", binding_message=None, requested_expiry=None, acr_values=None, client_id=None, …)` | Starts an OpenID CIBA request (poll mode); returns `BackchannelAuthorization` (`auth_req_id`, `expires_in`, `interval`, `raw`) | [client authentication](#client-authentication-of-an-application) |
| `poll_backchannel_token(auth_req_id, *, interval=None, expires_in=None, client_id=None, …, dpop=None, cancel=None, sleep=None, clock=None)` | Polls with the CIBA grant until the user answered; the rules and errors of `poll_device_token` | the same |
| `register_client(metadata, *, initial_access_token=None)` | RFC 7591 registration; returns `ClientRegistration` (`client_id`, `client_secret`, `registration_access_token`, `registration_client_uri`, `client_secret_expires_at`, `client_id_issued_at`, `metadata`; the two secrets are not in the `repr`) | initial access token, else the API key, else none |
| `get_client_configuration(client_id, registration_access_token=None)` | RFC 7592 read of the stored metadata; takes a `ClientRegistration` too | registration access token |
| `client_attestation_headers(attestation, instance_key, *, alg=None, challenge=None, client_id=None)` | The `OAuth-Client-Attestation` and `OAuth-Client-Attestation-PoP` headers for one request (a new proof for the issuer). Needs `cryptography` | none (no request) |
| `create_request_object(params, *, key, alg=None, kid=None, client_id=None, lifetime=300)` | Signs a JAR request object (`typ` `oauth-authz-req+jwt`, `aud` = the issuer); send it as `request` to `push_authorization_request`. Needs `cryptography` | none (no request) |
| `verify_authorization_response(response, *, client_id=None, expected_state=None, now=None)` | Verifies a JARM `response` (signature, `alg`, `iss`, `aud`, `exp`, `state`); returns `AuthorizationResponse` (`code`, `state`, `iss`, `error`, `error_description`, `params`, `claims`, `ok`); raises `LumoAuthTokenError` (`RESPONSE_*`) | none (reads the organization's keys) |
| `verify_id_token(token, *, client_id=None, nonce=None, now=None)` | Verifies the ID token of a sign-in; returns `IdTokenClaims`; raises `LumoAuthTokenError` (`ID_TOKEN_*`) | none (reads the organization's keys) |
| `end_session_url(*, id_token_hint=None, post_logout_redirect_uri=None, state=None)` | Builds the OpenID Connect end-session URL (RP-initiated logout). Send the browser there to end the LumoAuth session | none (no request) |
| `userinfo(access_token=None, *, dpop=None)` | OpenID Connect UserInfo; with `dpop` the token goes out with the DPoP scheme and a proof | bearer or DPoP token |

#### `client.permissions`

| Method | What it does | User token scope |
|---|---|---|
| `check(permission, context=None, *, user_id=None, agent_id=None)` | `True` when the principal holds the permission | none |
| `check_detailed(permission, context=None, *, user_id=None, agent_id=None)` | The full decision `dict` | none |
| `check_bulk(permissions, context=None, *, user_id=None, agent_id=None)` | `results` maps each slug to a `bool` | none |
| `check_any(...)`, `check_any_detailed(...)` | At least one permission is held | none |
| `check_all(...)`, `check_all_detailed(...)` | Every permission is held | none |
| `list()` | Every permission that the caller holds | `authz:read` |
| `list_slugs()` | The same, as a `set` of slugs | `authz:read` |

`user_id` (a LumoAuth user UUID) or `agent_id` asks about another subject and
needs `authz:check`. Passing both raises `LumoAuthValidationError`.

#### `client.zanzibar`

| Method | What it does |
|---|---|
| `check(object, relation, subject)` | `True` when the relation exists |
| `check_detailed(object, relation, subject)` | The full decision `dict` |
| `expand(object, relation)` | The tree of subjects that have the relation; needs `authz:check` |
| `is_viewer`, `is_editor`, `is_owner`, `is_member`, `is_admin` `(object, subject)` | `check` with a fixed relation |

#### `client.abac`

| Method | What it does | User token scope |
|---|---|---|
| `check(resource_type, action, resource_id=None, context=None)` | The decision `dict` | `abac:read` |
| `is_allowed(...)` | The decision as a `bool` | `abac:read` |
| `check_bulk(requests, environment=None)` | Up to 100 checks in one request, with one shared environment | `abac:read` |
| `get_my_attributes()` | The caller's attributes | `abac:read` |
| `get_resource_attributes(resource_type, resource_id)` | A resource's attributes | `abac:read` |
| `get_attribute_definitions(type=None)` | Attribute definitions, filtered by `user`, `resource` or `environment` | `abac:read` |
| `set_user_attribute(user_id, attribute_slug, value)` | Sets a user attribute | `abac:write` |
| `set_resource_attribute(resource_type, resource_id, attribute_slug, value)` | Sets a resource attribute | `abac:write` |

#### `client.agents`

| Method | What it does |
|---|---|
| `ask(action, context=None, *, traceparent=None)` | Ask API decision `dict`; `traceparent` is sent as the W3C header |
| `is_allowed(action, context=None)` | The decision as a `bool` |
| `me()` (alias `get_current()`) | `identity`, `capabilities` and `workspace` |
| `authorize_mcp_tool(server_id, tool)` | Asks whether the calling agent may run a tool on a registered MCP server; returns `AgentMcpToolDecision`, with `allowed=False` for a deny |
| `register(name, *, client_id, description=None, capabilities=None, jwks_uri=None)` | Creates or updates an agent record; a user token needs `admin:agents:write` |
| `list_connections()` | The token vault connections that the calling agent may use: `connection_id`, `name`, `provider`, `provider_label`, `grant_mode`, `scopes`, `user_delegated`, `machine_grant_status`, `linked_users` |
| `get_connection_token(connection_id, *, user_id=None)` | A live third-party token of a connection; returns `ConnectionToken` (`access_token` not in the `repr`, `token_type`, `expires_at`, `expires_at_datetime`, `scopes`, `raw`) |
| `attest(agent_id, attestation_token, *, scopes=None, dpop=None)` | Workload attestation: exchanges the workload's OIDC token (or a function that fetches a new one per attempt) for an access token of the agent and returns `WorkloadAttestation` (`access_token`, `token_type`, `expires_in`, `scope`, `scopes`, `identity`, `raw`). Sends no credential of the client |
| `info()` | The userinfo claims of the agent |
| `capabilities()` | The agent's capability slugs |
| `budget()` | The agent's budget policy (`{}` when none) |
| `report_usage(tokens=0, cost_usd=0.0)` | Reports model usage of the calling agent; returns `recorded` and `budget` |
| `report_tool_calls(calls)` | Sends tool-call receipts (`ToolCallReceipt` or mappings) in requests of 50; returns the number recorded |
| `start_enrollment(capabilities, *, key, name=None, host="other", host_label=None, delegation=False)` | Starts an enrollment by code for a new key; returns `EnrollmentStart`. No credential |
| `poll_enrollment(enrollment_code)` | Asks once whether the enrollment was approved; returns `EnrollmentResult` or `EnrollmentPending`. No credential |

#### `client.approvals`

| Method | What it does |
|---|---|
| `create(*, task_id, reason, on_behalf_of=None, impact="medium", meta=None, authorization_details=None, expires_in=None)` | Creates a request; the result contains `approval_token`, `delivery`, `approval_url` and `max_uses`, or the status `email_fallback_sent` and no token. Without `on_behalf_of`, LumoAuth asks the owner of the agent |
| `get_status(token)` | The current status `dict`, with `max_uses`, `uses_remaining` and `redeemable_until` when LumoAuth answers them |
| `redeem(token, *, call=None, call_sha256=None, amount=None, currency=None)` | Redeems one use right before the action; returns `ApprovalRedemption` only for 200 with `redeemed: true`, raises in every other case, and is never repeated by the SDK. `require()` makes this call by itself |
| `wait(token, *, poll_interval_s=1.5, timeout_s=None)` | Polls until the status is no longer `pending`, for 125 seconds by default |
| `require(*, task_id, reason, on_behalf_of=None, impact="medium", meta=None, authorization_details=None, expires_in=None, call=None, redeem=True, on_created=None, poll_interval_s=1.5, timeout_s=None)` | Creates the request, waits and redeems one use; returns an `ApprovalResult` with `redemption` only for an approval, and raises for every other outcome (see [Human approvals](#human-approvals)). `call` binds the approval to one call, and `redeem=False` switches the redemption off |
| `request_and_wait(*, task_id, reason, on_behalf_of=None, impact="medium", meta=None, authorization_details=None, expires_in=None, call=None, on_created=None, poll_interval_s=1.5, timeout_s=None)` | Creates the request and waits; returns the outcome (`approved`, `denied`, `expired` or `pending`) as an `ApprovalResult`. Check `approved`. It never redeems |

#### `client.jit`

| Method | What it does |
|---|---|
| `create_task(*, name=None, task_type=None, on_behalf_of=None, parent_task_id=None)` | Creates a task; `parent_task_id` names the task that it is a part of |
| `complete_task(task_id)` | Completes a task and revokes its JIT tokens |
| `evaluate_task(task_id, *, user_token=None)` | Reviewer call; runs the risk evaluation of a task, and does not close it |
| `request(task_id, authorization_details, *, justification=None, ttl=300)` | Requests a permission; `ttl` is capped at 900 |
| `get_status(request_id)` | The status of a request |
| `get_token(request_id)` | The token response for an approved request |
| `redeem(*, token=None, grant_id=None, call=None, call_sha256=None, amount=None, currency=None)` | Redeems one use of a JIT grant right before the action, with the JIT token as the credential or with the agent's credential and `grant_id`; returns `JitRedemption` only for 200 with `redeemed: true`, and is never repeated by the SDK |
| `pending()` | Requests that are pending review; a user token with `jit:approve` |

#### `client.delegation`

| Method | What it does |
|---|---|
| `consent_url(*, client_id, redirect_uri, scopes=None, state=None, code_challenge=None)` | Consent URL for an application's `client_id`; with `code_challenge` it carries PKCE S256 (and no `prompt` / `access_type`), without it `prompt=consent` and `access_type=offline` |
| `exchange_code(code, redirect_uri, *, client_id, client_secret=None, code_verifier=None)` | Redeems the consent code as the application |
| `refresh_user_token(refresh_token, *, client_id, client_secret=None)` | Refreshes the user's token |
| `exchange(subject_token, actor_token, scopes=None, *, resource=None, dpop=None, subject_token_type=ACCESS_TOKEN_TYPE)` | Creates a delegated token. `subject_token_type` is `JWT_TOKEN_TYPE` for the token of an outside identity provider |
| `revoke(token, *, token_type_hint="refresh_token", client_id=None, client_secret=None)` | Revokes a delegation |
| `parse_actor_chain(token)`, `get_subject(token)` *(static)* | Read the `act` chain and `sub` of a JWT |

#### `client.poppy`

These calls authenticate with HTTP Basic (`client_id` and `client_secret`),
never with the API key or the token. The application needs the
`poppy:verify` scope.

| Method | What it does |
|---|---|
| `verify_request(method, url, headers, *, required_scope=None, resource=None, allow_replay=False)` | Asks LumoAuth who a request of a personal agent is from. `url` is the public URL; `headers` is a mapping or a list of pairs, of which only the five protocol headers are sent. Returns `PoppyVerification`, with `active=False` and the `response` to relay for a refusal |
| `get_session_status(personal_agent, sid)` | Looks a Session up; returns `PoppySessionStatus(status, user_id, agent_id, account, signed_in, last_seen_at)` with `status` `"active"`, `"ended"` or `"unknown"` |
| `end_session(personal_agent, sid)` | Ends a Session; returns `True`, or `False` when the Session had ended before; an unknown Session raises `LumoAuthNotFoundError` |

| Name | What it is |
|---|---|
| `PoppyVerification` | Frozen dataclass: `active`; for a verified request `client_id`, `client_name`, `user_id`, `agent_id`, `session`, `signed_in`, `account`, `version`, `extensions`; for a refusal `error`, `error_description`, `scope`, `response`; and `raw` |
| `PoppySessionInfo` | `id` (integer), `sid`, `is_new`, `started_at` |
| `PoppyAccount` | `sub`, `scope` (string), `scopes` (tuple), `aud` (tuple), `exp` (integer), `token_type`, and `has_scope(scope)` |
| `PoppyResponse` | The response to relay for a refusal: `status`, `headers` (dict of string to string), `body` (dict or `None`) |
| `build_poppy_verify_body(public_origin, method, target, headers, *, required_scope=None, resource=None, allow_replay=False)` | Pure function that builds the JSON body of `verify_request` from a public origin, a method, a raw request target and the headers |
| `POPPY_FORWARDED_HEADERS` | The five header names that the SDK sends to LumoAuth |

#### `client.mcp` and `client.api`

| Member | What it does |
|---|---|
| `mcp.get_token(server_id, *, subject_token=None, dpop=None)` | Token exchange for an MCP server, with `server_id` (its https URL) as `resource`; returns the token string; `dpop` makes it DPoP-bound |
| `mcp.exchange(server_id, *, subject_token=None, dpop=None)` | The same exchange; returns `McpToken(access_token, token_type, expires_in, scope, resource)` whose `headers(method, url)` builds the request headers |
| `mcp.authorize_tool(server_id, subject_type, subject_id, tool)` | Per-tool check for an MCP server, made with the server's own `mcp:authorize` token; returns `McpToolDecision`, with `allowed=False` for a deny |
| `api` | The generated OpenAPI client; needs `lumoauth[api]` |

### `LumoAuthAgent`

```python
LumoAuthAgent(base_url=None, org_id=None, client_id=None, client_secret=None,
              skip_cert_validation=False, dpop=None, private_key=None, key_id=None,
              issuer=None, custom_domain=None, profile=None, home=None,
              traceparent_provider=None, report_usage_automatically=None, api_key=None)
```

`dpop` is `True` (ephemeral ES256 key), a `DpopKey` or a `DpopProofSigner`.

| Member | What it does |
|---|---|
| `authenticate(scopes=None)` | Client-credentials sign-in; returns `True`, raises when the sign-in fails |
| `ensure_authenticated()` | Signs in again when the token is missing or about to expire; returns `True` or raises |
| `authentication` | How the agent authenticates: `api_key`, `enrollment`, `private_key_jwt`, `client_secret` or `none` |
| `access_token`, `token_type`, `token_scopes`, `agent_info` | Current token, its type (`Bearer` or `DPoP`), granted scopes and cached userinfo |
| `get_agent_info()` | Identity, capabilities and budget from userinfo |
| `has_capability(capability)` | `True` when the agent has the capability |
| `get_budget_status()`, `is_budget_exhausted()` | Budget policy, and whether today's budget is used up |
| `ask(action, context=None, *, traceparent=None)`, `is_allowed(...)` | Ask API |
| `get_identity()` | `GET /agents/me` |
| `track_usage(usage, cost_usd=0.0)`, `flush_usage()`, `reports_usage_automatically` | Usage tracking, off by default: adds a token count or a model answer to the pending total; reports the total now; whether tracking is on |
| `report_usage(tokens=0, cost_usd=0.0)` | Reports usage now, with or without usage tracking |
| `report_tool_calls(calls)` | Sends tool-call receipts (`ToolCallReceipt` or mappings); returns the number recorded |
| `start_user_authorization(authorization_details, *, login_hint=None, id_token_hint=None, binding_message=None, requested_expiry=None, requested_ttl=None)` | Starts an agent's request to a user; returns `BackchannelAuthorization` |
| `poll_user_authorization(auth_req_id)` | Asks once; returns `UserAuthorization` or `UserAuthorizationPending`, raises for a denial or an expired request |
| `require_user_authorization(authorization_details, *, login_hint=None, id_token_hint=None, binding_message=None, requested_expiry=None, requested_ttl=None, on_pending=None)` | Starts the request and waits; returns `UserAuthorization` only after an approval |
| `request_transaction_token(subject_token, *, purpose=None, scopes=None, subject_token_type=ACCESS_TOKEN_TYPE)` | A transaction token, requested as the agent; returns `TransactionToken` |
| `token_for_user(subject_token, *, scope=None, resource=None)` | Exchanges the token of a user of your identity provider for a LumoAuth token with the agent as the actor; returns `UserToken` |
| `authorize_mcp_tool(server_id, tool)` | Asks whether this agent may run a tool on a registered MCP server; returns `AgentMcpToolDecision` |
| `list_connections()` | The token vault connections that this agent may use (no secrets) |
| `get_connection_token(connection_id, *, user_id=None)` | A third-party access token from the token vault; returns `ConnectionToken` |
| `api_request(method, endpoint, *, data=None, json=None, params=None, timeout=30, allowed_origins=None)` | Authenticated request to LumoAuth or to a listed origin; returns `requests.Response` |
| `register(name, description=None, capabilities=None, jwks_uri=None)` | Creates or updates the agent record |
| `get_mcp_token(mcp_server_id)` | MCP token bound to the server's https URL, or `None` (deprecated, with a `FutureWarning`) when the exchange fails; DPoP-bound when the agent has `dpop`. Prefer `get_mcp_credential()` |
| `get_mcp_credential(mcp_server_id)` | The same exchange as an `McpToken` (`token_type`, `expires_in`, `headers(method, url)`); raises on failure |
| `dpop`, `dpop_headers(method, url, *, access_token=None)`, `dpop_proof(method, url, *, access_token=None)` | The agent's `DpopProofSigner`; `Authorization: DPoP` plus a `DPoP` proof for one request; a bare proof |
| `jit`, `delegation`, `mcp`, `approvals` | The same namespaces as on `LumoAuth`, with the agent's token |

### `JITContext`

```python
JITContext(agent, *, delegated_token=None)
```

| Method | What it does |
|---|---|
| `delegate_on_behalf_of(user_token)` | Exchanges the user's token so that later calls act for the user; raises when LumoAuth refuses |
| `create_task(*, name=None, task_type=None, on_behalf_of=None, parent_task_id=None)` | Creates the task; returns its ID. `parent_task_id` names the task that this task is a part of; `jit.parent_task_id` holds the recorded parent |
| `request_permission(authorization_details, *, justification=None, ttl=300, wait_for_approval=True, poll_interval=5, poll_timeout=300)` | Requests a permission and, by default, waits for review |
| `get_token(request_id)` | Returns the JIT token string; raises `LumoAuthApprovalDeniedError` for a request that this context saw end without an approval |
| `call(jit_token, method, url, *, data=None, timeout=30)` | Calls an API with a JIT token |
| `call_with_escalation(method, url, *, allowed_details=None, allow_details=None, allowed_origins=None, justification=None, data=None, timeout=30)` | Requests a missing permission on 403, when `allowed_details` or `allow_details` allows it, and retries once |
| `evaluate_task(task_id=None, *, user_token=None)` | Reviewer call; runs the risk evaluation of a task, and does not close it |
| `complete_task()` | Completes the task and revokes its JIT tokens |
| `list_pending_requests(*, user_token=None)` | Reviewer call; needs the token of a user with `jit:approve` |

### `DelegationChain`

```python
DelegationChain(agent, *, redirect_uri=None, app_client_id=None, app_client_secret=None)
```

| Member | What it does |
|---|---|
| `get_consent_url(session_id, scopes=None, state=None, *, offline_access=False)` | Builds the consent URL for the application, with PKCE |
| `handle_consent_callback(session_id, authorization_code, *, state=None)` | Redeems the authorization code as the application |
| `set_user_token(session_id, access_token)` | Uses a user token that you already hold, and removes the delegated token of the session |
| `exchange(session_id, scopes=None, *, resource=None)` | Returns a delegated token |
| `request(session_id, method, endpoint, *, data=None, params=None, timeout=30, allowed_origins=None)` | Request with the delegated token to LumoAuth or to a listed origin |
| `delegate_to_sub_agent(session_id, sub_agent_token, scopes=None, *, resource=None)` | Nested delegation |
| `revoke(session_id)`, `revoke_all()` | Revokes the person's refresh token as the application (`True`), or only forgets the session (`False`) |
| `active_sessions`, `has_delegation(session_id)` | Session state |
| `parse_actor_chain(token)`, `get_subject(token)` *(static)* | Inspect a delegated JWT |

### `AAuthClient`

```python
AAuthClient(agent_identifier, private_key_pem, *, base_url=None, org_id=None,
            kid="key-1", skip_cert_validation=False, custom_domain=None, issuer=None)
```

| Method | What it does |
|---|---|
| `generate_keypair()` *(static)* | Returns `(private_pem, jwks)` for a new Ed25519 key |
| `sign_request(method, url, *, body=None, content_type="application/json", agent_token=None, authorization="", signature_key="")` | Returns RFC 9421 signature headers |
| `request_authorization(resource_token, scope, *, agent_token=None, redirect_uri=None, timeout=30)` | Tokens, or `{"authorization_required": True, "auth_url": …, "request_token": …}` |
| `exchange_code(code, redirect_uri, *, agent_token, timeout=30)` | Redeems a consent code |
| `refresh(refresh_token, resource_token, *, scope=None, agent_token, timeout=30)` | Refreshes with a resource token from the same resource. `scope` only narrows |
| `signed_request(method, url, *, auth_token, data=None, timeout=30)` | Signed request with a Bearer token |
| `discover_issuer()`, `discover_resource(resource_url)` | Fetch `.well-known` metadata |
| `get_issuer()` | The AAuth issuer: the constructor's `issuer`, else the platform address built from `base_url` and `org_id`, else (with `custom_domain`) the `issuer` member of the issuer metadata document, read once. Never the custom domain |

`request_authorization()` raises `LumoAuthValidationError` without an
`agent_token`. LumoAuth ignores its `scope` argument: the resource token names
the scope. `sign_request()` does not cover `@query`, so sign only URLs without
a query string.

### `lumoauth.dpop`

| Name | What it does |
|---|---|
| `DpopKey.generate(alg="ES256")` | New P-256 (`ES256`), P-384, P-521 or Ed25519 (`EdDSA`) key |
| `DpopKey.from_pem(pem, password=None)`, `to_pem()` | Load and store the private key |
| `DpopKey.alg`, `public_jwk`, `thumbprint` | The JWS algorithm, the public JWK and its RFC 7638 thumbprint |
| `DpopProofSigner(key=None)` | Signs proofs; without a key it generates one |
| `create_proof(method, url, *, access_token=None, nonce=None)` | One `dpop+jwt` proof: `jti`, `htm`, `htu`, `iat`, `ath` with a token, `nonce` |
| `headers(method, url, access_token=None)` | `{"DPoP": proof}` plus `Authorization: DPoP …` with a token |
| `remember_nonce(url, nonce)`, `nonce_for(url)`, `observe_response(url, headers)` | Nonce memory per origin |

### `lumoauth.verify`

| Name | What it does |
|---|---|
| `verify_access_token(token, *, issuer=None, resource, jwks=None, fetch=None, clock_skew=60, require_dpop=False, dpop=None, replay_cache=None, now=None, custom_domain=None, proof_max_age=60)` | Verifies a LumoAuth access token; returns `AccessTokenClaims` or raises `LumoAuthTokenError`. Pass `issuer`, or `custom_domain` for an organization on its own domain |
| `AccessTokenVerifier(issuer=None, resource=None, *, jwks=None, fetch=None, jwks_uri=None, clock_skew=60, require_dpop=False, replay_cache=None, proof_max_age=60, custom_domain=None)` | A verifier with its own JWKS and replay caches; `verify(token, *, dpop=None)` |
| `AccessTokenClaims` | `sub`, `iss`, `aud`, `exp`, `nbf`, `jti`, `scopes`, `scope`, `has_scope()`, `has_scopes()`, `missing_scopes()`, `is_agent`, `agent_id`, `capabilities`, `has_capability()`, `act`, `act_chain`, `actor`, `is_delegated`, `subject_origin`, `is_external_user`, `cnf`, `dpop_thumbprint`, `is_dpop_bound`, `token_use`, `claims`, `header` |
| `SubjectOrigin` | The claim `subject_origin` of a token for a user of your identity provider: `iss`, `sub` |
| `DpopRequest(method, url, proof, scheme="DPoP", nonce=None)` | What the incoming request carried, for the DPoP check |
| `InMemoryReplayCache`, `ReplayCache` | The default `jti` cache, and the protocol (`check_and_add(key, ttl) -> bool`) for your own |
| `JwksCache(issuer, *, jwks=None, fetch=None, jwks_uri=None, ttl=600)` | Discovery plus JWKS cache. `ttl` is at most 600 seconds. An unknown `kid` causes one more read |
| `verify_jit_token(token, *, issuer=None, org_id=None, custom_domain=None, caller=None, jwks=None, fetch=None, clock_skew=60, now=None)` | Verifies a LumoAuth JIT token; returns `JitTokenClaims` or raises `LumoAuthTokenError` (`JIT_TOKEN_INVALID`, `JIT_TOKEN_NOT_FOR_CALLER`) |
| `JitTokenVerifier(issuer=None, *, org_id=None, custom_domain=None, jwks=None, fetch=None, clock_skew=60)` | A JIT token verifier with its own JWKS cache; `verify(token, *, caller=None)` |
| `verify_transaction_token(token, *, issuer=None, custom_domain=None, jwks=None, fetch=None, clock_skew=60, now=None)` | Verifies a transaction token; returns `TransactionTokenClaims` or raises `LumoAuthTokenError` |
| `TransactionTokenVerifier(issuer=None, *, custom_domain=None, jwks=None, fetch=None, jwks_uri=None, clock_skew=60)` | A transaction token verifier with its own JWKS cache; `verify(token)` |
| `TransactionTokenClaims` | `txn`, `sub`, `iss`, `aud`, `exp`, `iat`, `purp`, `azd`, `req_ctx`, `scopes`, `requesting_workload`, `claims` |
| `JitTokenClaims` | `authorization_details`, `covers(type, *, actions=None, locations=None, identifier=None)`, `subject`, `agent_id`, `exp`, `jti`, `task_id`, `request_id`, `claims` |

### `lumoauth.jar`, `lumoauth.jarm`, `lumoauth.client_attestation`

| Name | What it does |
|---|---|
| `create_request_object(params, *, key, client_id, audience, alg=None, kid=None, lifetime=300, now=None)` | Signs a JAR request object (`typ` `oauth-authz-req+jwt`) |
| `REQUEST_OBJECT_TYP`, `REQUEST_OBJECT_ALGS`, `MAX_REQUEST_OBJECT_LIFETIME` | `oauth-authz-req+jwt`; RS256-RS512, PS256-PS512, ES256-ES512; 600 seconds |
| `AuthorizationResponseVerifier(issuer=None, *, client_id, custom_domain=None, jwks=None, fetch=None, clock_skew=60)` | Verifies JARM responses of one organization for one client; `verify(response, *, expected_state=None, now=None)` returns `AuthorizationResponse` |
| `verify_authorization_response(response, *, client_id, issuer=None, custom_domain=None, expected_state=None, jwks=None, fetch=None, clock_skew=60, now=None)` | The same for one response (also exported from `lumoauth`) |
| `AuthorizationResponse` | Frozen dataclass: `code`, `state`, `iss`, `error`, `error_description`, `params`, `claims`, `ok` |
| `ClientAttestation(attestation, instance_key, *, alg=None, client_id=None, lifetime=60)` | An attestation and the instance key; `pop(audience, *, challenge=None)` signs one proof, `headers(audience, *, challenge=None)` returns both headers; `client_id` is the attestation's `sub` (also exported from `lumoauth`) |
| `ATTESTATION_HEADER`, `ATTESTATION_POP_HEADER`, `ATTESTATION_POP_TYP` | `OAuth-Client-Attestation`, `OAuth-Client-Attestation-PoP`, `oauth-client-attestation-pop+jwt` |

### Helpers

| Name | What it does |
|---|---|
| `require_capability(capability)` | Decorator for `LumoAuthAgent` methods; raises `PermissionError` when the capability is missing |
| `require_approval(agent, *, task_id, reason, on_behalf_of=None, impact="medium", meta=None, authorization_details=None, expires_in=None, call=None, redeem=True, on_created=None, poll_interval_s=1.5, timeout_s=None)` | Asks a person, waits and redeems one use; returns an `ApprovalResult` only for an approval, and raises for every other outcome |
| `request_approval_and_wait(agent, *, task_id, reason, on_behalf_of=None, impact="medium", meta=None, authorization_details=None, expires_in=None, call=None, on_created=None, poll_interval_s=1.5, timeout_s=None)` | Asks a person and waits; returns the outcome as an `ApprovalResult` whose `approved` you check. It never redeems |
| `call_digest(name, arguments=None)` | The digest of one exact call (`call_sha256`): lower-case hex SHA-256 of the RFC 8785 text of `{"arguments": …, "name": …}` |
| `ToolCallReceipt(tool, decision, server_id=None, outcome=None, duration_ms=None, arguments_sha256=None, audit_id=None, occurred_at=<now>, error_code=None, action_id=None, task_id=None, traceparent=None)` | One tool call for `report_tool_calls()`; `ToolCallReceipt.for_call(tool, decision, *, arguments=None, **fields)` stores the digest of the arguments; `to_json()` |
| `arguments_sha256(arguments)` | The hex SHA-256 digest of the canonical JSON of a tool call's arguments |
| `tokens_from_usage(answer)` | The total token count of a model answer of a common shape, or 0 |
| `UserAuthorization`, `UserAuthorizationPending` | The answers of `poll_user_authorization()`: the JIT token with `authorization_details`, `jit_request_id` and `task_id`; or `slow_down` and `description` |
| `TRANSACTION_TOKEN_TYPE`, `TRANSACTION_TOKEN_TYP`, `IDENTITY_ASSERTION_TOKEN_TYPE`, `IDENTITY_ASSERTION_TYP` | The token type URIs and the `typ` header values of transaction tokens and identity assertions |
| `ApprovalResult` | Frozen dataclass: `status`, `token`, `task_id`, `impact`, `reason`, `responded_at`, `approved_by` (`{"user_id": "<UUID>"}` or `None`), `delivery`, `approval_url`, `max_uses`, `uses_remaining`, `redeemable_until`, `authorization_details`, `redemption` (the use that `require` redeemed, or `None`), and the property `approved` (`True` only for the status `approved`) |
| `ApprovalRedemption` | The answer of `approvals.redeem()`: `use`, `max_uses`, `uses_remaining`, `expires_at`, `authorization_details`, `call_sha256`, `amount`, `currency`, `raw` |
| `JitRedemption` | The answer of `jit.redeem()`: `grant_id`, `agent_id`, `task_id`, `authorization_details`, `call_sha256`, `amount`, `currency`, `use`, `max_uses`, `uses_remaining`, `expires_at`, `raw` |

### `lumoauth.fastapi`

| Name | What it does |
|---|---|
| `lumo_auth_router(*, base_url=None, organization=None, client_id, client_secret=None, callback_path="/auth/callback", scope="openid profile email", post_login_redirect="/", post_logout_redirect="/", custom_domain=None, end_session_on_logout=True, use_par=False, response_mode=None, client_assertion=None, client_attestation=None, request_object_key=None, dpop=None, logout_allowed_origins=(), authorization_details=None)` | Router with `/login`, `/callback` and `/logout`. Pass `base_url` and `organization`, or `custom_domain`. `/logout` ends the LumoAuth session too, unless `end_session_on_logout=False`. `use_par=True` pushes the sign-in parameters first (RFC 9126). `response_mode="query.jwt"` asks for a signed response, which `/callback` verifies. The key options run a FAPI 2.0 sign-in |
| `LumoAuthFastAPI(base_url=None, organization=None, client_id, client_secret=None, …, end_session_on_logout=True, use_par=False, response_mode=None, client_assertion=None, client_attestation=None, request_object_key=None, dpop=None, logout_allowed_origins=(), authorization_details=None)` | The same options as `lumo_auth_router()`, as an object; `Depends(lumo.access_token)` and `Depends(lumo.api_client)` |
| `SessionApiClient` | From `Depends(lumo.api_client)`: `request(method, url, *, allowed_origins=None, **kwargs)` with the user's token, to LumoAuth or to a listed origin (DPoP proof per request, one `use_dpop_nonce` retry), `headers(method, url)`, `token_type` |
| `lumo.router()` | Builds the router from the configuration |
| `lumo.access_token(request)` | Dependency that returns the user's access token, refreshed when it expires in less than 60 seconds; answers 401, and 502 or 503 when LumoAuth gave no result |
| `lumo.end_session_url(*, id_token_hint=None, post_logout_redirect_uri=None, state=None)` | The end-session URL of the organization |
| `get_current_user(request)` | Dependency that returns `User` or `None` |
| `require_auth(scopes=None)` | Dependency factory that answers 401 or 403 |
| `require_access_token(*, audience=None, scopes=None, require_dpop=False, base_url=None, org_id=None, custom_domain=None, issuer=None, public_origin=None, resource_metadata=None, verifier=None, jwks=None, fetch=None, clock_skew=60, replay_cache=None, request_url=None, resource=None, proof_max_age=60)` | Dependency factory for an API that accepts LumoAuth access tokens: verifies the token (and its DPoP proof) locally and returns `AccessTokenClaims`. `audience` is required (or `LUMOAUTH_AUDIENCE`); `resource` is its earlier name. Answers 401 with `WWW-Authenticate`, 403 `insufficient_scope`, or 503 while LumoAuth's signing keys cannot be read |
| `parse_authorization(value)` | Splits an `Authorization` header into `("Bearer" or "DPoP", token)` |
| `User` | Pydantic model of the signed-in user |
| `LumoAuthPoppy(client, *, public_origin)` | Helper for routes that personal agents call. `client` is a `LumoAuth` client with `client_id` and `client_secret`; a missing `public_origin` raises `LumoAuthConfigError` |
| `poppy.install(app)` | Registers the handler that relays a refusal; call it once on each application |
| `poppy.session(required_scope=None, *, resource=None, allow_replay=False)` | Dependency factory: returns the `PoppyVerification` of a verified request (also `request.state.poppy`); a refusal is relayed unchanged and the route does not run |
| `poppy.verify(request, *, required_scope=None, resource=None, allow_replay=False)` | Verifies a request and returns the `PoppyVerification`, verified or refused |
| `poppy_refusal_response(verification)` | Builds the response for a refusal: its status, headers and body, unchanged |
| `PoppyRefusal`, `poppy_refusal_handler` | The exception that the dependency raises for a refusal, and its handler |
| `PoppyUnavailable`, `poppy_unavailable_response()` | The exception (a `PoppyRefusal`, with `cause`) for a request that could not be verified at all, and its `503` answer |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 401 from an ABAC, agent, JIT or approvals call made with an API key | Organization API keys work only for permission checks, Zanzibar and the admin API | Use a user access token or an agent credential |
| 401 or 400 from `auth.userinfo()` or `agents.info()` | The client sends an API key, and userinfo needs a bearer token | Pass `access_token=…`, or use `LumoAuthAgent` |
| `LumoAuthPermissionDeniedError` from `permissions.list()`, with `required_scopes == ["authz:read"]` | The token lacks `authz:read`, or the client uses an API key | Request `authz:read` at sign-in; API keys cannot hold it |
| 403 from ABAC with `required_scopes` set | The user token lacks `abac:read` or `abac:write` | Add the scope to the client and request it |
| `agents.me()` returns an empty `capabilities` list | A user token without `authz:read` | Request `authz:read`, or call with an agent credential |
| 403 `INSUFFICIENT_PERMISSIONS` from `zanzibar.expand()` or from a check with `user_id` / `agent_id` | The caller lacks `authz:check` | Grant the `authz:check` scope |
| 404 `SUBJECT_NOT_FOUND` from a check with `user_id` | The ID is not a LumoAuth user UUID in your organization, for example an email or your app's own user ID | Pass the user's LumoAuth ID (the `sub` claim) |
| `invalid_grant` from a token exchange | The declared token type does not match the token. Or the subject is no longer active. Or the subject is a JIT token. | Declare the right type; use an active user's or agent's token |
| 400 `invalid_request` when an agent exchanges a refresh token for a user | A refresh token cannot be the subject of an on-behalf-of exchange | Exchange the user's access token or ID token |
| 403 `test_token_not_accepted` from approvals | The agent uses a portal test token | Use the agent's real credentials |
| `require_approval()` raises `LumoAuthApprovalTimeoutError` and `err.result.status` is `pending` | `timeout_s` passed before anybody answered | Raise `timeout_s`, or poll later with `approvals.get_status(err.result.token)` |
| `LumoAuthRateLimitError` (429) | Too many requests | Wait `err.retry_after` seconds, then retry |
| `LumoAuthBudgetExceededError` (429, code `budget_exceeded`) | The agent used up a limit of its budget | Wait `err.retry_after` seconds (the start of the next window), or raise the limit on the agent |
| `LumoAuthConfigError: org_id is required` | The call is org-scoped and no slug is set | Pass `org_id` or set `LUMOAUTH_ORG_ID`. For an organization on its own domain, pass `custom_domain` |
| Every call to an organization on its own domain answers 404 | The domain is set as `base_url`, so the paths carry `/orgs/...` | Pass the domain as `custom_domain`, not as `base_url` |
| `authenticate()` raises `LumoAuthAuthenticationError` | Wrong client ID or secret, or the agent is suspended | Check the credentials; `status_code` and `code` of the error hold LumoAuth's answer |
| FastAPI `/auth/login` answers 500 `session_middleware_missing` | `SessionMiddleware` is not added | Add `SessionMiddleware` before the router |
| After `/auth/logout` the user stays on LumoAuth's signed-out page | The absolute form of `post_logout_redirect` is not a registered post-logout redirect URI of the application | Add it under **Logout** in the application's configuration |
| The sign-in completes, but the next page is signed out again; the log shows a warning from `lumoauth.fastapi` about the cookie size | The session cookie is larger than the 4096 bytes that browsers keep | Request fewer scopes, or use a session middleware that keeps the data on the server |
| `LumoAuthPermissionDeniedError` (`insufficient_scope`) from a `client.poppy` call | The application lacks the `poppy:verify` scope | Add `poppy:verify` to the allowed scopes of the application |
| Every request of a personal agent is refused with `invalid_session`, and the description names another URL (`htu`) | `public_origin` is not the address that the personal agent called | Set `public_origin` to the public address, with the path prefix that your proxy removes |
| A route with `poppy.session()` answers 503 `temporarily_unavailable`, and the log shows a warning from `lumoauth.fastapi` | LumoAuth could not verify the request: the protocol is off for the organization (404), the application lacks `poppy:verify`, or LumoAuth is out of reach | Read the cause in the warning: switch the protocol on, or fix the application |
| A route with `poppy.session()` answers 500, and the log shows `LumoAuthConfigError` about the refusal handler | `poppy.install(app)` was not called on the application that serves the route | Call `poppy.install(app)`, also on a mounted application |

## Versioning and compatibility

| Item | Value |
|---|---|
| SDK version | The latest version is on the [PyPI page of `lumoauth`](https://pypi.org/project/lumoauth/). `pip install lumoauth` installs it. |
| Minimum LumoAuth server API | 1.0.0 |
| Python | 3.9 to 3.13 |

The notes for each release are in the
[`release-notes`](release-notes) folder. The SDK follows semantic versioning. Its routes come from the shared SDK
contract, and a test fails when they drift from the server's API.

## Development

Run the tests from the repository root:

```bash
pip install -e ".[aauth,dev]"
pytest
```

Without a local Python environment, run them in Docker:

```bash
docker run --rm -v "$PWD":/src -w /src python:3.12 \
  sh -c 'pip install -q requests pytest cryptography fastapi itsdangerous httpx && PYTHONPATH=src python -m pytest -q'
```

The contract tests read `../sdk-contract`, or the path in `LUMO_SDK_CONTRACT`.
They are skipped when neither exists.

## Changelog

The notes for each release are in the [`release-notes`](release-notes) folder.

### Unreleased

The next release is a major version. Its changes are in
[`release-notes/unreleased.md`](release-notes/unreleased.md), with one
migration line for each breaking change.

### Up to 2.0.0

- **Security:** `return_to` of the FastAPI login route is refused when it contains a
  backslash, a tab or a line break. A browser reads such a path as the address of another
  site, so a link to your login route could send the person there after the sign-in.
- **Security:** FastAPI sign-out with `end_session_on_logout=False` revokes the
  refresh token, and with it the access tokens of the sign-in. Before, it only
  cleared the local session, and the tokens stayed valid until they expired.
- New `client.auth.verify_id_token(token, *, client_id=None, nonce=None)`, with
  `IdTokenVerifier` and `verify_id_token()` in `lumoauth.id_token` (also exported
  from `lumoauth`). It checks the signature, the algorithm, `iss`, `aud`, `azp`,
  `exp`, `iat`, `sub` and the `nonce`, refuses an access token or a logout token,
  and returns `IdTokenClaims`. See [Verify an ID token](#verify-an-id-token).
- Fixed: `require_access_token()` (FastAPI) answers 503 `temporarily_unavailable`
  when LumoAuth's signing keys cannot be read. It answered 401, with the address
  and the network error in the body. No token is accepted meanwhile, and the
  cause is in the `lumoauth.fastapi` log. `LumoAuthTokenError.www_authenticate`
  no longer holds that cause either.
- Fixed: `JITContext` and `DelegationChain` work with an agent whose tokens are
  DPoP-bound (`LumoAuthAgent(dpop=...)`). They sent these tokens without a proof,
  so LumoAuth refused each call. `client.delegation.exchange()` takes `dpop=`.
- Workload Authorization Grant: `agent.request_workload_grant(audience)` asks
  LumoAuth for a grant that names the agent at another authorization server, and
  `agent.redeem_workload_grant(grant, resource, token_endpoint=...)` presents it
  there for an access token. The same calls are on `client.auth`
  (`request_workload_grant`, `redeem_workload_grant`). New type `WorkloadGrant`
  and constants `WORKLOAD_GRANT_TOKEN_TYPE`, `WORKLOAD_GRANT_ASSERTION_TYPE`,
  `WORKLOAD_GRANT_PROFILE` and `JWT_BEARER_GRANT` in `lumoauth.resources.auth`.
  See [Workload Authorization Grant](#workload-authorization-grant-tokens-at-another-authorization-server).
- FastAPI: `/auth/logout` now follows a rule against sign-out from another
  site (logout CSRF). A GET signs out at once only with `Sec-Fetch-Site`
  `same-origin` or `none`; any other GET gets a confirmation page with a
  button that POSTs to the route. A POST must come from the app's own origin
  (`Origin`, or `Sec-Fetch-Site: same-origin` when `Origin` is missing or
  `null`, which a page with `Referrer-Policy: no-referrer` sends), otherwise
  `403`. `logout_allowed_origins` allows other trusted origins.
  Earlier releases signed out on every GET and POST: a test or a client that
  calls the route without these headers now gets the page (GET) or `403`
  (POST).
- RFC 9396 `authorization_details`: `authorization_url()`,
  `push_authorization_request()`, `device_authorization()`,
  `backchannel_authorize()`, `create_request_object()` (as a JSON array
  claim) and the FastAPI router (`authorization_details=` as a list or a
  function per sign-in) take it; the SDK checks only "a non-empty list of
  objects with a `type`" (`lumoauth.authorization_details`).
  `TokenIntrospection.authorization_details` and
  `AccessTokenClaims.authorization_details` expose what was granted; token
  responses keep the member, and the router keeps it in the session.
  `exchange_code()`, `refresh_token()`, `poll_device_token()` and
  `poll_backchannel_token()` take it to ask for a subset (`[]` for none).
- The FastAPI router runs a FAPI 2.0 sign-in: `client_assertion` (a
  `ClientAssertionSigner`) or `client_attestation`, `request_object_key`
  (JAR, with `use_par=True`), `response_mode="query.jwt"` and `dpop` (DPoP
  on PAR, the code exchange, the refresh and userinfo). The new dependency
  `Depends(lumo.api_client)` returns a `SessionApiClient` that calls your
  APIs with the user's token and a new DPoP proof per request. Unsafe
  combinations are rejected when the router is created. The sign-out revokes
  with the key. `client.auth.userinfo()` takes `dpop`, and `revoke()` takes
  `client_assertion` and `client_attestation`.
- A `use_dpop_nonce` retry signs a new client assertion and a new
  attestation proof, on every call that retries: the agent's
  `authenticate()` with a private key, `client_credentials()`,
  `token_exchange()`, `exchange_code()`, `refresh_token()`,
  `push_authorization_request()` and the polls. LumoAuth spends the `jti` of
  the first attempt, so the earlier releases' retry with the same assertion
  was refused with `401 invalid_client`. `agents.attest()` takes a function
  that fetches a new OIDC token for each attempt.
- New `client.auth.introspect()` (RFC 7662) returns `TokenIntrospection`; an
  inactive token is a result, not an error. It authenticates the application
  with a secret (HTTP Basic or form), a `private_key_jwt` assertion (a
  `ClientAssertionSigner` signs a new one per request) or client attestation.
  `LumoAuth(client_id=, client_secret=)` (also `LUMOAUTH_CLIENT_ID` /
  `LUMOAUTH_CLIENT_SECRET`) are the defaults of these application calls.
- New device sign-in (RFC 8628): `client.auth.device_authorization()` returns
  `DeviceAuthorization`, and `poll_device_token()` polls with the server's
  interval (+5 s on `slow_down`) until the tokens, `access_denied`
  (`LumoAuthApprovalDeniedError`) or `expired_token` / the deadline
  (`LumoAuthApprovalTimeoutError`).
- New token vault calls for agents: `LumoAuthAgent.list_connections()` and
  `get_connection_token(connection_id, *, user_id=None)` (also on
  `client.agents`), returning `ConnectionToken`, whose access token is not in
  the `repr` or the log.
- New client attestation (`attest_jwt_client_auth`): `ClientAttestation`
  signs a new proof (`typ` `oauth-client-attestation-pop+jwt`, `aud` = the
  issuer, `jti`, `exp`, optional `challenge`) for each request, and every
  call that authenticates an application takes `client_attestation=`;
  `client.auth.client_attestation_headers()` returns the two headers.
  `client_assertion=` also takes a `ClientAssertionSigner` or a function on
  `client_credentials()` and `token_exchange()`.
- New signed requests and responses: `client.auth.create_request_object()`
  (JAR, RFC 9101; also `lumoauth.jar.create_request_object`) and
  `client.auth.verify_authorization_response()` (JARM; also
  `lumoauth.jarm.AuthorizationResponseVerifier` and
  `verify_authorization_response`, exported from `lumoauth`) returning
  `AuthorizationResponse`. The FastAPI router has `response_mode="query.jwt"`:
  its callback then accepts only a verified `response`. `exchange_code()` and
  `refresh_token()` take `client_assertion` and `client_attestation`.
- New dynamic client registration: `client.auth.register_client()` returns
  `ClientRegistration` (secrets kept out of its `repr`), and
  `get_client_configuration()` reads it back with the registration access
  token.
- New CIBA for an application (poll mode): `client.auth.backchannel_authorize()`
  returns `BackchannelAuthorization`, and `poll_backchannel_token()` polls
  with the CIBA grant and the rules and errors of the device sign-in.
- New pushed authorization requests (RFC 9126):
  `client.auth.push_authorization_request()` returns
  `PushedAuthorizationRequest`, and `authorization_url(request_uri=)` builds
  the address with only `client_id` and `request_uri`. `authorization_url()`
  now takes the configured `client_id` by default. The FastAPI router has
  `use_par=True` (default off).
- The body codes `invalid_client` (`LumoAuthAuthenticationError`),
  `unauthorized_client` and `access_denied` (`LumoAuthPermissionDeniedError`)
  and `budget_exceeded` (`LumoAuthBudgetExceededError`) choose the class
  whatever the HTTP status is (sdk-contract `body_code_map`); `status_code`
  keeps the status. LumoAuth answers `unauthorized_client` and
  `access_denied` at the token endpoint with `400` (earlier `403`), and
  `invalid_client` with `401`. Earlier releases raised `LumoAuthApiError` for
  these `400` answers, and mapped `budget_exceeded` only on a `429`.

- `DelegationChain` takes `app_client_id` and `app_client_secret`: the
  application that the person consents to. `get_consent_url()` then builds
  the URL with the application's client ID, PKCE (S256), a random `state`
  and `openid` (`offline_access=True` asks for a refresh token);
  `handle_consent_callback(..., state=)` redeems the code as the application;
  the application refreshes the person's token. Earlier releases used the
  agent's ID, which LumoAuth refuses; without `app_client_id` that path is
  kept with a `FutureWarning`. `revoke()` revokes the person's refresh token
  as the application and returns `True`; without the application's
  credentials or a refresh token it only forgets the session, logs a
  warning and returns `False` (earlier releases always returned `True`).
  `client.delegation.consent_url()` takes `code_challenge`, and
  `exchange_code()` takes `code_verifier`.
- New `verify_jit_token()`, `JitTokenVerifier` and `JitTokenClaims` in
  `lumoauth.verify` (also exported from `lumoauth`): local verification of a
  JIT token (`typ` `JWT`, `aud` = the organization), with `covers()` for the
  approved `authorization_details` and an optional check that the approval
  belongs to the caller. The rules are the same as in `lumoauth-fastmcp`.
- FastAPI `LumoAuthPoppy`: when the request cannot be verified at all
  (LumoAuth out of reach, protocol switched off, the application's own call
  refused), the route answers `503` `temporarily_unavailable` with
  `Cache-Control: no-store` and logs the cause. Earlier releases answered 500.
- `client.auth.token_exchange()` can authenticate the application:
  `client_id` with `client_secret` (HTTP Basic, or `client_auth_method=
  "client_secret_post"`) or with `client_assertion` (`private_key_jwt`).
  Earlier releases sent no client authentication, so only agents could use
  the call.
- `MAX_DELEGATION_DEPTH` is now 5, as LumoAuth enforces (a chain holds at
  most five actors). A deeper exchange in `DelegationChain` raises
  `LumoAuthApiError` (400 `invalid_request`) whose message starts with
  "Delegation chain too deep (max depth: 5)".
- `retry_after` of a 429 error also reads a `Retry-After` header in the HTTP
  date form (RFC 9110), as the seconds until that date. Earlier releases
  gave `None` for it.
- `agent.get_mcp_token()` still returns `None` when the exchange fails, but
  now also issues a `FutureWarning` with the reason. Returning `None` is
  deprecated; use `get_mcp_credential()`, which raises.
- `LumoAuthAgent.ask()`, `is_allowed()` and `client.agents.ask()` take
  `traceparent=`: the W3C header is sent with the request, so that the audit
  entries of the decision carry your trace ID.
- New `client.agents.attest(agent_id, attestation_token, *, scopes=None,
  dpop=None)` for workload attestation. It returns the new
  `WorkloadAttestation`. New `resource` argument on
  `client.auth.client_credentials()` (RFC 8707): the token's `aud` is then
  that address.
- A 429 with the body code `budget_exceeded` now raises
  `LumoAuthBudgetExceededError`, which is now a subclass of
  `LumoAuthRateLimitError` (status 429, `retry_after`). Earlier releases
  raised `LumoAuthRateLimitError` and never raised the budget error. `except
  LumoAuthRateLimitError` still catches it, and `code` stays
  `budget_exceeded`.
- FastAPI: the login route of `lumo_auth_router()` passes the query
  parameters `acr_values`, `max_age`, `resource`, `login_hint` and `prompt`
  on to LumoAuth (an allow-list, each value checked), for step-up and for a
  token for one API.
- FastAPI: `/auth/logout` of `lumo_auth_router()` now also ends the user's
  LumoAuth session. It revokes the refresh token and redirects through the
  end-session endpoint with `id_token_hint`; a relative
  `post_logout_redirect` is made absolute with the request's address, and it
  must be a registered post-logout redirect URI of the application. Earlier
  releases cleared only the local session, so the next sign-in completed
  without the sign-in page. `end_session_on_logout=False` keeps the old
  behaviour. New `client.auth.end_session_url()` builds the end-session URL.
  New `LumoAuthFastAPI.router()` and the dependency
  `LumoAuthFastAPI.access_token`, which refreshes the access token when it
  expires. The session no longer keeps `token_type`, keeps the ID token only
  when the sign-out needs it, and now keeps `expires_at`. A warning is logged
  when Starlette's session cookie passes 4096 bytes. Upgrade note: an own
  sign-out route that reads `session["__lumoauth"]["tokens"]["id_token"]`
  (as the FastAPI quickstart for 1.7.0 shows) keeps working, because the ID
  token stays at that key unless you pass `end_session_on_logout=False`. You
  can remove such a route and link to `/auth/logout` instead; then register
  the absolute form of `post_logout_redirect` as a post-logout redirect URI.
- New: custom domains. An organization can serve LumoAuth on its own domain,
  such as `https://auth.acme.com`. Pass `custom_domain=` to `LumoAuth`,
  `LumoAuthAgent`, `AAuthClient`, `verify_access_token()`,
  `AccessTokenVerifier`, `lumo_auth_router()` or `require_access_token()`,
  or set `LUMOAUTH_CUSTOM_DOMAIN`. The SDK then sends every request to the
  domain, with paths that have no `/orgs/{org_id}` segment, and `org_id` is
  not needed. The issuer is the bare domain: local token verification
  accepts exactly that issuer, and a client assertion names it in `aud`.
  The custom domain wins over `base_url`. New `client.issuer` and
  `client.custom_domain`. AAuth is the exception: its issuer stays the
  platform address on a custom domain, and the new `AAuthClient.get_issuer()`
  reads it from the issuer metadata document. Earlier releases put `/orgs/{org_id}` in every
  organization path, so each call to a custom domain answered 404.
- Capability matching follows the server's `<resource>:<action>` form
  (`invoices:read`, `invoices:*`). `normalize_capability()` now returns that
  form, and `capability_covers()`, `any_capability_covers()`,
  `has_capability()` and `@require_capability` honour the `prefix:*`
  wildcard. LumoAuth refuses the dot form (`invoices.read`) when you register
  a capability, request a scope for its API or call `agent.ask()`; the matcher
  reads a `.` as `:` only when it compares, for example with a dotted
  permission slug. A `-` is now part of a name: `invoices-read` no longer
  matches `invoices:read`.
- The default scope of `DelegationChain.get_consent_url()` and
  `client.delegation.consent_url()` is now `documents:read` (was
  `read:documents`), resource first like every other scope.
- New: DPoP (RFC 9449). `LumoAuthAgent(dpop=True)` or `dpop=DpopKey.from_pem(...)`
  binds the agent's token, its MCP token exchanges and its API requests to
  a key the agent holds. `lumoauth.dpop` has `DpopKey` and
  `DpopProofSigner`. `client.auth.client_credentials()`,
  `token_exchange()`, `refresh_token()`, `exchange_code()` and
  `client.mcp.get_token()` take `dpop=`. A `use_dpop_nonce` answer is
  retried once, and the latest nonce is kept per origin. New
  `agent.get_mcp_credential()` and `client.mcp.exchange()` return an
  `McpToken` with `token_type` and `headers(method, url)`; new
  `agent.token_type`, `agent.dpop_headers()` and `agent.dpop_proof()`.
- New: local verification of LumoAuth access tokens for MCP and API
  servers. `verify_access_token()` and `AccessTokenVerifier` in
  `lumoauth.verify` check the signature against the organization JWKS
  (found through the issuer's discovery document), `typ`, `iss`, `aud`,
  `exp`, `nbf`, refuse test tokens, and check the DPoP proof of a bound
  token (`cnf.jkt`, `htm`/`htu`/`ath`/`iat`, replayed `jti`). They raise
  the new `LumoAuthTokenError` with a stable `code`. New FastAPI dependency
  `require_access_token()`. New extras `lumoauth[dpop]` and
  `lumoauth[verify]` (both install `cryptography`).
- New `mcp.authorize_tool()` lets an MCP server ask whether a verified
  user or agent may run one tool. The server calls it with its own
  client-credentials token (scope `mcp:authorize`), not with the caller's
  token. New `agents.authorize_mcp_tool()` and
  `LumoAuthAgent.authorize_mcp_tool()` let an agent ask about itself. On
  both, a deny returns `allowed=False` and does not raise.
- New: Session verification for the Personal Agent Protocol.
  `client.poppy.verify_request()` asks LumoAuth who a request of a personal
  agent is from. It returns a `PoppyVerification`: a verified result, or a
  refusal with the exact response to relay. `client.poppy.get_session_status()`
  looks a Session up and `client.poppy.end_session()` ends one. The calls
  authenticate with HTTP Basic, with the new `client_id` and `client_secret`
  arguments of `LumoAuth` (`LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET`).
  The application needs the `poppy:verify` scope. New FastAPI helper
  `LumoAuthPoppy`: its dependency `poppy.session()` gives a route the
  verified result and relays a refusal unchanged, and
  `poppy_refusal_response()` relays one by hand. New pure function
  `build_poppy_verify_body()`.
- `LumoAuthPermissionDeniedError.required_scopes` lists the scopes that
  LumoAuth names when it refuses a request for a missing scope.
- Fix: permission checks with `user_id` now send the user as
  `subject: {"type": "user", "id": …}`. Earlier releases sent a top-level
  `user_id`, which LumoAuth ignores, so those checks answered for the caller
  instead of the named user.
- New `agent_id` argument on the permission checks asks about an agent.
- Fix: `abac.check()` now sends `context` as `environment`, which is the
  field that LumoAuth evaluates. Earlier releases sent `context`, which the
  server ignores.
- Fix: approvals without a push prompt. LumoAuth answers HTTP 202 with the
  status `email_fallback_sent` when the user has no enrolled device, and 428
  `no_enrolled_device` when the email notice fails too. `approvals.create()`
  now returns the 202 status with `approval_token` set to `None`. It raises
  the new `LumoAuthApprovalNotDeliveredError` on 428. `approvals.require()`
  and `require_approval()` raise this error in both cases, with `reason` and
  `task_id`. Earlier releases failed on the missing token, or raised a
  generic error.
- Fix: MCP tokens are now bound to the MCP server. `mcp.get_token()` and
  `get_mcp_token()` send the server ID as the RFC 8707 `resource`, which
  LumoAuth uses for the token's `aud`. Earlier releases sent only `audience`,
  which LumoAuth ignores. The server ID must now be the server's https URL;
  any other value, such as a `urn:mcp:` ID, raises `LumoAuthValidationError`.
- Fix: `jit.pending()` and `JITContext.list_pending_requests()` now read the
  `data` list of the response. Earlier releases read a `requests` field that
  LumoAuth does not send, so they always returned an empty list.
- Fix: `abac.check_bulk()` now sends `checks`, plus one shared `environment`.
  Earlier releases sent `requests`, which LumoAuth rejects with 400. The new
  `environment` argument sets the shared environment. Items with different
  contexts raise `LumoAuthValidationError`.

### 1.0.0

- New `LumoAuth` client with resource namespaces (`auth`, `permissions`,
  `zanzibar`, `abac`, `agents`, `delegation`, `jit`, `approvals`, `mcp`) and
  a lazy `client.api` property for the generated OpenAPI client
  (`pip install "lumoauth[api]"`).
- Typed error classes (`LumoAuthError`, `LumoAuthApiError`,
  `LumoAuthAuthenticationError` and others) replace bare `ValueError` and
  `RuntimeError`. The new classes subclass the built-ins that they replace,
  so existing `except` clauses keep working.
- All endpoint paths are in `lumoauth._routes.ROUTES`, with a test that
  compares them with the OpenAPI spec.
- `LumoAuthAgent` moved to `lumoauth.agent`. Imports from `lumoauth.client`
  or `lumoauth` still work. It is now a thin layer over `LumoAuth`, and every
  method keeps its name, signature and behavior.
- `DelegationChain` and `JITContext` keep their methods but use the shared
  resources internally.

### 0.2.0

**Breaking fixes.** The AAuth client now matches the AAuth 1.0 server
contract for the agent token endpoint:

- `AAuthClient.exchange_code(code, redirect_uri, *, agent_token)`: the second
  parameter is now `redirect_uri` (previously `request_token`). The code is
  bound to the exact redirect URI that received it.
- `AAuthClient.refresh(refresh_token, resource_token, *, scope=None,
  agent_token)`: a fresh `resource_token` for the target resource is now a
  required second positional parameter, and `scope` became keyword-only.

## License

Apache-2.0
