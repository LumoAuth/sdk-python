# LangGraph approval gate

An OpenAI model is asked to pay a $4,500 invoice and decides to call
`wire_transfer`. Before the tool runs, LumoAuth sends a push to the approver's
phone. The wire goes out only after they tap Approve.

```
START → plan ─tool call─→ ask_human ─approved──→ send_wire ─→ plan → END
          │                         └─otherwise─→ cancel ────→ plan → END
          └─no tool call─→ END
```

The push shows the arguments the model chose, and `send_wire` runs that same
tool call, so the approver sees exactly what will be executed.

## Before you run it

- An agent in your LumoAuth organization with **May act on behalf of users** turned on.
- The approver is a user in the same organization with the LumoAuth app enrolled on their phone.
- An OpenAI API key.

## Run

Copy `.env.example` to `.env` and fill in its values. The agent reads
`LUMOAUTH_URL`, `LUMOAUTH_ORG_ID`, `LUMOAUTH_AGENT_CLIENT_ID` and
`LUMOAUTH_AGENT_CLIENT_SECRET`. Then:

```bash
pip install -r requirements.txt
set -a && . ./.env && set +a
python wire_agent.py ada@acme.com
```

The argument is the approver's e-mail address. Without it the program reads
`APPROVER_EMAIL`, and it stops with a message when neither is set.

Approve on the phone and the graph runs `send_wire`. Deny it, or let 90 seconds
pass, and it runs `cancel`. Either way the model reports back to the user.

## How the approval stops the wire

`require_approval()` returns only when the approver tapped Approve. The
example passes the tool call as `call`, so the approval is valid for that tool
and those arguments only, and LumoAuth counts one use before the call returns.
A denial raises `LumoAuthApprovalDeniedError`. An expiry, and 90 seconds without an
answer, raise `LumoAuthApprovalTimeoutError`. The `ask_human` node catches the
two errors and routes the graph to `cancel`. Any other failure, such as an
approver without an enrolled phone, ends the program with LumoAuth's error.
