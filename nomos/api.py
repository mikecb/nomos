"""Nomos over HTTP: the feeds for services, and answers to findings for
people (STACK 10). Every request carries a bearer token from the identity
provider; nothing here takes a name on trust.

    GET  /feeds/v1/{feed}/snapshot | changes          a service granted the feed
    POST /mcp                                         the tools, over MCP (nomos/mcp.py)
    GET  /.well-known/oauth-protected-resource        where to get a token for /mcp
    GET  /answers/v1/findings/{finding}               its item's or norm's owner
    POST /answers/v1/findings/{finding}/{what}        likewise, by what is said

`what` is acknowledge, dispute or waive for the item's owner, and approve,
refuse, uphold or accept for the norm's owner. Approving a waiver is human
only: the norm's owner, signed in themselves within ten minutes.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from nomos import answers, auth, feeds
from nomos.store import Store

OWNER_SAYS = ("acknowledge", "dispute", "waive")
NORM_OWNER_SAYS = ("approve", "refuse", "uphold", "accept")


def answer(store: Store, p: auth.Principal, finding: int, what: str, body: dict) -> dict:
    """Say `what` to a finding as the principal. Returns the finding's state."""
    if what not in OWNER_SAYS + NORM_OWNER_SAYS:
        raise KeyError(what)
    by = auth.require_person(p, "approve_waiver" if what == "approve" else "answer")
    via, note = p.record(), body.get("note")
    if what == "acknowledge":
        answers.acknowledge(store, finding, by, note, via=via)
    elif what == "dispute":
        answers.dispute(store, finding, by, body.get("why"), via=via)
    elif what == "waive":
        if not body.get("until"):
            raise ValueError("a waiver says when it ends")
        until = datetime.fromisoformat(body["until"].replace("Z", "+00:00"))
        if until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        answers.request_waiver(
            store, finding, by, body.get("why"), body.get("instead"), until, via=via
        )
    elif what in ("approve", "refuse"):
        answers.decide_waiver(store, finding, by, what == "approve", note, via=via)
    else:
        answers.answer_dispute(store, finding, by, what == "uphold", note, via=via)
    return view(store, finding)


def view(store: Store, finding: int) -> dict:
    from nomos.feeds import b32

    s = answers.standing(store, [finding])[finding]
    keys = dict(
        store.conn.execute(
            "SELECT id, key FROM item WHERE id = ANY(%s)",
            ([a["by"] for a in answers.history(store, finding) if a["by"]],),
        ).fetchall()
    )

    def clean(x):
        if isinstance(x, datetime):
            return x.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(x, dict):
            return {k: clean(v) for k, v in x.items() if k != "by"} | (
                {"by": keys.get(x["by"])} if "by" in x else {}
            )
        return x

    return {
        "finding": f"fnd_{b32(finding)}",
        "state": s["state"],
        "since": clean(s["since"]),
        "waiver": clean(s["waiver"]),
        "request": clean(s["request"]),
        "dispute": clean(s["dispute"]),
        "answers": [clean(a | {"seq": None}) for a in answers.history(store, finding)],
    }


def app(store: Store, verifier: auth.Verifier, feed_readers):
    """`feed_readers` decides which feeds a token may read (see feeds.app)."""
    from nomos import mcp

    serve_feeds = feeds.app(store, feed_readers)

    def respond(start, status, payload=None, extra=()):
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
        start(status, headers + list(extra))
        return [body]

    def handle(environ, start):
        path = environ.get("PATH_INFO", "").strip("/").split("/")
        if path[0] in ("feeds", "exports"):
            return serve_feeds(environ, start)
        if path == ["mcp"]:
            return mcp.handle(store, verifier, environ, lambda *a: respond(start, *a))
        if path == [".well-known", "oauth-protected-resource"]:
            return respond(start, "200 OK", mcp.metadata(verifier, mcp._base(environ)))
        if path[:3] != ["answers", "v1", "findings"] or len(path) not in (4, 5):
            return respond(start, "404 Not Found", {"error": "no such endpoint"})
        method = environ["REQUEST_METHOD"]
        if (len(path) == 4) != (method == "GET") or method not in ("GET", "POST"):
            return respond(start, "405 Method Not Allowed", {"error": "method not allowed"})
        try:
            p = auth.authenticate(store, verifier, environ.get("HTTP_AUTHORIZATION"))
            finding = answers.finding_id(store, path[3])
            f = store.conn.execute("SELECT norm FROM finding WHERE id = %s", (finding,)).fetchone()
            if not f:
                return respond(start, "404 Not Found", {"error": "no such finding"})
            if method == "GET":
                me = auth.require_person(p, "read")
                if me not in (answers.item_owner(store, finding), answers.norm_owner(store, f[0])):
                    raise auth.Forbidden("only the owner of the item or of the norm can see this")
                return respond(start, "200 OK", view(store, finding))
            length = int(environ.get("CONTENT_LENGTH") or 0)
            body = json.loads(environ["wsgi.input"].read(length) or b"{}") if length else {}
            if not isinstance(body, dict):
                raise TypeError
            return respond(start, "200 OK", answer(store, p, finding, path[4], body))
        except auth.Unauthenticated as e:
            return respond(
                start, "401 Unauthorized", {"error": str(e)}, [("WWW-Authenticate", "Bearer")]
            )
        except (auth.Forbidden, answers.NotAllowed) as e:
            return respond(start, "403 Forbidden", {"error": str(e)})
        except KeyError:
            return respond(start, "404 Not Found", {"error": "no such answer"})
        except (TypeError, json.JSONDecodeError):
            return respond(start, "400 Bad Request", {"error": "the body is not a JSON object"})
        except ValueError as e:
            return respond(start, "409 Conflict", {"error": str(e)})

    return handle
