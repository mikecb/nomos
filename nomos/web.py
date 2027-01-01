"""The web view (DESIGN 13): where a person sees what is waiting on them,
reads the graph, answers, and commits what only a person may.

People sign in through the company's identity provider, by the
authorization-code flow, as in Aletheia and Pallas. A session lasts eight
hours; a human-only commit needs a sign-in from the last ten minutes
(`auth.FRESH`). Every page calls the tools as the person, so what it shows
and does is what their own token would see and do, and it is recorded in the
same ledger.

With the development issuer (`NOMOS_ISSUER=file:...`) there is no provider
to sign in at; the sign-in page then asks only for an email, and says on
every page that it is the development issuer.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jinja2 import DictLoader, Environment, select_autoescape
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from nomos import actuate, auth, decide, drafts, reconcile, severity, systems, tools
from nomos.store import Store

SESSION_COOKIE, LOGIN_COOKIE = "nomos_session", "nomos_login"
SESSION_SECONDS = 8 * 3600
FRESH_SECONDS = int(auth.FRESH.total_seconds())

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
# The item page draws its graph with a library pinned and served by Nomos
# itself, so it alone may run scripts, and only from Nomos (DESIGN 13.3).
GRAPH_HEADERS = HEADERS | {
    "Content-Security-Policy": HEADERS["Content-Security-Policy"]
    + "; script-src 'self'; connect-src 'self'"
}
STATIC = Path(__file__).parent / "static"
CYTOSCAPE = "cytoscape-3.35.0.min.js"
SCRIPTS = (CYTOSCAPE, "graph.js")
DONE = {
    "acknowledge": "Acknowledged. It is recorded below, with your plan.",
    "waiver": "A waiver is asked for. The norm's owner decides.",
    "dispute": "The norm is disputed. The norm's owner answers.",
}

# The siblings' palette and type; wider and denser than theirs (DESIGN 13.5).
CSS = """
:root { --bg:#fbfbfa; --fg:#1c1c1a; --muted:#6b6b66; --line:#dddcd6; --card:#fff;
  --ok:#1d6b3a; --warn:#8a5a00; --bad:#a3231c; --accent:#1f4f8f; }
@media (prefers-color-scheme: dark) { :root { --bg:#161615; --fg:#ecebe6; --muted:#a09f98;
  --line:#34342f; --card:#1e1e1c; --ok:#6cc08a; --warn:#e0b25a; --bad:#f08a80; --accent:#8ab4f0; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
header, main { max-width:90rem; margin:0 auto; padding:.6rem 1rem; }
header { display:flex; gap:1rem; align-items:baseline; flex-wrap:wrap; border-bottom:1px solid var(--line); }
header a { color:var(--fg); text-decoration:none; } header .who { margin-left:auto; color:var(--muted); }
h1 { font-size:1.25rem; margin:.4rem 0 .8rem; } h2 { font-size:1rem; margin:1.2rem 0 .4rem; }
a { color:var(--accent); } .muted { color:var(--muted); } .prose { white-space:pre-line; }
table { width:100%; border-collapse:collapse; } th, td { text-align:left; padding:.25rem .5rem;
  border-bottom:1px solid var(--line); vertical-align:top; } th { color:var(--muted); font-weight:500; }
td.nowrap, th.nowrap { white-space:nowrap; }
.card { background:var(--card); border:1px solid var(--line); border-radius:.4rem; padding:.8rem; margin:0 0 .8rem; }
.note { border-left:3px solid var(--warn); padding:.4rem .7rem; background:var(--card); margin:0 0 .8rem; }
.dev { background:var(--warn); color:var(--bg); padding:.15rem .5rem; border-radius:.3rem; font-size:.85rem; }
.wrap { overflow-x:auto; }
.note.ok { border-left-color:var(--ok); }
.approval h2 { margin-top:0; } .approval.stale { border-color:var(--warn); }
.decide { display:flex; flex-wrap:wrap; gap:1rem; align-items:flex-end; margin-top:.6rem; }
.decide form { display:flex; gap:.5rem; align-items:flex-end; flex-wrap:wrap; }
.decide label { display:flex; flex-direction:column; gap:.15rem; color:var(--muted); }
a.button { display:inline-block; padding:.35rem .8rem; border-radius:.35rem; background:var(--accent);
  color:#fff; text-decoration:none; }
pre { background:var(--bg); border:1px solid var(--line); border-radius:.35rem; padding:.5rem;
  overflow-x:auto; font-size:.85rem; margin:.3rem 0; }
.answers { display:grid; grid-template-columns:repeat(auto-fit,minmax(20rem,1fr)); gap:.8rem;
  align-items:start; }
fieldset { border:1px solid var(--line); border-radius:.35rem; display:flex; flex-direction:column; gap:.4rem; }
legend { color:var(--muted); padding:0 .3rem; }
.answers .card, form.card { display:flex; flex-direction:column; gap:.5rem; margin:0; }
.answers h3, form.card h3 { font-size:.95rem; margin:0; }
.answers label, form.card label { display:flex; flex-direction:column; gap:.15rem; color:var(--muted); }
.answers button, form.card button { align-self:flex-start; }
label.choice { flex-direction:row !important; gap:.5rem !important; align-items:baseline; color:var(--fg) !important; }
input[type=date] { font:inherit; padding:.3rem .5rem; border:1px solid var(--line); border-radius:.35rem;
  background:var(--card); color:var(--fg); }
.graph { position:relative; height:30rem; border:1px solid var(--line); border-radius:.4rem;
  background:var(--card); margin:0 0 .4rem; }
.sev-critical, .sev-high { color:var(--bad); font-weight:600; } .sev-medium { color:var(--warn); }
.sev-low, .sev-info { color:var(--muted); }
button { font:inherit; padding:.35rem .8rem; border-radius:.35rem; border:1px solid var(--line);
  background:var(--card); color:var(--fg); cursor:pointer; }
button.primary { background:var(--accent); color:#fff; border-color:var(--accent); }
form.search { display:grid; grid-template-columns:repeat(auto-fill,minmax(14rem,1fr)); gap:.5rem 1rem;
  align-items:end; margin:0 0 1rem; } form.search label { display:flex; flex-direction:column; gap:.15rem;
  color:var(--muted); } form.search .wide { grid-column:1/-1; }
form.search input, form.search select, form.search textarea { min-width:0; width:100%; }
textarea, select { font:inherit; padding:.3rem .5rem; border:1px solid var(--line); border-radius:.35rem;
  background:var(--card); color:var(--fg); }
input[type=email], input[type=text] { font:inherit; padding:.3rem .5rem; border:1px solid var(--line);
  border-radius:.35rem; background:var(--card); color:var(--fg); min-width:20rem; }
"""

TEMPLATES = {
    "macros.html": """{% macro hidden(kind) -%}
<input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="{{ kind }}">
<input type="hidden" name="idem" value="{{ idem }}">
{%- endmacro %}{% macro item(i) -%}
<a href="/items/{{ i.id }}">{{ i.observed.untrusted_label or i.id }}</a><br><span class="muted">{{ i.class }}{% if i.type %} · {{ i.type }}{% endif %}</span>
{%- endmacro %}""",
    "base.html": """{% from "macros.html" import item %}<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} · Nomos</title><link rel="stylesheet" href="/static/app.css"></head><body>
<header><a href="/"><strong>Nomos</strong></a>{% if who %}<a href="/">Waiting on you</a><a href="/approvals">Approvals</a><a href="/findings">Findings</a><a href="/systems">Systems</a><a href="/norms">Norms</a><a href="/actions">Actions</a><a href="/search">Search</a>{% endif %}
{% if dev %}<span class="dev">development issuer: not for real use</span>{% endif %}
{% if who %}<span class="who">{{ who }} · <a href="/logout">Sign out</a></span>{% endif %}</header>
<main>{% block main %}{% endblock %}</main></body></html>""",
    "claim.html": """{% extends "base.html" %}{% block main %}<h1>Set up Nomos</h1>
{% if open %}<p>Nomos has no owner yet. Enter the setup code from the server's log (or its
<code>NOMOS_SETUP_CODE</code>) to become its first owner, as {{ who }}. Everything else is
granted from there.</p>
<form method="post" action="/claim"><input type="hidden" name="csrf" value="{{ csrf }}">
<p><label>Setup code <input type="text" name="code" size="30" autocomplete="off" required></label></p>
<p><button class="primary">Set up</button> <span class="muted">This needs a sign-in from the last {{ fresh_minutes }} minutes.</span></p></form>
{% else %}<p>Nomos has an owner. Ask them for a role.</p>{% endif %}{% endblock %}""",
    "message.html": """{% extends "base.html" %}{% block main %}<h1>{{ title }}</h1>
<p>{{ message }}</p>{% endblock %}""",
    "dev_login.html": """{% extends "base.html" %}{% block main %}<h1>Sign in</h1>
<p class="note">Nomos is using the development issuer, which signs a token for anyone who asks.
It is for trying Nomos out, never for real use.</p>
<form method="post" action="/login"><input type="hidden" name="next" value="{{ next }}">
<input type="hidden" name="state" value="{{ state }}">
<p><label>Sign in as <input type="email" name="email" required autofocus></label>
<button class="primary">Sign in</button></p></form>{% endblock %}""",
    "home.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}<h1>Waiting on you</h1>
{% set approvals = a.approvals_to_commit|length + a.remediations_to_approve|length + a.to_decide|selectattr("asks", "equalto", "waiver")|list|length %}
{% if approvals %}<p class="note"><a href="/approvals">{{ approvals }} approval{{ "s" if approvals > 1 }} to commit</a>: what only you, signed in yourself, can do.</p>{% endif %}
{% if not (a.findings_to_answer or a.to_decide or a.systems_to_confirm or a.tiers_to_review or a.bindings_to_decide or approvals) %}
<p class="muted">Nothing is waiting on you.</p>{% endif %}
{% if a.findings_to_answer %}<h2>Findings to answer</h2>
<p class="muted">On items you own. Acknowledge one, ask for a waiver or dispute its norm; until then it
escalates when it falls due.</p>
<div class="wrap"><table><tr><th>Severity</th><th>Finding</th><th>Item</th><th class="nowrap">Due</th><th>Why</th></tr>
{% for f in a.findings_to_answer %}<tr><td class="sev-{{ f.severity.effective }}">{{ f.severity.effective }}</td>
<td><a href="/findings/{{ f.id }}">{{ f.observed.untrusted_title }}</a><br><span class="muted">{{ f.norm }} · {{ f.id }}</span></td>
<td>{{ item(f.item) }}</td>
<td class="nowrap">{{ f.due|day }}</td>
<td>{{ f.observed.untrusted_reasons|join("; ") }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if a.to_decide %}<h2>To decide, as the norm's owner</h2>
<div class="wrap"><table><tr><th>Asked</th><th>Finding</th><th>Item</th><th class="nowrap">Since</th></tr>
{% for f in a.to_decide %}<tr><td>{{ {"waiver": "A waiver", "dispute": "A dispute of the norm"}[f.asks] }}</td>
<td><a href="/findings/{{ f.id }}">{{ f.observed.untrusted_title }}</a><br><span class="muted">{{ f.norm }} · {{ f.id }}</span></td>
<td>{{ item(f.item) }}</td><td class="nowrap">{{ f.since|day }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if a.systems_to_confirm %}<h2>Systems to confirm</h2>
<p class="muted">Nomos found these and thinks you own them. Confirming one names you its owner and sets its tier.</p>
<div class="wrap"><table><tr><th>System</th><th>Name</th></tr>
{% for s in a.systems_to_confirm %}<tr><td><a href="/systems/candidates/{{ s.system }}">Candidate {{ s.system }}</a></td><td>{{ s.observed.untrusted_name }}</td></tr>{% endfor %}
</table></div>{% endif %}
{% if a.tiers_to_review %}<h2>Tiers to look at again</h2>
<p class="muted">Aletheia says the outages of these systems, since you last asserted the tier, have cost what a system of another tier does. The tier stays yours to assert: asserting it again, the same or another, answers this.</p>
<div class="wrap"><table><tr><th>System</th><th>You asserted</th><th>The outages suggest</th><th>Outages</th></tr>
{% for t in a.tiers_to_review %}{% set e = t.tier_evidence %}<tr><td><a href="/items/{{ t.system }}">{{ t.observed.untrusted_name }}</a><br><span class="muted">{{ t.system }}</span></td>
<td>{{ e.asserted }}{% if a.criticality_tiers[e.asserted] %}<br><span class="muted">{{ a.criticality_tiers[e.asserted].untrusted_definition }}</span>{% endif %}</td>
<td>{{ e.suggests }}{% if a.criticality_tiers[e.suggests] %}<br><span class="muted">{{ a.criticality_tiers[e.suggests].untrusted_definition }}</span>{% endif %}</td>
<td>{{ e.outages if e.outages is not none }}{% if e.stale %} <span class="muted">(stale)</span>{% endif %}</td></tr>{% endfor %}
</table></div>{% endif %}
{% if a.bindings_to_decide %}<h2>Control bindings to decide</h2>
<div class="wrap"><table><tr><th>Binding</th><th>Sub-control</th><th>Class</th><th>Version waiting</th></tr>
{% for b in a.bindings_to_decide %}<tr><td>{{ b.binding }}</td><td>{{ b.sub_control }}</td><td>{{ b.class }}</td>
<td>{{ b.waiting }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if a.briefings %}<h2>From Nomos's agents</h2>
<p class="muted">Explanations a triage agent wrote about findings on what you own. An agent wrote them
from what the estate says: check them against the findings they name.</p>
{% for b in a.briefings %}<div class="briefing"><h3>{{ b.observed.untrusted_subject }}</h3>
<p class="muted">{{ b.at|day }} · {{ b.job }} · {% for f in b.findings %}<a href="/findings/{{ f }}">{{ f }}</a>{% if not loop.last %}, {% endif %}{% endfor %}</p>
<p class="prose">{{ b.observed.untrusted_body }}</p></div>{% endfor %}{% endif %}
<p class="muted">You or your agent can answer each of these through Nomos's tools.</p>{% endblock %}""",
    "item.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>{{ i.observed.untrusted_label or i.id }}</h1>
<p class="muted">{{ i.id }} · {{ i.class }}{% if i.type %} · {{ i.type }}{% endif %}{% if i.owned_by_caller %} · <strong>you answer for this</strong>{% endif %}
 · <a href="/search?item={{ i.id }}#reach">what can reach it</a></p>
<h2>Owner</h2>
{% if i.owner.item %}<p>{{ item(i.owner.item) }}{% if i.owner.through %}<br><span class="muted">through {% for t in i.owner.through %}<a href="/items/{{ t }}">{{ t }}</a>{% if not loop.last %}, {% endif %}{% endfor %}</span>{% endif %}</p>
{% if i.owner.answered_by and i.owner.answered_by.id != i.owner.item.id %}<p class="muted">Answered for by {{ item(i.owner.answered_by) }}</p>{% endif %}
{% else %}<p class="note">No owner is known{% if i.owner.known %} ({{ i.owner.known }}){% endif %}.</p>{% endif %}
{% if i.systems %}<h2>Systems</h2><p>{% for x in i.systems %}<a href="/items/{{ x }}">{{ x }}</a>{% if not loop.last %}, {% endif %}{% endfor %}</p>{% endif %}
<h2>Open findings</h2>
{% if findings %}<div class="wrap"><table><tr><th>Severity</th><th>Finding</th><th>State</th><th class="nowrap">Since</th></tr>
{% for f in findings %}<tr><td class="sev-{{ f.severity.effective }}">{{ f.severity.effective }}</td>
<td><a href="/findings/{{ f.id }}">{{ f.observed.untrusted_title }}</a><br><span class="muted">{{ f.norm }}</span></td>
<td>{{ f.state }}</td><td class="nowrap">{{ f.since|day }}</td></tr>{% endfor %}</table></div>
{% else %}<p class="muted">None that you can see.</p>{% endif %}
<h2>Attributes</h2>
<div class="wrap"><table><tr><th>Attribute</th><th>Value</th><th>Known</th></tr>
{% for name, a in i.attributes|dictsort %}<tr><td class="nowrap">{{ name }}</td><td>{{ a.observed.untrusted_value|value }}</td>
<td class="{{ 'sev-medium' if a.known != 'current' }}">{{ a.known }}</td></tr>{% else %}
<tr><td colspan="3" class="muted">None.</td></tr>{% endfor %}</table></div>
<h2>Neighbours</h2>
<div id="graph" class="graph" data-item="{{ i.id }}" hidden></div>
{# Cytoscape adds an inline style unless an element has this id; the policy would refuse it. #}
<template id="__________cytoscape_stylesheet"></template>
<p class="muted"><span id="graph-status"></span> <a id="graph-open" hidden></a></p>
{% if n.not_visible %}<p class="muted">{{ n.not_visible }} more that you may not see.</p>{% endif %}
{% if n.truncated %}<p class="note">There are more relationships than are shown.</p>{% endif %}
<div class="wrap"><table><tr><th>Relationship</th><th>Item</th><th>Known</th></tr>
{% for e in neighbours %}<tr><td class="nowrap">{% if e.out %}→ {{ e.verb }}{% else %}<span class="muted">← {{ e.verb }}</span>{% endif %}</td>
<td>{{ item(e.node) }}{% if e.node.open_findings %}<br><span class="sev-{{ e.node.worst }}">{{ e.node.open_findings }} open finding{{ "s" if e.node.open_findings > 1 }}</span>{% endif %}</td>
<td class="{{ 'sev-medium' if e.known != 'current' }}">{{ e.known }}</td></tr>{% else %}
<tr><td colspan="3" class="muted">None that you can see.</td></tr>{% endfor %}</table></div>
{% for src in scripts %}<script src="/static/{{ src }}"></script>{% endfor %}
{% endblock %}""",
    "finding.html": """{% extends "base.html" %}{% from "macros.html" import item, hidden with context %}{% block main %}
<h1>{{ f.observed.untrusted_title }}</h1>
<p class="muted">{{ f.id }} · {{ f.norm }} · <span class="sev-{{ f.severity.effective }}">{{ f.severity.effective }}</span>{% if f.severity.effective != f.severity.base %} (raised from {{ f.severity.base }}{% if f.severity.raised_for %} for {{ f.severity.raised_for|join(", ") }}{% endif %}){% endif %}
 · {{ f.state }} since {{ f.since|day }} · opened {{ f.opened_at|day }}</p>
<div class="wrap"><table><tr><th>Item</th><th>Why</th></tr><tr><td>{{ item(f.item) }}</td>
<td><ul>{% for r in f.observed.untrusted_reasons %}<li>{{ r }}</li>{% endfor %}</ul>
<span class="muted">Opened: {{ f.observed.untrusted_why_opened }}</span></td></tr></table></div>
{% if done %}<p class="note ok">{{ done }}</p>{% endif %}
{% if f.norm_owned_by_caller %}<p class="muted">You own its norm.</p>{% endif %}
{% if f.answered_by_caller and f.state != "resolved" %}<h2>Answer</h2>
<p class="muted">You answer for its item. Until it is answered it escalates when it falls due. Your agent
can answer it through Nomos's tools as well.</p>
<div class="answers">
<form class="card" method="post" action="/findings/{{ f.id }}/answer">{{ hidden("acknowledge") }}
<h3>Acknowledge</h3><span class="muted">The finding is right, and it will be fixed.</span>
<label>What will be done, and by when<textarea name="plan" rows="3" maxlength="2000"></textarea></label>
<button class="primary">Acknowledge</button></form>
<form class="card" method="post" action="/findings/{{ f.id }}/answer">{{ hidden("waiver") }}
<h3>Ask for a waiver</h3><span class="muted">Accept it for a time. The norm's owner decides.</span>
<label>Why<textarea name="why" rows="2" required maxlength="2000"></textarea></label>
<label>What is done in its place<textarea name="instead" rows="2" required maxlength="2000"></textarea></label>
<label>Until<input type="date" name="until" required min="{{ today }}" max="{{ year_on }}"></label>
<button>Ask for a waiver</button></form>
<form class="card" method="post" action="/findings/{{ f.id }}/answer">{{ hidden("dispute") }}
<h3>Dispute the norm</h3><span class="muted">The norm is wrong for this item. The norm's owner answers.</span>
<label>Why<textarea name="why" rows="3" required maxlength="2000"></textarea></label>
<button>Dispute</button></form>
</div>{% endif %}
{% if f.answers.waiver or f.answers.request or f.answers.dispute %}<h2>Standing</h2><ul>
{% if f.answers.waiver %}<li>Waived{% if f.answers.waiver.until %} until {{ f.answers.waiver.until|day }}{% endif %}.</li>{% endif %}
{% if f.answers.request %}<li>A waiver is asked for{% if f.answers.request.until %}, until {{ f.answers.request.until|day }}{% endif %}, and not yet decided.</li>{% endif %}
{% if f.answers.dispute %}<li>The norm is disputed, and the dispute not yet answered.</li>{% endif %}</ul>{% endif %}
{% if f.narrower %}<h2>A narrower grant</h2><ul>{% for n in f.narrower %}<li>{{ n.summary }}{% if n.write_with %}<br><span class="muted">{{ n.write_with }}</span>{% endif %}</li>{% endfor %}</ul>{% endif %}
<h2>What the norm read</h2>
<div class="wrap"><table><tr><th>Fact</th><th>Value</th><th>From</th></tr>
{% for x in f.facts %}<tr><td class="nowrap">{{ x.predicate }}</td><td>{{ x.observed.untrusted_value|value }}</td><td class="muted">{{ x.source }}</td></tr>{% else %}
<tr><td colspan="3" class="muted">The norm cited no fact of the item; its reasons say what it found.</td></tr>{% endfor %}</table></div>
<h2>Answers</h2>
<div class="wrap"><table><tr><th class="nowrap">When</th><th>Said</th><th>By</th><th>Detail</th></tr>
{% for x in f.answers.answers %}<tr><td class="nowrap">{{ x.at|day }}</td><td>{{ x.kind }}</td>
<td>{% if x.by %}<a href="/items/{{ x.by }}">{{ x.by }}</a>{% endif %}</td><td>{{ x.detail|value }}</td></tr>{% else %}
<tr><td colspan="4" class="muted">Nothing has been said yet.</td></tr>{% endfor %}</table></div>
<h2>History</h2>
<div class="wrap"><table><tr><th class="nowrap">When</th><th>Event</th><th>Detail</th></tr>
{% for x in f.history %}<tr><td class="nowrap">{{ x.at|day }}</td><td>{{ x.event }}</td><td>{{ x.observed.untrusted_detail|value }}</td></tr>{% endfor %}
</table></div>{% endblock %}""",
    "candidate.html": """{% extends "base.html" %}{% from "macros.html" import hidden with context %}{% block main %}
<h1>Confirm a system</h1>
<p class="muted">Candidate {{ c.system }}. {% if c.unclaimed %}Nomos found it, and found no likely owner for
it.{% else %}Nomos found it and thinks you own it.{% endif %} Confirming it names you
its owner, gives it a permanent identifier and enters it in the catalog.</p>
<form class="card" method="post" action="/systems/candidates/{{ c.system }}">{{ hidden("confirm") }}
<label>Name<input type="text" name="name" value="{{ c.observed.untrusted_name }}" required maxlength="200"></label>
<fieldset><legend>Its tier</legend>
{% for t in tiers %}{% set d = worded[t] %}<label class="choice"><input type="radio" name="criticality" value="{{ t }}">
<span><strong>{{ t }}</strong>{% if d %} <span class="muted">as worded in version {{ d.version }}</span><br>{{ d.untrusted_definition }}{% else %}<br><span class="muted">Its wording has not been read from Pallas.</span>{% endif %}</span></label>
{% endfor %}<label class="choice"><input type="radio" name="criticality" value="" checked>
<span>Not now <span class="muted">(it can be set later)</span></span></label></fieldset>
<label>Why it is yours, and why this tier<textarea name="rationale" rows="2" required maxlength="2000"></textarea></label>
<button class="primary">Confirm</button></form>{% endblock %}""",
    "approvals.html": """{% extends "base.html" %}{% from "macros.html" import item, hidden with context %}{% block main %}
<h1>Approvals</h1>
<p class="muted">Each of these is for you to commit or decline. Committing is your own act, not your agent's,
and needs a sign-in from the last {{ fresh_minutes }} minutes{% if not fresh %}: yours is older, so
<a href="/login?fresh=1&amp;next={{ here|urlencode }}">sign in again</a> to commit{% endif %}. Declining needs only
that you are signed in, and says why.</p>
{% if not (drafts or waivers or remediations) %}<p class="muted">Nothing is waiting for your approval.</p>{% endif %}
{% for d in drafts %}<section class="card approval{{ ' stale' if d.stale }}" id="{{ d.draft }}">
<h2>{{ d.observed.untrusted_says }}</h2>
<p class="muted">{{ d.draft }} · {{ d.kind }} · prepared {{ d.prepared_at|day }}{% if d.prepared_by %} by {{ d.prepared_by.observed.untrusted_label or d.prepared_by.id }}{% endif %} · expires {{ d.expires_at|day }}</p>
<p>Why: {{ d.observed.untrusted_rationale }}</p>
<p class="muted">The change itself:</p><pre>{{ d.args|tojson(indent=2) }}</pre>
{% if d.what_if %}{% set w = d.what_if %}<p>If committed, findings would open: <strong>{{ w.opened|length }}</strong>,
close: <strong>{{ w.closed|length }}</strong>, change: <strong>{{ w.changed|length }}</strong>{% if w.not_shown %}
(and {{ w.not_shown }} you may not see){% endif %}.</p>
{% if w.by_owner %}<div class="wrap"><table><tr><th>Who answers</th><th>Open</th><th>Close</th><th>Change</th></tr>
{% for o, c in w.by_owner|dictsort %}<tr><td>{% if o != "nobody" %}<a href="/items/{{ o }}">{{ o }}</a>{% else %}<span class="muted">no one</span>{% endif %}</td>
<td>{{ c.opened }}</td><td>{{ c.closed }}</td><td>{{ c.changed }}</td></tr>{% endfor %}</table></div>{% endif %}{% endif %}
{% if d.state != "waiting" %}<p class="note">It is {{ d.state }}.</p>
{% else %}{% if d.stale %}<p class="note">What this was prepared against has changed since. It cannot be committed:
decline it, and have it prepared again.</p>{% endif %}
<div class="decide">{% if d.may_commit and not d.stale %}{% if fresh %}<form method="post" action="/approvals/{{ d.draft }}">{{ hidden("commit") }}
<button class="primary">Commit</button></form>{% else %}<a class="button" href="/login?fresh=1&amp;next=/approvals/{{ d.draft }}">Sign in again to commit</a>{% endif %}{% endif %}
<form method="post" action="/approvals/{{ d.draft }}">{{ hidden("decline") }}
<label>Why decline{% if not d.may_commit %} (withdraw){% endif %}<input type="text" name="why" required maxlength="2000"></label><button>Decline</button></form></div>{% endif %}
</section>{% endfor %}
{% for f in waivers %}{% set r = f.answers.request %}<section class="card approval" id="{{ f.id }}">
<h2>Waive “{{ f.observed.untrusted_title }}” for {{ f.item.observed.untrusted_label or f.item.id }}{% if r.until %}, until {{ r.until|day }}{% endif %}</h2>
<p class="muted"><a href="/findings/{{ f.id }}">{{ f.id }}</a> · {{ f.norm }} · <span class="sev-{{ f.severity.effective }}">{{ f.severity.effective }}</span> · asked {{ r.at|day }}{% if r.by %} by <a href="/items/{{ r.by }}">{{ r.by }}</a>{% endif %}</p>
<p>Why: {{ r.why|value }}</p><p>Instead: {{ r.instead|value }}</p>
<div class="decide">{% if fresh %}<form method="post" action="/findings/{{ f.id }}/waiver">{{ hidden("grant") }}
<button class="primary">Grant the waiver</button></form>{% else %}<a class="button" href="/login?fresh=1&amp;next=/approvals%23{{ f.id }}">Sign in again to grant</a>{% endif %}
<form method="post" action="/findings/{{ f.id }}/waiver">{{ hidden("refuse") }}
<label>Why refuse<input type="text" name="why" required maxlength="2000"></label><button>Refuse</button></form></div>
</section>{% endfor %}
{% for r in remediations %}{% set a = actions[r.action] %}<section class="card approval" id="rem-{{ r.remediation }}">
<h2>{{ a.title }} on <a href="/items/{{ r.item }}">{{ r.item }}</a></h2>
<p class="muted">Remediation {{ r.remediation }} · {{ r.action }} version {{ r.version }} · for <a href="/findings/{{ r.finding }}">{{ r.finding }}</a></p>
<p>{{ a.change }}</p><p class="muted">Undone by: {{ a.undo }}</p>
<p class="muted">Its parameters, as read from the facts, and what else it reaches:</p>
<pre>{{ {"params": r.params, "blast_radius": r.blast_radius}|tojson(indent=2) }}</pre>
<div class="decide">{% if fresh %}<form method="post" action="/remediations/{{ r.remediation }}">{{ hidden("approve") }}
<button class="primary">Approve this change</button></form>{% else %}<a class="button" href="/login?fresh=1&amp;next=/approvals%23rem-{{ r.remediation }}">Sign in again to approve</a>{% endif %}
<form method="post" action="/remediations/{{ r.remediation }}">{{ hidden("refuse") }}
<label>Why refuse<input type="text" name="why" required maxlength="2000"></label><button>Refuse</button></form></div>
</section>{% endfor %}
{% endblock %}""",
    "search.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>Search</h1>
<datalist id="classes">{% for c in classes %}<option value="{{ c }}">{% endfor %}</datalist>
<form class="search" method="get" action="/search">
<label>Text in the label or id<input type="text" name="text" value="{{ q.text }}"></label>
<label>Class<input type="text" name="class" list="classes" value="{{ q['class'] }}"></label>
<label>Type<input type="text" name="type" value="{{ q.type }}"></label>
<label>With an open finding of the norm<input type="text" name="norm" value="{{ q.norm }}"></label>
<label>At or above severity<select name="severity"><option value="">any</option>
{% for v in levels %}<option{% if q.severity == v %} selected{% endif %}>{{ v }}</option>{% endfor %}</select></label>
<label>Answered for by (a per_ id, or "me")<input type="text" name="owner" value="{{ q.owner }}"></label>
<label class="wide">Attributes, one to a line: <code>name = value</code>, or <code>name = a | b</code> for any of them
<textarea name="where" rows="2">{{ q.where }}</textarea></label>
<p><button class="primary">Search</button></p></form>
{% if error %}<p class="note">{{ error }}</p>{% endif %}
{% if result %}<p class="muted">{{ result["items"]|length }}{% if result.cursor %}+{% endif %} found{% if result.unknown %}; {{ result.unknown }} more could not be told, because an attribute asked for is not known of them{% endif %}.</p>
<div class="wrap"><table><tr><th>Item</th><th>Id</th><th></th></tr>
{% for i in result["items"] %}<tr><td>{{ item(i) }}</td><td class="muted">{{ i.id }}</td><td>{% if i.owned_by_caller %}yours{% endif %}</td></tr>{% else %}
<tr><td colspan="3" class="muted">Nothing that you can see.</td></tr>{% endfor %}</table></div>
{% if result.cursor %}<p><a href="/search?{{ more }}">More</a></p>{% endif %}{% endif %}
<h2 id="reach">What can reach an item</h2>
<form class="search" method="get" action="/reach">
<label>Item (its id)<input type="text" name="item" value="{{ r.item }}" required></label>
<label>Direction<select name="direction"><option value="to"{% if r.direction != "from" %} selected{% endif %}>what can reach it</option>
<option value="from"{% if r.direction == "from" %} selected{% endif %}>what it can reach</option></select></label>
<label>Along (relationships, comma-separated; ^ walks one backwards)<input type="text" name="along" value="{{ r.along }}" required></label>
<label>Only to items of class<input type="text" name="far" list="classes" value="{{ r.far }}"></label>
<p><button>Find paths</button></p></form>
{% endblock %}""",
    "findings.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>Findings</h1>
<form class="search" method="get" action="/findings">
<label>State<select name="state">{% for v in ("open", "resolved", "all") %}<option{{ " selected" if q.state == v }}>{{ v }}</option>{% endfor %}</select></label>
<label>Severity<select name="severity"><option value="">any</option>{% for v in levels|reverse %}<option{{ " selected" if q.severity == v }}>{{ v }}</option>{% endfor %}</select></label>
<label>Norm<input type="text" name="norm" value="{{ q.norm }}"></label>
<label>Who answers (“me”, or a per_ identifier)<input type="text" name="owner" value="{{ q.owner }}"></label>
<label>Order<select name="order">{% for v, label in (("", "most severe"), ("at_stake", "most at stake")) %}<option value="{{ v }}"{{ " selected" if q.order == v }}>{{ label }}</option>{% endfor %}</select></label>
<button class="primary">List</button></form>
<p class="muted">On items you own or under norms you own, {% if q.order == "at_stake" %}most at stake first, as Aletheia says, then most severe{% else %}most severe and oldest first{% endif %}. At stake is Aletheia's band for the system, and if what the finding bears on failed; it never changes the severity.</p>
<div class="wrap"><table><tr><th>Severity</th><th>Finding</th><th>Item</th><th>At stake</th><th>State</th><th class="nowrap">Since</th></tr>
{% for f in r.findings %}<tr><td class="sev-{{ f.severity.effective }}">{{ f.severity.effective }}</td>
<td><a href="/findings/{{ f.id }}">{{ f.observed.untrusted_title }}</a><br><span class="muted">{{ f.norm }}</span></td>
<td>{{ item(f.item) }}</td><td>{% if f.at_stake and f.at_stake.known %}{{ f.at_stake.band or "unbudgeted" }}{% if f.at_stake.band_if_failed %}, {{ f.at_stake.band_if_failed }} if failed{% endif %}{% if f.at_stake.breach_open %}, breach open{% endif %}{% if f.at_stake.stale %} <span class="muted">(stale)</span>{% endif %}{% elif f.at_stake %}<span class="muted">not known</span>{% endif %}</td>
<td>{{ f.state }}</td><td class="nowrap">{{ f.since|day }}</td></tr>{% else %}
<tr><td colspan="6" class="muted">None.</td></tr>{% endfor %}</table></div>
{% if r.cursor %}<p><a href="/findings?{{ more }}">More</a></p>{% endif %}{% endblock %}""",
    "systems.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>Systems</h1>
<div class="wrap"><table><tr><th>System</th><th>State</th><th>Tier</th><th>Owner</th><th>Members</th>{% for lv in levels|reverse %}<th>{{ lv }}</th>{% endfor %}</tr>
{% for x in systems %}<tr><td>{% if x.state == "candidate" %}<a href="/systems/candidates/{{ x.system }}">{{ x.observed.untrusted_name }}</a><br><span class="muted">candidate {{ x.system }}{% if x.unclaimed %} · no likely owner{% endif %}</span>{% else %}<a href="/items/{{ x.system }}">{{ x.observed.untrusted_name }}</a><br><span class="muted">{{ x.system }}{% if x.owned_by_caller %} · yours{% endif %}</span>{% endif %}</td>
<td>{{ x.state }}</td><td>{{ x.criticality or "" }}</td><td>{% if x.owner %}{{ item(x.owner) }}{% endif %}</td><td>{{ x.members if x.members is not none }}</td>
{% for lv in levels|reverse %}<td class="{{ 'sev-' ~ lv if x.open_findings and x.open_findings[lv] }}">{{ x.open_findings[lv] if x.open_findings else "" }}</td>{% endfor %}</tr>{% else %}
<tr><td colspan="9" class="muted">None that you can see.</td></tr>{% endfor %}</table></div>
<p class="muted">Open findings are those you may see.</p>{% endblock %}""",
    "norms.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>Norms</h1>
<form class="search" method="get" action="/norms">
<label>Origin<input type="text" name="origin" value="{{ q.origin }}"></label>
<label>Class<input type="text" name="class" value="{{ q['class'] }}"></label>
<button class="primary">List</button></form>
<div class="wrap"><table><tr><th>Norm</th><th>Severity</th><th>Owner</th><th>Origin</th><th>Conform</th><th>Deviate</th><th>Unknown</th></tr>
{% for n in norms %}<tr><td>{{ n.observed.untrusted_title }}<br><span class="muted">{{ n.norm }}{% if n.classes %} · {{ n.classes|join(", ") }}{% endif %}{% if n.owned_by_caller %} · yours{% endif %}</span></td>
<td class="sev-{{ n.severity }}">{{ n.severity }}</td><td>{% if n.owner %}{{ item(n.owner) }}{% else %}<span class="muted">no one</span>{% endif %}</td>
<td>{{ n.origin }}{% for r in n.references %}<br><span class="muted">{{ r.benchmark }} {{ r.version }} {{ r.recommendation }}</span>{% endfor %}</td>
<td>{{ n.results.conforms }}</td><td>{% if n.results.deviates %}<a href="/findings?norm={{ n.norm|urlencode }}">{{ n.results.deviates }}</a>{% else %}0{% endif %}</td><td>{{ n.results.unknown }}</td></tr>{% else %}
<tr><td colspan="7" class="muted">None.</td></tr>{% endfor %}</table></div>
<p class="muted">Counts are of the items you may see.</p>{% endblock %}""",
    "actions.html": """{% extends "base.html" %}{% block main %}
<h1>Actions</h1>
{% if a.stopped_everywhere %}<p class="note">Every action is stopped.</p>{% endif %}
<div class="wrap"><table><tr><th>Action</th><th>Enabled</th><th>Change</th><th>Undone by</th></tr>
{% for x in a.actions %}<tr><td>{{ x.title }}<br><span class="muted">{{ x.action }} · version {{ x.version }}</span></td>
<td>{{ "yes" if x.enabled else "no" }}</td><td>{{ x.change }}</td><td class="muted">{{ x.undo }}</td></tr>{% endfor %}</table></div>
<h2>Stops in force</h2>
<div class="wrap"><table><tr><th>Stop</th><th>Over</th><th>Why</th><th class="nowrap">Since</th></tr>
{% for x in a.stops %}<tr><td>{{ x.stop }}</td><td>{{ "everything" if x.scope == "all" else x.scope }}</td><td>{{ x.observed.untrusted_why }}</td><td class="nowrap">{{ x.at|day }}</td></tr>{% else %}
<tr><td colspan="4" class="muted">None that you can see.</td></tr>{% endfor %}</table></div>
<h2>Remediations</h2>
<div class="wrap"><table><tr><th>Remediation</th><th>Action</th><th>State</th><th>Finding</th><th>Item</th><th class="nowrap">Last step</th></tr>
{% for x in a.remediations %}<tr><td>{{ x.remediation }}</td><td>{{ x.action }}</td><td>{{ x.state }}</td>
<td><a href="/findings/{{ x.finding }}">{{ x.finding }}</a></td><td><a href="/items/{{ x.item }}">{{ x.item }}</a></td><td class="nowrap">{{ x.at|day }}</td></tr>{% else %}
<tr><td colspan="6" class="muted">None that you can see.</td></tr>{% endfor %}</table></div>{% endblock %}""",
    "reach.html": """{% extends "base.html" %}{% from "macros.html" import item %}{% block main %}
<h1>{% if g.direction == "to" %}What can reach{% else %}What is reached from{% endif %} <a href="/items/{{ g.item }}">{{ g.item }}</a></h1>
<p>{{ g.reachable_from if g.direction == "to" else g.reaches }} found{% if g.truncated %}; the shortest {{ g.paths|length }} shown{% endif %}.
Known: <span class="{{ 'sev-medium' if g.known != 'current' }}">{{ g.known }}</span>.</p>
{% if not g.complete %}<p class="note">The search is not complete: some steps are not known of {{ g.gaps|length }} items it passed, so a path through them could be missing.</p>{% endif %}
{% if g.stopped_at_authority %}<p class="note">The search stopped at items you may not see.</p>{% endif %}
{% for path in g.paths %}<div class="card"><p>{{ item(path.far) }}</p><ol>
{% for i in path["items"] %}<li><a href="/items/{{ i }}">{{ i }}</a>{% if not loop.last %}{% set h = path.hops[loop.index0] %}
<span class="muted"> {{ h.verb }} ({{ h.known }}{% if h.sources %}, from {{ h.sources|join(", ") }}{% endif %})</span>{% endif %}</li>{% endfor %}</ol></div>
{% else %}<p class="muted">No path found.</p>{% endfor %}
<p><a href="/search?item={{ g.item }}">Search again</a></p>{% endblock %}""",
}


@dataclass
class WebSettings:
    issuer: str
    # The web view's own registration with the identity provider.
    client_id: str = ""
    client_secret: str = ""
    public_url: str = "http://localhost:8480"
    session_secret: str = ""

    @property
    def development(self) -> bool:
        return self.issuer.startswith("file:")

    @classmethod
    def from_env(cls, environ=os.environ) -> WebSettings:
        return cls(
            issuer=environ.get("NOMOS_ISSUER", "").rstrip("/"),
            client_id=environ.get("NOMOS_WEB_CLIENT_ID", ""),
            client_secret=environ.get("NOMOS_WEB_CLIENT_SECRET", ""),
            public_url=environ.get("NOMOS_PUBLIC_URL", "http://localhost:8480").rstrip("/"),
            session_secret=environ.get("NOMOS_SESSION_SECRET", ""),
        )

    def problems(self) -> list[str]:
        """What stops the web view being served, if anything."""
        out = []
        if not self.issuer:
            out.append("NOMOS_ISSUER is not set")
        if len(self.session_secret) < 32:
            out.append("NOMOS_SESSION_SECRET must be at least 32 random characters")
        if not self.development and not self.client_id:
            out.append("NOMOS_WEB_CLIENT_ID is not set")
        return out


def _value(v) -> str:
    """A value as text: strings as they are, anything else as JSON."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False, sort_keys=True)


def _where(text: str) -> dict:
    """`name = value` lines as a search's `where`; `a | b` is any of them, and
    a value that reads as JSON (true, 3, null) is taken as that."""
    out: dict = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, eq, value = line.partition("=")
        if not eq or not name.strip():
            raise ValueError(f"not `name = value`: {line.strip()}")

        def one(v: str):
            v = v.strip()
            try:
                return json.loads(v)
            except ValueError:
                return v

        values = [one(v) for v in value.split("|")]
        out[name.strip()] = values if len(values) > 1 else values[0]
    return out


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - the issuer's https URL
        return json.load(r)


def discovery(issuer: str, fetch: Callable[[str], dict] = _get_json) -> dict:
    meta = fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if meta.get("issuer") != issuer:
        raise auth.Unauthenticated("the issuer's discovery document names another issuer")
    return meta


def exchange_code(token_endpoint: str, fields: dict) -> dict:
    """Trade the code the provider sent back for the person's ID token."""
    request = urllib.request.Request(
        token_endpoint,
        data=urllib.parse.urlencode(fields).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - from discovery
        return json.load(response)


def first_run_code(store: Store, settings: WebSettings, given: str | None = None) -> str | None:
    """The code that lets the first person to sign in become Nomos's first
    owner (STACK 100), or None once there is one. NOMOS_SETUP_CODE where it is
    set (at least 16 characters); otherwise a new one each start, printed to
    the server's log, which only whoever runs the server can read."""
    if decide.holders(store):
        return None
    code = given or os.environ.get("NOMOS_SETUP_CODE", "").strip()
    if code and len(code) < 16:
        raise SystemExit("NOMOS_SETUP_CODE must be at least 16 characters")
    where = f"{settings.public_url}/claim"
    # /claim makes a person the directory lists the owner, so that comes first.
    first = "once a directory that lists you has been read (collect directory, reconcile), "
    if code:
        print(
            f"Nomos has no owner: {first}sign in at {where} with NOMOS_SETUP_CODE.",
            file=sys.stderr,
        )
        return code
    code = secrets.token_urlsafe(18)
    print(
        f"Nomos has no owner: {first}sign in at {where} with the setup code {code}", file=sys.stderr
    )
    return code


def create_app(
    store: Store,
    settings: WebSettings,
    id_verifier: auth.Verifier | None = None,
    config: Callable[[], dict] | None = None,
    exchange: Callable[[str, dict], dict] = exchange_code,
    clock: Callable[[], float] = time.time,
    lock: threading.Lock | None = None,
    setup_code: str | None = None,
) -> Starlette:
    """The web view over one store. `id_verifier` checks the ID tokens the
    provider issues to this view (their audience is its client id); `config`
    gives the provider's discovery document. `lock` serialises use of the
    store's one connection with anything else served from the same process."""
    if problems := settings.problems():
        raise SystemExit("the web view cannot start: " + "; ".join(problems))
    dev = auth.DevIssuer(settings.issuer.removeprefix("file:")) if settings.development else None
    if not dev:
        id_verifier = id_verifier or auth.Verifier(settings.issuer, settings.client_id)
        cached: dict = {}
        config = config or (lambda: cached.setdefault("c", discovery(settings.issuer)))
    lock = lock or threading.Lock()
    with lock:
        claim_code = first_run_code(store, settings, setup_code)
    secure = settings.public_url.startswith("https://")
    secret = settings.session_secret.encode()
    env = Environment(loader=DictLoader(TEMPLATES), autoescape=select_autoescape(default=True))
    env.filters["day"] = lambda t: (t or "")[:10]
    env.filters["value"] = _value

    # --- signed cookies ---

    def seal(data: dict) -> str:
        body = _b64(json.dumps(data, separators=(",", ":")).encode())
        return f"{body}.{hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()}"

    def unseal(value: str | None) -> dict | None:
        if not value or "." not in value:
            return None
        body, mac = value.rsplit(".", 1)
        good = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, good):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except ValueError:
            return None
        return data if data.get("exp", 0) > clock() else None

    def set_cookie(response: Response, name: str, data: dict, seconds: int) -> None:
        response.set_cookie(
            name,
            seal({**data, "exp": clock() + seconds}),
            max_age=seconds,
            httponly=True,
            samesite="lax",
            secure=secure,
            path="/",
        )

    # --- rendering ---

    def page(
        request: Request, name: str, status: int = 200, headers=HEADERS, **context
    ) -> HTMLResponse:
        session = unseal(request.cookies.get(SESSION_COOKIE))
        html = env.get_template(name).render(
            who=session["email"] if session else None,
            dev=dev is not None,
            csrf=session["csrf"] if session else "",
            fresh_minutes=FRESH_SECONDS // 60,
            **context,
        )
        return HTMLResponse(html, status_code=status, headers=headers)

    def message(request: Request, title: str, text: str, status: int) -> HTMLResponse:
        return page(request, "message.html", status, title=title, message=text)

    def local(path: str | None) -> str:
        """Only ever send someone back to a page of ours."""
        return path if path and path.startswith("/") and not path.startswith("//") else "/"

    def principal(session: dict) -> auth.Principal:
        """The person as the tools know them, from what their sign-in said."""
        claims = {
            "iss": session["iss"],
            "sub": session["sub"],
            "email": session["email"],
            "email_verified": True,
            "auth_time": session["auth_time"],
        }
        return auth.principal(store, claims, now=clock())

    def signed_in(handler):
        def wrapped(request: Request):
            session = unseal(request.cookies.get(SESSION_COOKIE))
            if session is None:
                target = urllib.parse.quote(local(request.url.path))
                return RedirectResponse(f"/login?next={target}", status_code=303)
            with lock:
                try:
                    p = principal(session)
                except auth.Forbidden as e:
                    return message(request, "You cannot use Nomos yet", str(e), 403)
                if p.person is None:
                    text = (
                        f"No person in Nomos's inventory has the email {p.email}. The directory "
                        "Nomos reads must list you, with that email verified."
                    )
                    if not decide.holders(store):
                        # The first run: /claim needs the person it makes the owner.
                        text += (
                            " Nomos has no owner yet: read a directory that lists you "
                            "(nomos collect directory, then nomos reconcile), then come back "
                            "to /claim with the setup code."
                        )
                    return message(request, "You cannot use Nomos yet", text, 403)
                try:
                    return handler(request, p)
                except tools.ToolError as e:
                    status = {"not_found": 404, "not_permitted_for_tier": 403}.get(e.code, 400)
                    return message(request, "That could not be done", e.message, status)

        return wrapped

    def start_session(next_: str, issuer: str, claims: dict) -> Response:
        now = clock()
        response = RedirectResponse(next_, status_code=303)
        set_cookie(
            response,
            SESSION_COOKIE,
            {
                "iss": issuer,
                "sub": claims["sub"],
                "email": claims["email"].lower(),
                # When the person signed in at the provider, if it says.
                "auth_time": min(float(claims.get("auth_time", now)), now),
                "csrf": secrets.token_urlsafe(24),
            },
            SESSION_SECONDS,
        )
        response.delete_cookie(LOGIN_COOKIE, path="/")
        return response

    # --- sign-in ---

    def login(request: Request):
        next_ = local(request.query_params.get("next"))
        state = secrets.token_urlsafe(24)
        if dev:
            response = page(request, "dev_login.html", title="Sign in", next=next_, state=state)
            set_cookie(response, LOGIN_COOKIE, {"state": state, "next": next_}, 600)
            return response
        fresh = request.query_params.get("fresh") == "1"
        nonce, proof = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        query = {
            "response_type": "code",
            "client_id": settings.client_id,
            "redirect_uri": f"{settings.public_url}/callback",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": _b64(hashlib.sha256(proof.encode()).digest()),
            "code_challenge_method": "S256",
        }
        if fresh:
            # Ask the provider to have the person sign in again, now.
            query |= {"prompt": "login", "max_age": "0"}
        try:
            endpoint = config()["authorization_endpoint"]
        except (KeyError, OSError, ValueError, auth.Unauthenticated):
            return message(
                request, "Sign-in failed", "The identity provider could not be reached.", 502
            )
        response = RedirectResponse(f"{endpoint}?{urllib.parse.urlencode(query)}", status_code=303)
        pending = {"state": state, "nonce": nonce, "proof": proof, "next": next_}
        set_cookie(response, LOGIN_COOKIE, pending, 600)
        return response

    async def dev_login(request: Request):
        """The development issuer's sign-in: an email, and nothing to check it."""
        if not dev:
            return message(request, "Not found", "There is no such page.", 404)
        pending = unseal(request.cookies.get(LOGIN_COOKIE))
        form = await request.form()
        if pending is None or not hmac.compare_digest(pending["state"], str(form.get("state", ""))):
            return message(request, "Sign-in failed", "Please start again.", 400)
        email = str(form.get("email", "")).strip().lower()
        if "@" not in email:
            return message(request, "Sign-in failed", "That is not an email.", 400)
        return start_session(
            pending["next"], dev.issuer, {"sub": email, "email": email, "auth_time": clock()}
        )

    def callback(request: Request):
        pending = unseal(request.cookies.get(LOGIN_COOKIE))
        if pending is None or not hmac.compare_digest(
            pending["state"], request.query_params.get("state", "")
        ):
            return message(
                request,
                "Sign-in failed",
                "The sign-in response did not match a request from this browser. Please try again.",
                400,
            )
        code = request.query_params.get("code")
        if not code:
            return message(
                request, "Sign-in failed", "The identity provider did not sign you in.", 400
            )
        try:
            tokens = exchange(
                config()["token_endpoint"],
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": f"{settings.public_url}/callback",
                    "client_id": settings.client_id,
                    "client_secret": settings.client_secret,
                    "code_verifier": pending["proof"],
                },
            )
            claims = id_verifier.verify(tokens["id_token"])
        except auth.Unauthenticated as e:
            return message(request, "Sign-in failed", str(e), 400)
        except (KeyError, OSError, ValueError):
            return message(
                request,
                "Sign-in failed",
                "The identity provider could not be reached or gave an unusable answer.",
                502,
            )
        if not hmac.compare_digest(str(claims.get("nonce", "")), pending["nonce"]):
            return message(request, "Sign-in failed", "The sign-in was not for this request.", 400)
        if not claims.get("email") or claims.get("email_verified") is not True:
            return message(
                request,
                "Sign-in failed",
                "The identity provider did not give a verified email, which is how Nomos "
                "knows people.",
                400,
            )
        return start_session(pending["next"], settings.issuer, claims)

    def logout(request: Request):
        response = RedirectResponse("/", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    # --- pages ---

    def home(request: Request, p: auth.Principal):
        actions = tools.call(store, p, "list_my_actions", {})
        return page(request, "home.html", title="Waiting on you", a=actions)

    def item_page(request: Request, p: auth.Principal):
        i = tools.call(store, p, "get_item", {"item": request.path_params["ident"]})
        findings = [tools.call(store, p, "get_finding", {"finding": f}) for f in i["open_findings"]]
        n = tools.call(store, p, "get_neighbourhood", {"item": i["id"]})
        nodes = {x["id"]: x for x in n["nodes"]}
        neighbours = sorted(
            (
                {
                    "out": e["from"] == i["id"],
                    "verb": e["verb"],
                    "node": nodes[e["to"] if e["from"] == i["id"] else e["from"]],
                    "known": e["known"],
                }
                for e in n["edges"]
            ),
            key=lambda e: (not e["out"], e["verb"], e["node"]["id"]),
        )
        title = i["observed"]["untrusted_label"] or i["id"]
        return page(
            request,
            "item.html",
            headers=GRAPH_HEADERS,
            title=title,
            i=i,
            findings=findings,
            n=n,
            neighbours=neighbours,
            scripts=SCRIPTS,
        )

    def neighbourhood(request: Request, p: auth.Principal):
        n = tools.call(store, p, "get_neighbourhood", {"item": request.path_params["ident"]})
        return JSONResponse(n, headers=HEADERS)

    def finding_page(request: Request, p: auth.Principal):
        f = tools.call(store, p, "get_finding", {"finding": request.path_params["ident"]})
        today = datetime.fromtimestamp(clock(), UTC).date()
        return page(
            request,
            "finding.html",
            title=f["observed"]["untrusted_title"],
            f=f,
            done=DONE.get(request.query_params.get("done", "")),
            idem=secrets.token_urlsafe(12),
            today=today.isoformat(),
            year_on=(today + timedelta(days=365)).isoformat(),
        )

    def posted(handler):
        """A form a person sent from one of our pages: it must carry their
        session's CSRF token. Then as any page, as the person."""
        inner = signed_in(handler)

        async def wrapped(request: Request):
            session = unseal(request.cookies.get(SESSION_COOKIE))
            form = {k: str(v).strip() for k, v in (await request.form()).items()}
            if session is not None and not hmac.compare_digest(
                session["csrf"], form.get("csrf", "")
            ):
                return message(
                    request,
                    "That could not be done",
                    "The form was not one this browser was given. Go back, reload it and try again.",
                    403,
                )
            request.state.form = form
            return await run_in_threadpool(inner, request)

        return wrapped

    def answer(request: Request, p: auth.Principal):
        form, f = request.state.form, request.path_params["ident"]
        kind, key = form.get("kind"), form.get("idem") or secrets.token_urlsafe(12)
        common = {"finding": f, "idempotency_key": f"web:{key}"}
        if kind == "acknowledge":
            plan = form.get("plan", "")
            args = {"rationale": plan or "acknowledged in the web view"}
            args |= {"plan": plan} if plan else {}
            tools.call(store, p, "acknowledge_finding", common | args)
        elif kind == "waiver":
            args = {k: form.get(k, "") for k in ("why", "instead", "until")}
            tools.call(store, p, "request_waiver", common | args | {"rationale": args["why"]})
        elif kind == "dispute":
            why = form.get("why", "")
            tools.call(store, p, "dispute_norm", common | {"why": why, "rationale": why})
        else:
            return message(request, "That could not be done", "There is no such answer.", 400)
        return RedirectResponse(f"/findings/{f}?done={kind}", status_code=303)

    def fresh(request: Request) -> bool:
        session = unseal(request.cookies.get(SESSION_COOKIE)) or {}
        return clock() - float(session.get("auth_time", 0)) <= FRESH_SECONDS

    def again(target: str) -> RedirectResponse:
        """To sign in afresh, and then back to the same card."""
        query = urllib.parse.urlencode({"fresh": "1", "next": target})
        return RedirectResponse(f"/login?{query}", status_code=303)

    # -- the first-run claim (STACK 100) --

    def claim_page(request: Request, p: auth.Principal):
        return page(request, "claim.html", title="Set up Nomos", open=not decide.holders(store))

    def claim(request: Request, p: auth.Principal):
        if not fresh(request):
            return again("/claim")
        code = request.state.form.get("code", "")
        if claim_code is None or not hmac.compare_digest(code.encode(), claim_code.encode()):
            return message(request, "That could not be done", "That is not the setup code.", 403)
        try:
            decide.claim(store, p.person, f"claim:{p.email}")
        except (auth.Forbidden, ValueError) as e:
            return message(request, "That could not be done", str(e), 403)
        return RedirectResponse("/", status_code=303)

    def approvals(request: Request, p: auth.Principal):
        mine = tools.call(store, p, "list_my_actions", {})
        only = request.path_params.get("ident")
        if only:
            drafts_ = [tools.call(store, p, "get_approval", {"draft": only})]
        else:
            drafts_ = [
                tools.call(store, p, "get_approval", {"draft": d["draft"]})
                for d in mine["approvals_to_commit"]
            ]
        waivers = [
            tools.call(store, p, "get_finding", {"finding": f["id"]})
            for f in mine["to_decide"]
            if f["asks"] == "waiver" and not only
        ]
        return page(
            request,
            "approvals.html",
            title="Approvals",
            drafts=drafts_,
            waivers=waivers,
            remediations=[] if only else mine["remediations_to_approve"],
            actions={a.name: a for a in actuate.ACTIONS.values()},
            fresh=fresh(request),
            here=request.url.path,
            idem=secrets.token_urlsafe(12),
        )

    def decide_draft(request: Request, p: auth.Principal):
        form, ident = request.state.form, request.path_params["ident"]
        try:
            n = drafts.number(ident)
            d = drafts.get(store, n)
        except (ValueError, LookupError):
            raise tools.ToolError("not_found", f"no draft {ident}") from None
        if not drafts.visible(store, d, p.person):
            raise tools.ToolError("not_found", f"no draft {ident}")
        try:
            if form.get("kind") == "commit":
                if not fresh(request):
                    return again(f"/approvals/{ident}")
                drafts.commit(store, p, n)
            elif form.get("kind") == "decline":
                drafts.decline(store, p, n, form.get("why", ""))
            else:
                return message(request, "That could not be done", "There is no such answer.", 400)
        except auth.Forbidden as e:
            return message(request, "That could not be done", str(e), 403)
        except (drafts.Stale, drafts.Gone) as e:
            return message(request, "That could not be done", str(e), 409)
        except ValueError as e:
            return message(request, "That could not be done", str(e), 400)
        return RedirectResponse(f"/approvals/{ident}", status_code=303)

    def decide_waiver(request: Request, p: auth.Principal):
        form, f = request.state.form, request.path_params["ident"]
        grant = form.get("kind") == "grant"
        if grant and not fresh(request):
            return again(f"/approvals#{f}")
        args = {
            "finding": f,
            "grant": grant,
            "idempotency_key": f"web:{form.get('idem') or secrets.token_urlsafe(12)}",
            "rationale": form.get("why") or "granted in the web view",
        }
        tools.call(store, p, "decide_waiver", args)
        return RedirectResponse(f"/findings/{f}", status_code=303)

    def decide_remediation(request: Request, p: auth.Principal):
        form = request.state.form
        try:
            rid = int(request.path_params["n"])
        except ValueError:
            raise tools.ToolError("not_found", "no such remediation") from None
        approve = form.get("kind") == "approve"
        if approve and not fresh(request):
            return again(f"/approvals#rem-{rid}")
        args = {
            "remediation": rid,
            "approve": approve,
            "idempotency_key": f"web:{form.get('idem') or secrets.token_urlsafe(12)}",
            "rationale": form.get("why") or "approved in the web view",
        } | ({"note": form["why"]} if form.get("why") else {})
        r = tools.call(store, p, "approve_remediation", args)
        return RedirectResponse(f"/findings/{r['finding']}", status_code=303)

    def candidate(p: auth.Principal, n: str) -> tuple[dict, dict]:
        # Those proposed to the caller, and those proposed to no one.
        listed = tools.call(store, p, "list_systems", {})
        for c in listed["systems"]:
            if c["state"] == "candidate" and str(c["system"]) == n:
                return c, listed.get("criticality_tiers", {})
        raise tools.ToolError("not_found", f"no candidate system {n} proposed to you")

    def candidate_page(request: Request, p: auth.Principal):
        c, tiers = candidate(p, request.path_params["n"])
        return page(
            request,
            "candidate.html",
            title="Confirm a system",
            c=c,
            tiers=systems.TIERS,
            worded=tiers,
            idem=secrets.token_urlsafe(12),
        )

    def confirm(request: Request, p: auth.Principal):
        form = request.state.form
        c, _tiers = candidate(p, request.path_params["n"])
        args = {
            "system": c["system"],
            "idempotency_key": f"web:{form.get('idem') or secrets.token_urlsafe(12)}",
            "rationale": form.get("rationale", ""),
        }
        if form.get("name") and form["name"] != c["observed"]["untrusted_name"]:
            args["name"] = form["name"]
        if form.get("criticality"):
            args["criticality"] = form["criticality"]
        got = tools.call(store, p, "confirm_system", args)
        return RedirectResponse(f"/items/{got['system']}", status_code=303)

    def classes() -> list[str]:
        return [
            r[0]
            for r in store.conn.execute(
                "SELECT DISTINCT class FROM item WHERE g = %s ORDER BY 1",
                (store.graph(reconcile.VIEW),),
            )
        ]

    def search(request: Request, p: auth.Principal):
        fields = ("text", "class", "type", "norm", "severity", "owner", "where", "cursor")
        q = {k: request.query_params.get(k, "").strip() for k in fields}
        r = {k: request.query_params.get(k, "") for k in ("item", "direction", "along", "far")}
        context = {"q": q, "r": r, "levels": severity.LEVELS, "classes": classes()}
        args: dict = {k: q[k] for k in ("text", "class", "type", "cursor") if q[k]}
        if q["norm"] or q["severity"]:
            args["finding"] = {k: q[k] for k in ("norm", "severity") if q[k]}
        if q["owner"]:
            me = q["owner"] == "me"
            args["owner"] = tools.call(store, p, "whoami", {})["person"]["id"] if me else q["owner"]
        try:
            if q["where"]:
                args["where"] = _where(q["where"])
        except ValueError as e:
            return page(request, "search.html", title="Search", error=str(e), **context)
        if not any(q[k] for k in fields if k != "cursor"):
            return page(request, "search.html", title="Search", **context)
        result = tools.call(store, p, "search_items", args | {"limit": 100})
        more = urllib.parse.urlencode(
            {k: v for k, v in q.items() if v} | {"cursor": result["cursor"] or ""}
        )
        return page(request, "search.html", title="Search", result=result, more=more, **context)

    def reach(request: Request, p: auth.Principal):
        qp = request.query_params
        args = {
            "item": qp.get("item", "").strip(),
            "direction": "from" if qp.get("direction") == "from" else "to",
            "along": [v.strip() for v in qp.get("along", "").split(",") if v.strip()],
            "paths": 20,
        }
        if qp.get("far", "").strip():
            args["from" if args["direction"] == "to" else "to"] = {"class": qp["far"].strip()}
        g = tools.call(store, p, "reach", args)
        return page(request, "reach.html", title="Reach", g=g)

    def findings_list(request: Request, p: auth.Principal):
        fields = ("state", "severity", "norm", "owner", "order", "cursor")
        q = {k: request.query_params.get(k, "").strip() for k in fields}
        q["state"] = q["state"] if q["state"] in ("open", "resolved", "all") else "open"
        q["order"] = q["order"] if q["order"] == "at_stake" else ""
        args = {k: q[k] for k in ("state", "severity", "norm", "order", "cursor") if q[k]}
        if q["owner"]:
            me = q["owner"] == "me"
            args["owner"] = tools.call(store, p, "whoami", {})["person"]["id"] if me else q["owner"]
        r = tools.call(store, p, "list_findings", args | {"limit": 100})
        more = urllib.parse.urlencode(
            {k: v for k, v in q.items() if v} | {"cursor": r["cursor"] or ""}
        )
        return page(
            request, "findings.html", title="Findings", r=r, q=q, more=more,
            levels=severity.LEVELS,
        )  # fmt: skip

    def systems_list(request: Request, p: auth.Principal):
        got = tools.call(store, p, "list_systems", {})["systems"]
        return page(request, "systems.html", title="Systems", systems=got, levels=severity.LEVELS)

    def norms_list(request: Request, p: auth.Principal):
        q = {k: request.query_params.get(k, "").strip() for k in ("origin", "class")}
        got = tools.call(store, p, "list_norms", {k: v for k, v in q.items() if v})["norms"]
        return page(request, "norms.html", title="Norms", norms=got, q=q)

    def actions_list(request: Request, p: auth.Principal):
        got = tools.call(store, p, "list_actions", {})
        return page(request, "actions.html", title="Actions", a=got)

    def stylesheet(request: Request):
        return Response(CSS, media_type="text/css", headers={"Cache-Control": "max-age=3600"})

    scripts = {name: (STATIC / name).read_bytes() for name in SCRIPTS}

    def script(request: Request):
        body = scripts.get(request.path_params["name"])
        if body is None:
            return Response("Not found", status_code=404, media_type="text/plain")
        return Response(
            body,
            media_type="text/javascript",
            headers={"Cache-Control": "max-age=3600", "X-Content-Type-Options": "nosniff"},
        )

    return Starlette(
        routes=[
            Route("/", signed_in(home)),
            Route("/items/{ident}", signed_in(item_page)),
            Route("/items/{ident}/neighbourhood", signed_in(neighbourhood)),
            Route("/findings", signed_in(findings_list)),
            Route("/systems", signed_in(systems_list)),
            Route("/norms", signed_in(norms_list)),
            Route("/actions", signed_in(actions_list)),
            Route("/findings/{ident}", signed_in(finding_page)),
            Route("/findings/{ident}/answer", posted(answer), methods=["POST"]),
            Route("/findings/{ident}/waiver", posted(decide_waiver), methods=["POST"]),
            Route("/claim", signed_in(claim_page)),
            Route("/claim", posted(claim), methods=["POST"]),
            Route("/approvals", signed_in(approvals)),
            Route("/approvals/{ident}", signed_in(approvals)),
            Route("/approvals/{ident}", posted(decide_draft), methods=["POST"]),
            Route("/remediations/{n}", posted(decide_remediation), methods=["POST"]),
            Route("/systems/candidates/{n}", signed_in(candidate_page)),
            Route("/systems/candidates/{n}", posted(confirm), methods=["POST"]),
            Route("/search", signed_in(search)),
            Route("/reach", signed_in(reach)),
            Route("/login", login),
            Route("/login", dev_login, methods=["POST"]),
            Route("/callback", callback),
            Route("/logout", logout),
            Route("/static/app.css", stylesheet),
            Route("/static/{name}", script),
        ]
    )


def serialised(app, lock: threading.Lock):
    """A WSGI app that uses the store only while holding the lock. Its
    responses are whole bodies, so the lock is released once it is built."""

    def handle(environ, start_response):
        with lock:
            return list(app(environ, start_response))

    return handle


def server(store: Store, api_app, settings: WebSettings | None) -> Starlette:
    """Everything `nomos serve` serves: the web view, where it can start, and
    the tools, MCP, answers and feeds at their own paths (DESIGN 13.6)."""
    from a2wsgi import WSGIMiddleware
    from starlette.routing import Mount

    lock = threading.Lock()
    routes = list(create_app(store, settings, lock=lock).routes) if settings else []
    routes.append(Mount("", app=WSGIMiddleware(serialised(api_app, lock))))
    return Starlette(routes=routes)
