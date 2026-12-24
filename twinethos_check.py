#!/usr/bin/env python3
"""TwinEthos AI-law check, the script of the TwinEthos GitHub Action (action.yml runs it).

It asks the hosted TwinEthos MCP server which AI-law controls apply to the AI integration patterns and markets the
workflow names, and writes them to the job summary: the controls ranked as TwinEthos's build plan ranks them, each with
the guard to build and its rules (citation, lane, the date it applies from), the dated obligations of the next 90 days,
the data date and the not-legal-advice notice; with `sarif: true` also a SARIF 2.1.0 file for code scanning.

What it sends: the patterns, jurisdictions, sectors and controls named in the workflow, and the API key in the
Authorization header. It never reads or sends the repository's code, and never prints the key. It is a review prompt:
nothing it writes says whether the code meets or fails any law.

Python 3.8 or later, standard library only (no pip install). Inputs come from environment variables that action.yml
sets (INPUT_API_KEY and so on), never from the command line, so the key stays out of process listings.

Where the key can go: `server-url` must be an https:// address on twinethos.com or one of its subdomains (http:// or
https:// for localhost, 127.0.0.1 and [::1] only), and no redirect is followed, so the Authorization header is never
re-sent to another address. Server text printed to the log is escaped (and printed with workflow commands stopped), so
it cannot run a workflow command; step outputs refuse a line break; the SARIF file stays inside GITHUB_WORKSPACE.

Exit codes: 0 done; 1 `fail-on: in-force` and a control with binding law in force applies; 2 the check could not run
(a refused input, a server or network failure, or an unexpected error).
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# --- generated constants (tools/generate_github_action.py writes these from the TwinEthos sources) ---
ACTION_VERSION = "1.1.3"
DEFAULT_SERVER_URL = "https://api.twinethos.com/mcp"
SITE = "https://www.twinethos.com"
CLIENT_NAME = "twinethos-github-action"
KEY_HELP = "https://api.twinethos.com/account"
NOTICE = "Informational data only — not legal advice. Rules are not reviewed by a lawyer one by one (the terms and this notice cover the data); recommended guardrails (tier recommended_guardrail) are TwinEthos's opinion, not law. Detection findings are evidence, not legal conclusions. Terms: https://www.twinethos.com/terms/"
# --- end of generated constants ---

PROTOCOL_VERSION = "2025-06-18"
COMING_WITHIN_DAYS = 90
CONTROLS_PER_CALL = 5          # the compact records of a few controls at a time, as the overview's `next` suggests
COMPACT_LIMIT = 200            # a compact page ends by size (about 60,000 characters) well before this
MAX_PAGES = 500                # a guard against a server that never stops paging
TIMEOUT_SECONDS = 90
RETRIES = 3                    # for 429 and 5xx answers and network errors
MAX_WAIT_SECONDS = 60
SUMMARY_LIMIT = 1_000_000      # GitHub refuses a step summary over 1 MiB
FAIL_ON = ("none", "in-force")
SERVER_DOMAIN = "twinethos.com"                # `server-url` may name only this domain (https) or this machine
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
LANE_LEVEL = {"binding_in_force": "warning"}   # SARIF level by lane; every other lane is "note", never "error"
LANE_TEXT = {
    "binding_in_force": "binding law in force",
    "binding_not_in_force": "binding law, not yet applying",
    "soft_law_or_standard": "standard or guidance",
    "best_practice": "best practice",
    "recommended_guardrail": "TwinEthos recommended guardrail (opinion, not law)",
}
# Run 9, AQ-35: the cross-cutting view of each control, by lane in the server's order (the page's `maps` keys)
MAP_TEXT = {
    "federal_national": "federal/national law",
    "state_local": "state/local law",
    "regulation": "regulation",
    "standards": "standards",
    "soft_law": "soft law",
    "guardrails": "TwinEthos guardrails (opinion, not law)",
}
MAPS_TEXT = ("Also maps to: what the same guard addresses across every jurisdiction TwinEthos covers, by lane, beside "
             "the control's primary (its top-ranked binding law here). Binding law ranks above soft law, and soft law "
             "above TwinEthos guardrails, which are opinion, not law. A mapping says what a fix addresses; it never "
             "says the code meets or complies with any of them.")
REVIEW_PROMPT = ("This is a review prompt, not a finding: TwinEthos did not read or receive this repository's code. "
                 "It lists what TwinEthos's data says applies to the AI integration patterns and markets this "
                 "workflow named; it does not say whether the code meets or fails any law.")


class ActionError(Exception):
    """The check could not run; the message is safe to show (it never holds the key)."""


# ---------------------------------------------------------------- inputs
def split_list(value):
    """A list input: comma- or newline-separated, blanks dropped, order kept, each once."""
    items = [x.strip() for x in re.split(r"[,\n]", value or "")]
    return list(dict.fromkeys(x for x in items if x))


def read_inputs(env):
    def get(name, default=""):
        return (env.get("INPUT_" + name.upper().replace("-", "_")) or default).strip()

    key = get("api-key")
    if not key:
        raise ActionError("The `api-key` input is empty. Store a TwinEthos API key as a repository secret (for "
                          "example TWINETHOS_API_KEY) and pass it as `api-key: ${{ secrets.TWINETHOS_API_KEY }}`. "
                          f"Keys for CI: {KEY_HELP}")
    fail_on = get("fail-on", "none").lower()
    if fail_on not in FAIL_ON:
        raise ActionError(f"`fail-on` must be one of: {', '.join(FAIL_ON)}.")
    sarif = get("sarif", "false").lower()
    if sarif not in ("true", "false"):
        raise ActionError("`sarif` must be true or false.")
    url = get("server-url", DEFAULT_SERVER_URL)
    check_server_url(url)
    sarif_file = get("sarif-file", "twinethos.sarif")
    if "\r" in sarif_file or "\n" in sarif_file:
        raise ActionError("`sarif-file` must be one line (no line breaks).")
    if sarif == "true":
        sarif_path(env, sarif_file)      # refused here, before any call, if it leaves the workspace
    return {
        "key": key,
        "server_url": url,
        "patterns": split_list(get("patterns")),
        "jurisdictions": split_list(get("jurisdictions", "US")),
        "sectors": split_list(get("sectors")),
        "conditions": split_list(get("conditions")),
        "fail_on": fail_on,
        "sarif": sarif == "true",
        "sarif_file": sarif_file,
    }


def check_server_url(url):
    """`server-url` may only name TwinEthos (https:// on twinethos.com or a subdomain) or this machine (http:// or
    https:// on localhost, 127.0.0.1 or [::1]): the API key is sent there, so nowhere else is accepted."""
    rule = ("`server-url` must be an https:// address on twinethos.com or one of its subdomains (http:// is allowed "
            "only for localhost, 127.0.0.1 and [::1]). Leave the default for normal use.")
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port                                   # raises ValueError on a malformed port
    except ValueError:
        raise ActionError(rule) from None
    host = (parts.hostname or "").lower()
    if parts.username is not None or parts.password is not None or not host:
        raise ActionError(rule)
    local = host in LOCAL_HOSTS
    ours = host == SERVER_DOMAIN or host.endswith("." + SERVER_DOMAIN)
    if not ((parts.scheme == "https" and (ours or local)) or (parts.scheme == "http" and local)):
        raise ActionError(rule)


def sarif_path(env, sarif_file):
    """Where the SARIF file goes: `sarif-file` under GITHUB_WORKSPACE; a path that resolves outside it is refused."""
    workspace = env.get("GITHUB_WORKSPACE")
    if not workspace:
        return os.path.join(".", sarif_file)
    root = os.path.realpath(workspace)
    path = os.path.realpath(os.path.join(root, sarif_file))
    try:
        inside = os.path.commonpath([root, path]) == root and path != root
    except ValueError:                               # another drive (Windows)
        inside = False
    if not inside:
        raise ActionError("`sarif-file` must be a file path inside the workspace (GITHUB_WORKSPACE), relative to it; "
                          "this one resolves outside it.")
    return path


# ---------------------------------------------------------------- MCP over streamable HTTP
class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follows no redirect. urllib's default handler re-sends the request's headers, the Authorization header with
    the API key included, to wherever a 3xx points, another origin too; here every 3xx comes back as an HTTP error
    status instead (McpClient.post stops on it with a message), so the key goes only to `server-url`."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def urllib_send(url, data, headers, timeout=TIMEOUT_SECONDS):
    """POST and return (status, headers with lower-case names, body bytes); an HTTP error status (a 3xx redirect
    included: none is followed) is returned, not raised. A network failure raises OSError (urllib.error.URLError is
    one)."""
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with OPENER.open(request, timeout=timeout) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read()
    except urllib.error.HTTPError as err:
        body = err.read() if hasattr(err, "read") else b""
        return err.code, {k.lower(): v for k, v in (err.headers or {}).items()}, body


def parse_body(content_type, body, want_id):
    """The JSON-RPC message answering `want_id` from a JSON body or an SSE stream (text/event-stream)."""
    text = body.decode("utf-8", errors="replace")
    if "text/event-stream" in (content_type or ""):
        messages, data = [], []
        for line in text.splitlines() + [""]:
            if line.startswith("data:"):
                data.append(line[5:].lstrip(" ") if line[5:6] == " " else line[5:])
            elif not line.strip() and data:
                messages.append("\n".join(data))
                data = []
        for raw in messages:
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            for item in msg if isinstance(msg, list) else [msg]:
                if isinstance(item, dict) and item.get("id") == want_id:
                    return item
        raise ActionError("The TwinEthos server's event stream held no answer to the request.")
    try:
        msg = json.loads(text)
    except ValueError:
        raise ActionError("The TwinEthos server sent an answer that is not JSON.") from None
    if isinstance(msg, list):
        msg = next((m for m in msg if isinstance(m, dict) and m.get("id") == want_id), None)
    if not isinstance(msg, dict):
        raise ActionError("The TwinEthos server's answer held no JSON-RPC response.")
    return msg


class McpClient:
    def __init__(self, url, key, send=urllib_send, sleep=time.sleep):
        self.url, self.key, self.send, self.sleep = url, key, send, sleep
        self.session = None
        self.protocol = None
        self.next_id = 0

    def headers(self):
        out = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "Authorization": "Bearer " + self.key, "User-Agent": f"{CLIENT_NAME}/{ACTION_VERSION}"}
        if self.protocol:
            out["MCP-Protocol-Version"] = self.protocol
        if self.session:
            out["Mcp-Session-Id"] = self.session
        return out

    def post(self, message):
        """Send one JSON-RPC message; the response (None for a notification). Retries 429, 5xx and network errors."""
        data = json.dumps(message).encode("utf-8")
        for attempt in range(RETRIES + 1):
            last = attempt == RETRIES
            try:
                status, headers, body = self.send(self.url, data, self.headers())
            except OSError as err:
                if last:
                    raise ActionError(f"Could not reach the TwinEthos server ({type(err).__name__}). Try again later.") \
                        from None
                self.sleep(min(2 ** (attempt + 1), MAX_WAIT_SECONDS))
                continue
            if status in (401, 403):
                raise ActionError(f"The TwinEthos server refused the API key (HTTP {status}). Check that `api-key` "
                                  "reads a repository secret holding a current TwinEthos API key (keys can expire "
                                  f"or be replaced). Keys for CI: {KEY_HELP}")
            if status == 429 or status >= 500:
                if last:
                    if status == 429:
                        raise ActionError("The TwinEthos server's rate limit for this key was reached (HTTP 429) "
                                          f"after {RETRIES} retries. Each key has a per-minute limit: run the check "
                                          "again later, or narrow it with `conditions`.")
                    raise ActionError(f"The TwinEthos server answered HTTP {status} after {RETRIES} retries. Try "
                                      "again later.")
                self.sleep(wait_seconds(headers.get("retry-after"), attempt))
                continue
            if 300 <= status < 400:
                raise ActionError(f"The TwinEthos server answered with a redirect (HTTP {status}). The check follows "
                                  "no redirect, so the API key is never sent to another address: check that "
                                  "`server-url` is the server's own address (leave the default for normal use).")
            if status == 202 and "id" not in message:
                return None
            if status != 200:
                raise ActionError(f"The TwinEthos server answered HTTP {status}.")
            if headers.get("mcp-session-id"):
                self.session = headers["mcp-session-id"]
            if "id" not in message:
                return None
            return parse_body(headers.get("content-type"), body, message["id"])
        raise ActionError("No answer from the TwinEthos server.")   # not reached

    def request(self, method, params):
        self.next_id += 1
        reply = self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        if reply.get("error"):
            err = reply["error"]
            text = err.get("message") if isinstance(err, dict) else str(err)
            raise ActionError(f"The TwinEthos server refused {method}: {redact(str(text), self.key)}")
        return reply.get("result") or {}

    def initialize(self):
        result = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                             "clientInfo": {"name": CLIENT_NAME, "version": ACTION_VERSION}})
        self.protocol = result.get("protocolVersion") or PROTOCOL_VERSION
        self.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def call_tool(self, name, arguments):
        """A tool's answer as the dict the server returns (structuredContent, or the JSON text content)."""
        result = self.request("tools/call", {"name": name, "arguments": arguments})
        texts = [c.get("text", "") for c in result.get("content") or [] if isinstance(c, dict) and c.get("type") == "text"]
        if result.get("isError"):
            raise ActionError(f"The TwinEthos tool {name} failed: {redact(' '.join(texts), self.key)}")
        if isinstance(result.get("structuredContent"), dict):
            return result["structuredContent"]
        for text in texts:
            try:
                value = json.loads(text)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
        raise ActionError(f"The TwinEthos tool {name} returned no data.")


def wait_seconds(retry_after, attempt):
    try:
        value = float(retry_after)
    except (TypeError, ValueError):
        value = 2 ** (attempt + 1)
    return max(1.0, min(value, MAX_WAIT_SECONDS))


def redact(text, key):
    return text.replace(key, "[key]") if key else text


# ---------------------------------------------------------------- the review
class ReleaseChanged(Exception):
    """The data release changed between pages: start again."""


def filters(inputs):
    return {k: inputs[k] for k in ("patterns", "jurisdictions", "sectors", "conditions") if inputs[k]}


def checked(answer):
    """A tool answer, or the reason it refused (release_changed restarts the review; anything else stops it)."""
    if answer.get("error") == "release_changed":
        raise ReleaseChanged()
    if answer.get("error"):
        raise ActionError(f"TwinEthos refused the request ({answer['error']}): {answer.get('note', '')}".strip())
    return answer


def overview_pages(client, inputs):
    args = dict(filters(inputs), view="overview")
    first, rows, offset = None, [], 0
    for _ in range(MAX_PAGES):
        page = checked(client.call_tool("review_checklist", dict(args, offset=offset, **(
            {"expect_release": first["release"]["version"]} if first and first.get("release") else {}))))
        first = first or page
        rows.extend(page.get("results") or [])
        offset = page.get("next_offset")
        if offset is None:
            return first, rows
    raise ActionError("The overview did not end after the page limit.")


def compact_records(client, inputs, controls, sectors, release):
    """Every compact record of the controls, a few controls a call, each paged to its end; the controls' guards; and
    the names of what each control's guard also maps to (the pages' `maps`, Run 9)."""
    base = {k: v for k, v in filters(inputs).items() if k != "conditions"}
    if sectors:
        base["sectors"] = sectors           # the overview's own sectors, so the records are the rules it counted
    records, guards, maps = [], {}, {}
    for i in range(0, len(controls), CONTROLS_PER_CALL):
        offset = 0
        for _ in range(MAX_PAGES):
            args = dict(base, view="compact", conditions=controls[i:i + CONTROLS_PER_CALL], limit=COMPACT_LIMIT,
                        offset=offset, **({"expect_release": release} if release else {}))
            page = checked(client.call_tool("review_checklist", args))
            records.extend(page.get("results") or [])
            guards.update(page.get("guards") or {})
            maps.update(page.get("maps") or {})
            offset = page.get("next_offset")
            if offset is None:
                break
        else:
            raise ActionError("The compact records did not end after the page limit.")
    return records, guards, maps


def coming_pages(client, inputs, release):
    """Every obligation start of the next COMING_WITHIN_DAYS days: the server pages the answer by size (Run 9), so
    each page is fetched to the end, from the same data release as the overview and for the same window: later pages
    send the first page's `today`, so a run that crosses midnight UTC skips nothing (Copilot on #183)."""
    args = dict({k: v for k, v in filters(inputs).items() if k in ("patterns", "jurisdictions")},
                within_days=COMING_WITHIN_DAYS, **({"expect_release": release} if release else {}))
    first, rows, offset = None, [], 0
    for _ in range(MAX_PAGES):
        page = checked(client.call_tool("coming_into_force", dict(args, **({"offset": offset} if offset else {}))))
        if first is None:
            first = page
            if page.get("today"):
                args["today"] = page["today"]
        rows.extend(page.get("results") or [])
        offset = page.get("next_offset")
        if offset is None:
            return dict(first, results=rows)
    raise ActionError("The obligations coming into force did not end after the page limit.")


def run_review(client, inputs):
    """The overview, the compact records of every control it lists, and the obligations of the next 90 days."""
    for attempt in range(2):
        try:
            first, rows = overview_pages(client, inputs)
            release = (first.get("release") or {}).get("version")
            sectors = (first.get("context") or {}).get("sectors")
            records, guards, maps = compact_records(client, inputs, [r["control"] for r in rows], sectors, release)
            coming = coming_pages(client, inputs, release)
            break
        except ReleaseChanged:
            if attempt:
                raise ActionError("The TwinEthos data release changed twice during the check. Run it again.") from None
    return {"overview": first, "controls": rows, "records": records, "guards": guards, "maps": maps, "coming": coming}


# ---------------------------------------------------------------- output
def rule_page(rule_id):
    """The rule's page on the TwinEthos site, which links each citation to the official text at its publisher."""
    if rule_id.startswith("guardrail."):
        return f"{SITE}/explore/guardrails/{rule_id[len('guardrail.'):]}/"
    return f"{SITE}/explore/law/{rule_id.split('.', 1)[0]}/#{rule_id}"


def control_page(control_id):
    return f"{SITE}/explore/control/{control_id[len('cond.'):] if control_id.startswith('cond.') else control_id}/"


def cell(value):
    """Text for a Markdown table cell: whole, on one line, its pipes escaped."""
    return re.sub(r"\s*\n\s*", " ", str(value if value is not None else "")).replace("|", "\\|").strip()


def link(text, url):
    text = cell(text).replace("[", "\\[").replace("]", "\\]")
    return f"[{text}]({url})" if url else text


def lane_of(record):
    if record.get("places"):
        return "; ".join(f"{', '.join(p.get('jurisdictions') or [])}: {p.get('lane')}"
                         + (f" from {p['applies_from']}" if p.get("applies_from") else "") for p in record["places"])
    return record.get("lane") or ""


def specifics_text(value):
    """A record's specifics as one text, each whole, in order (a specific given as {"text": ...} by its text)."""
    def one(v):
        return str(v.get("text", "") if isinstance(v, dict) else (v if v is not None else ""))
    if isinstance(value, list):
        return " ".join(t for t in (one(v).strip() for v in value) if t)
    return one(value).strip() if value else ""


def own_text(rec):
    """What a record adds to its control's guard, whole: ("replaces", its fix and specifics) when its own fix narrows
    or replaces the guard (`overrides_guard`); ("adds", its specifics) when it has specifics that add requirements to
    the guard (the New York Fashion Workers Act's separate consent with its recorded scope, purpose, pay and duration,
    say); (None, "") when it has neither."""
    specifics = specifics_text(rec.get("specifics"))
    if rec.get("overrides_guard"):
        return "replaces", (str(rec.get("fix") or "") + " " + specifics).strip()
    if specifics:
        return "adds", specifics
    return None, ""


def own_primary(rec):
    """True when the record is its control's primary itself: binding law that names no other primary, and neither a
    safe harbor nor a rule whose own fix replaces the guard (the server never makes those a primary; Run 9)."""
    return (not rec.get("primary") and str(rec.get("lane") or "").startswith("binding")
            and not rec.get("safe_harbor") and not rec.get("overrides_guard"))


def primary_of(recs):
    """(primary rule id or None, the "also maps to" counts) of a control from its records: the record that is its own
    primary (own_primary()) gives both; else the primary another record names."""
    for rec in recs:
        if own_primary(rec):
            return rec["rule_id"], rec.get("also_maps_to") or ""
    named = next((rec["primary"] for rec in recs if rec.get("primary")), None)
    own = next((rec for rec in recs if rec["rule_id"] == named), None) if named else None
    src = own or next((rec for rec in recs if rec.get("also_maps_to")), {})   # an own-fix record carries no map
    return named, (src.get("also_maps_to") or "")


def maps_lines(recs, names):
    """The control's cross-cutting view as Markdown lines: its primary, the counts, and the names by lane. A control
    whose every rule here has its own fix, which replaces the guard, says so instead (no primary, no map; Run 9)."""
    if recs and all(rec.get("overrides_guard") for rec in recs):
        return ["", "**Primary (binding law):** none in this answer: each rule here has its own fix, which replaces "
                    "the control's guard.",
                "", "**Also maps to:** not shown: the guard's map does not apply to a rule whose own fix replaces it."]
    primary, counts = primary_of(recs)   # every control shows it, "nothing else" when its primary maps alone
    cite = next((rec.get("citation") for rec in recs if rec["rule_id"] == primary), None) if primary else None
    lines = ["", "**Primary (binding law):** " + (link(primary, rule_page(primary)) + (f" ({cell(cite)})" if cite else "")
                                                  if primary else "none in this answer"),
             "", f"**Also maps to:** {cell(counts) or 'nothing else in the corpus'}."]
    if names:
        lines.append("")
        lines += [f"- {cell(MAP_TEXT.get(lane, lane))}: {cell('; '.join(str(n) for n in (got or [])))}"
                  for lane, got in names.items()]
    return lines


def summarize(review, inputs):
    """(Markdown for the job summary, figures for the step outputs)."""
    ov, rows, records, guards = review["overview"], review["controls"], review["records"], review["guards"]
    maps = review.get("maps") or {}
    by_control = {}
    for rec in records:
        by_control.setdefault(rec.get("guard_ref"), []).append(rec)
    in_force = [r for r in rows if r.get("in_force_in")]
    known = {rec.get("rule_id") for rec in records}
    starts = review["coming"].get("results") or []
    dated = [s for s in starts if s.get("rule_id") in known]
    notice = ov.get("notice") or NOTICE
    release = (ov.get("release") or {}).get("version", "")
    figures = {"controls": len(rows), "in-force": len(in_force), "data-as-of": ov.get("data_as_of", "")}

    sectors = (ov.get("context") or {}).get("sectors") or inputs["sectors"]
    asked = [f"patterns: {', '.join(inputs['patterns']) or 'all'}",
             f"jurisdictions: {', '.join(inputs['jurisdictions']) or 'all'}",
             "sectors: " + (", ".join(sectors) if inputs["sectors"] else "none named (rules for any sector)")]
    if inputs["conditions"]:
        asked.append(f"controls: {', '.join(inputs['conditions'])}")
    head = ["# TwinEthos AI-law check", "",
            f"**{cell(ov.get('summary', ''))}**", "",
            f"Asked for {'; '.join(asked)}. Data as of {ov.get('data_as_of', '')} (release {release}).", "",
            f"> {REVIEW_PROMPT}", ""]
    if ov.get("note"):
        head += [f"Server note: {cell(ov['note'])}", ""]
    left_out = ov.get("left_out") or {}
    if left_out.get("rules"):
        by = ", ".join(f"{name} {count}" for name, count in (left_out.get("by_sector") or {}).items())
        head += [f"Left out: {left_out['rules']} more rule{'s' if left_out['rules'] != 1 else ''} apply only in "
                 f"sectors this check did not name ({by}; a rule can name several sectors). If the app serves one of "
                 "them, name it in the `sectors` input; `all` lists every sector.", ""]
    if inputs["fail_on"] == "in-force":
        head += [f"`fail-on: in-force`: {len(in_force)} control{'s' if len(in_force) != 1 else ''} with binding law "
                 "in force apply" + (", so this step fails. That is a prompt to review those controls, not a finding "
                                    "of non-compliance." if in_force else "."), ""]

    table = ["## Controls that apply, ranked", "",
             "Ranked as TwinEthos's build plan ranks them: by the jurisdictions where binding law on each control is "
             "in force, then where it is coming, then by rules. Each control is one guard to build.", "",
             "| Rank | Control | Rules | Lanes | In force in | Coming in | Next date | Maps to (every jurisdiction) |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in rows:
        table.append(f"| {r.get('rank', '')} | {link(r.get('title') or r['control'], control_page(r['control']))} "
                     f"(`{cell(r['control'])}`) | {r.get('rules', '')} | {cell(r.get('lanes'))} | "
                     f"{cell(r.get('in_force_in', ''))} | {cell(r.get('coming_in', ''))} | {cell(r.get('next_date', ''))} | "
                     f"{cell(r.get('maps_to', ''))} |")
    table += ["", "Maps to: what each control's guard addresses across every jurisdiction TwinEthos covers, by lane "
              "(national: federal or national law; state: state or local law; guardrails: TwinEthos's opinion, not law).",
              ""]

    coming = [f"## Obligations that start applying in the next {COMING_WITHIN_DAYS} days", ""]
    if dated:
        coming += ["| Date | Rule | Phase | Lane | Jurisdictions | Citation |", "| --- | --- | --- | --- | --- | --- |"]
        for s in dated:
            coming.append(f"| {cell(s.get('date'))} | {link(s['rule_id'], rule_page(s['rule_id']))} | "
                          f"{cell(s.get('phase'))}{' (stayed)' if s.get('stayed') else ''} | {cell(s.get('lane'))} | "
                          f"{cell(', '.join(s.get('jurisdictions') or []))} | "
                          f"{link(s.get('citation'), s.get('source_url'))} |")
        coming.append("")
        coming += ["Dates come from each rule's encoded lifecycle and can change (amendments, stays, court orders): "
                   "check the official source before relying on one.", ""]
    else:
        coming += ["None for the rules above.", ""]
    other = len(starts) - len(dated)
    if other:
        coming += [f"{other} more dated obligation{'s' if other != 1 else ''} in the next {COMING_WITHIN_DAYS} days "
                   "{} on rules outside this answer's sectors or controls.".format("is" if other == 1 else "are"), ""]

    details = ["## The guard to build for each control, and its rules", "",
               "Lanes: " + "; ".join(f"`{k}` {v}" for k, v in LANE_TEXT.items()) + ". Each rule links to its "
               "TwinEthos page, which links every citation to the official text. " + MAPS_TEXT, "", ""]
    sections = []
    for r in rows:
        recs = by_control.get(r["control"], [])
        title = cell(r.get("title") or r["control"]).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        part = [f"<details><summary>{r.get('rank', '')}. {title} "
                f"({len(recs)} rule{'s' if len(recs) != 1 else ''})</summary>", "",
                f"**Guard to build** ([control page]({control_page(r['control'])})): {cell(guards.get(r['control'], ''))}"]
        part += maps_lines(recs, maps.get(r["control"]))
        part += ["", "| Rule | Lane | Applies from | Citation |", "| --- | --- | --- | --- |"]
        for rec in recs:
            part.append(f"| {link(rec['rule_id'], rule_page(rec['rule_id']))} | {cell(lane_of(rec))} | "
                        f"{cell(rec.get('applies_from') or '')} | {cell(rec.get('citation'))} |")
        for kind, heading in (("replaces", "Rules whose own fix narrows or replaces the guard:"),
                              ("adds", "Rules that require more than the guard (each rule's own specifics, in "
                                       "addition to the guard):")):
            own = [(rec, text) for rec in recs for k, text in [own_text(rec)] if k == kind]
            if own:
                part += ["", heading, ""]
                for rec, text in own:
                    part.append(f"- `{cell(rec['rule_id'])}`: {cell(text)}".rstrip())
        part += ["", "</details>", "", ""]
        sections.append("\n".join(part))

    tail = ["## Not legal advice", "", cell(notice), "",
            f"TwinEthos GitHub Action {ACTION_VERSION}. [How to use TwinEthos]({SITE}/docs/how-to-use/) · "
            f"[Terms]({SITE}/terms/)", ""]
    fixed = "\n".join(head + table + coming + details)
    end = "\n".join(tail)
    body, left = sections, 0
    while body and len((fixed + "\n".join(body) + end).encode("utf-8")) > SUMMARY_LIMIT - 2000:   # room for the note
        body, left = body[:-1], left + 1
    note = ([f"The details of the {left} lowest-ranked control{'s' if left != 1 else ''} are left out whole: the "
             "summary would pass GitHub's 1 MiB limit. Narrow the check with `conditions` or `sectors` to see "
             "them.", ""] if left else [])
    return fixed + "\n".join(body) + "\n".join(note) + ("\n" if note else "") + end, figures


def sarif(review, inputs, env):
    """SARIF 2.1.0: one result per rule (DX-2's mapping: rule_id to ruleId; lane and control in properties; citation
    and guard in message and help; level from the lane, never "error"). A review prompt, never a verdict on the code."""
    ov, guards, names_of = review["overview"], review["guards"], review.get("maps") or {}
    location = workflow_path(env)
    rules, results = [], []
    by_control = {}
    for rec in review["records"]:
        by_control.setdefault(rec.get("guard_ref"), []).append(rec)
    views = {control: primary_of(recs) for control, recs in by_control.items()}
    for rec in review["records"]:
        rid, control = rec["rule_id"], rec.get("guard_ref")
        guard = guards.get(control, "")
        level = LANE_LEVEL.get(rec.get("lane"), "note")
        kind, text = own_text(rec)
        own = {"replaces": " This rule's own fix narrows or replaces the guard: " + text,
               "adds": " This rule also requires, in addition to the guard: " + text}.get(kind, "")
        # Run 9, AQ-35: the control's view as the job summary shows it: its primary in this answer, on its own even
        # when nothing else maps, then what the guard also maps to beside it, counts and names by lane from the same
        # primary-excluded map; a rule whose own fix replaces the guard is left unmapped (Copilot on #183)
        mapped, also_text = {}, ""
        if control and not rec.get("overrides_guard"):
            primary, also = views.get(control, (None, ""))
            names = {lane: [str(n) for n in (got or [])] for lane, got in (names_of.get(control) or {}).items()}
            mapped = ({"primary": primary} | ({"also_maps_to": also} if also else {})
                      | ({"also_maps_to_names": names} if names else {}))   # primary None: no binding law here
            listed = " | ".join(f"{MAP_TEXT.get(lane, lane)}: {'; '.join(got)}" for lane, got in names.items())
            also_text = ((f" Primary (binding law) for this control in this answer: {primary}." if primary else "")
                         + (f" Also maps to (the same guard, every jurisdiction TwinEthos covers; it addresses them, "
                            f"it does not make the code meet them): {also}" + (f" ({listed})" if listed else "") + "."
                            if also else ""))
        rules.append({
            "id": rid,
            "name": control or rid,
            "shortDescription": {"text": f"{rec.get('citation', '')} ({lane_of(rec)})"},
            "fullDescription": {"text": str(rec.get("title") or rid)},
            "helpUri": rule_page(rid),
            "help": {"text": f"Guard to build: {guard}{own}{also_text}"},
            "defaultConfiguration": {"level": level},
            "properties": {"lane": rec.get("lane"), "control": control, "applies_from": rec.get("applies_from"),
                           **mapped, "tags": ["ai-law", "twinethos", rec.get("lane") or "lane"]},
        })
        result = {
            "ruleId": rid,
            "level": level,
            "message": {"text": (f"Review prompt: {rec.get('citation', '')} ({lane_of(rec)}"
                                 + (f", applies from {rec['applies_from']}" if rec.get("applies_from") else "")
                                 + f") applies to the AI integration patterns and markets this workflow named. Guard to "
                                 f"build: {guard}{own} TwinEthos did not read this code: this is not a finding "
                                 "that it meets or fails the law.")},
            "partialFingerprints": {"twinethosRule/v1": rid},
            "properties": {"lane": rec.get("lane"), "control": control, "applies_from": rec.get("applies_from"),
                           **mapped},
        }
        if location:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": location},
                                                         "region": {"startLine": 1}}}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "TwinEthos", "informationUri": SITE, "semanticVersion": ACTION_VERSION,
                                "rules": rules}},
            "automationDetails": {"id": "twinethos/"},
            "results": results,
            "properties": {"data_as_of": ov.get("data_as_of"), "release": (ov.get("release") or {}).get("version"),
                           "notice": ov.get("notice") or NOTICE, "review_prompt": REVIEW_PROMPT},
        }],
    }


def workflow_path(env):
    """The workflow file that ran the check (GITHUB_WORKFLOW_REF: owner/repo/path@ref), where SARIF results point,
    since TwinEthos reads no code to point at; None when it cannot be told."""
    ref = (env.get("GITHUB_WORKFLOW_REF") or "").split("@", 1)[0]
    parts = ref.split("/", 2)
    return parts[2] if len(parts) == 3 and parts[2] else None


def command_text(text):
    """Text for a workflow command (::error::): GitHub's escapes for %, CR and LF."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def log_lines(lines, out):
    """Print text that holds server or input text to the log so that it cannot run a workflow command: each line is
    escaped as command data is (%, CR and LF, so it stays one line that starts with our own words), and the lines are
    printed with workflow commands stopped (`::stop-commands::` with a one-time token, GitHub's documented way to
    print untrusted text), so not even the older `##[...]` form inside a line is read as a command."""
    token = "twinethos-" + os.urandom(16).hex()
    print(f"::stop-commands::{token}", file=out)
    for line in lines:
        print(command_text(line), file=out)
    print(f"::{token}::", file=out)


def output_lines(outputs):
    """The step outputs in GITHUB_OUTPUT's name=value form; a value with a line break is refused (it could add an
    output of its own)."""
    for name, value in outputs.items():
        if "\r" in str(value) or "\n" in str(value):
            raise ActionError(f"The step output `{name}` would hold a line break; nothing was written to the step "
                              "outputs.")
    return "".join(f"{k}={v}\n" for k, v in outputs.items())


def append(path, text):
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)


def check(env, send, sleep, out, state):
    """The check itself; main turns its failures into exit 2."""
    inputs = read_inputs(env)
    state["key"] = inputs["key"]
    client = McpClient(inputs["server_url"], inputs["key"], send=send, sleep=sleep)
    client.initialize()
    review = run_review(client, inputs)
    markdown, figures = summarize(review, inputs)
    outputs = dict(figures)
    if inputs["sarif"]:
        outputs["sarif-file"] = inputs["sarif_file"]
    lines = output_lines(outputs)              # refused before anything is written
    append(env.get("GITHUB_STEP_SUMMARY"), markdown)
    log = []
    if inputs["sarif"]:
        path = sarif_path(env, inputs["sarif_file"])
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(sarif(review, inputs, env), handle, indent=2, ensure_ascii=False)
        except OSError as err:
            raise ActionError(f"Could not write the SARIF file `{inputs['sarif_file']}` ({type(err).__name__}): "
                              "check that its folder exists in the workspace.") from None
        log.append(f"TwinEthos: wrote {inputs['sarif_file']} ({len(review['records'])} results)")
    append(env.get("GITHUB_OUTPUT"), lines)
    log.append(f"TwinEthos: {review['overview'].get('summary', '')} Data as of {figures['data-as-of']}.")
    log_lines(log, out)
    if inputs["fail_on"] == "in-force" and figures["in-force"]:
        print(f"::error title=TwinEthos::{figures['in-force']} control(s) with binding law in force apply "
              "(fail-on: in-force). This is a prompt to review them, not a finding of non-compliance.", file=out)
        return 1
    return 0


def main(env=None, send=urllib_send, sleep=time.sleep, out=sys.stdout):
    """Exit 0 done, 1 `fail-on: in-force` and a control with binding law in force applies, 2 the check could not run:
    a refused input, the server or the network, or any unexpected error (never 1, which means only fail-on)."""
    env = os.environ if env is None else env
    state = {"key": ""}
    try:
        return check(env, send, sleep, out, state)
    except ActionError as err:
        message = redact(str(err), state["key"])
    except Exception as err:   # noqa: BLE001 - anything unforeseen is "could not run" (2), never a fail-on result (1)
        message = redact(f"The check stopped on an unexpected error ({type(err).__name__}: {err}). Run it again; if "
                         "it repeats, report it with this message.", state["key"])
    print(f"::error title=TwinEthos::{command_text(message)}", file=out)
    try:
        append(env.get("GITHUB_STEP_SUMMARY"),
               f"# TwinEthos AI-law check\n\nThe check could not run: {cell(message)}\n")
    except OSError:
        pass
    return 2


if __name__ == "__main__":
    sys.exit(main())
