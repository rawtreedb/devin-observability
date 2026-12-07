"""Metadata-by-default Devin cloud hook with optional filtered content. Python 3 stdlib, Linux. No stdout protocol."""
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time
from urllib import error, parse, request

VERSION = '0.1.1'
SCHEMA = 'https://opentelemetry.io/schemas/1.37.0'
LIMIT = 1024 * 1024
MAX_EVENTS = 512
TTL = 7 * 86400
EVENTS = {'UserPromptSubmit', 'PreToolUse', 'PostToolUse', 'PostCompaction', 'Stop'}
IDENT = re.compile(r'[A-Za-z0-9._:-]{1,128}\Z')
OTLP_TABLE = re.compile(r'[A-Za-z][A-Za-z0-9_]{0,63}')


# Only recognize the terminal, blank-line-delimited trailer, not an arbitrary
# mention elsewhere in command output. This is inference, not trusted status.
EXIT_TRAILER = re.compile(r'\r?\n\r?\nExit code: (-?[0-9]{1,10})(?:\r?\n)?\Z')


# Conservative field suppression, not a guarantee of secret/PII detection.
# Limit the scan *before* regex work; oversized inputs are omitted, not sampled.
CONTENT_SCAN = 32768
TURN_CONTENT_BYTES = 65536
SENSITIVE = re.compile(r'''(?ix)
    -----BEGIN\ [^\n]{0,80}(?:PRIVATE\ KEY|CREDENTIAL)|
    \b(?:bearer|basic)\s+\S+|\b(?:authorization|cookie|set-cookie)\s*[:=]|
    \b[\w.-]{0,64}(?:password|passwd|passphrase|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key)[\w.-]{0,32}["']?\s*[:=]|
    (?:^|\s)--?[\w-]{0,32}(?:pass(?:word)?|pwd|token|auth|secret|api-?key|credential)[\w-]{0,32}(?:[=\s]|$)|
    (?:^|\s)(?:-u|--user|--proxy-user)(?:\s*|=)\S+:\S+|
    \b(?:sshpass|htpasswd|chpasswd)\b|\b(?:docker|podman|helm)\s+login\b|
    \b(?:mysql|mysqldump|redis-cli|7z|unzip)\b[^\n;&|]{0,512}\s-[apP]|
    ://[^/\s@]{1,256}:[^/\s@]{1,256}@|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|
    \b(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|[sr]k_live_|npm_|AIza)[A-Za-z0-9_-]{8,}|
    \beyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}
''')


def content_field(value, limit, key, *, whole=False):
    if not isinstance(value, str) or not value or len(value) > CONTENT_SCAN:
        return None
    if (key and key in value) or SENSITIVE.search(value):
        return None
    encoded = value.encode('utf-8', errors='replace')
    if len(encoded) > limit and whole:
        return None
    return encoded[:limit].decode('utf-8', errors='ignore')


def capture_fields(kind, tool, event, response, key):
    if kind == 'UserPromptSubmit':
        fields = {'devin.content.prompt': content_field(event.get('prompt'), 8192, key)}
    elif kind == 'PostToolUse':
        args = event.get('tool_input')
        args = args if isinstance(args, dict) else {}
        fields = {}
        arg = 'command' if tool == 'exec' else 'file_path' if tool in ('read', 'write', 'edit') else None
        if arg and args.get(arg):
            value = content_field(args[arg], 1024, key, whole=True)
            if value is None:
                return {}  # Associated output may repeat a withheld argument.
            fields['devin.content.' + arg] = value
        for name in ('output', 'error'):
            fields['devin.content.' + name] = content_field(response.get(name), 4096, key)
    else:
        return {}
    return {k:v for k,v in fields.items() if v is not None}


def byte_size(value):
    return len(value.encode('utf-8', errors='replace')) if isinstance(value, str) else None


def digest(*fields):
    return hashlib.sha256(json.dumps(fields, separators=(',', ':')).encode()).hexdigest()


def config():
    key = os.environ.get('RAWTREE_API_KEY')
    if not key:
        return None
    url = os.environ.get('RAWTREE_API_URL', 'https://api.rawtree.com').rstrip('/')
    u = parse.urlsplit(url)
    local = u.hostname in ('127.0.0.1', '::1')
    if (not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment
            or u.path or not (u.scheme == 'https' or (local and u.scheme == 'http'))):
        return None
    db = os.environ.get('RAWTREE_DATABASE', 'devin')
    service = os.environ.get('RAWTREE_SERVICE_NAME', 'devin-cloud')
    if not all(IDENT.fullmatch(x) for x in (db, service)) or '\n' in key or '\r' in key:
        return None
    table = os.environ.get('RAWTREE_TRACES_TABLE', '')
    if table and not OTLP_TABLE.fullmatch(table):
        print('Invalid RAWTREE_TRACES_TABLE: use 1-64 ASCII letters, digits or underscores, '
              'starting with a letter. Export skipped.', file=sys.stderr)
        return None
    return url, db, service, table, key


def folder():
    p = Path.home() / '.devin-observability-v1'
    p.mkdir(mode=0o700, exist_ok=True)
    s = p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError('unsafe spool')
    return p


def connect(p):
    c = sqlite3.connect(p / 'queue.sqlite', timeout=0.05, isolation_level=None)
    c.execute('PRAGMA max_page_count=4096')  # 16 MiB at the default 4 KiB page size
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA secure_delete=ON')
    c.execute('''CREATE TABLE IF NOT EXISTS turns (
        id TEXT PRIMARY KEY, dest TEXT, session TEXT, prompt TEXT, state TEXT,
        start INTEGER, end INTEGER, touched INTEGER, attempts INTEGER DEFAULT 0,
        due INTEGER DEFAULT 0, dropped INTEGER DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS events (
        seq INTEGER PRIMARY KEY, turn TEXT REFERENCES turns(id) ON DELETE CASCADE,
        kind TEXT, ts INTEGER, tool TEXT, success INTEGER)''')
    # Optional metadata is stored separately so existing queued turns remain readable.
    c.execute('''CREATE TABLE IF NOT EXISTS prompt_sizes (
        turn TEXT PRIMARY KEY REFERENCES turns(id) ON DELETE CASCADE, bytes INTEGER NOT NULL)''')
    c.execute('''CREATE TABLE IF NOT EXISTS tool_meta (
        seq INTEGER PRIMARY KEY REFERENCES events(seq) ON DELETE CASCADE,
        call_hash TEXT, exit_code INTEGER, output_bytes INTEGER, error_bytes INTEGER)''')
    c.execute('''CREATE TABLE IF NOT EXISTS captured (
        turn TEXT REFERENCES turns(id) ON DELETE CASCADE, seq INTEGER, body TEXT NOT NULL,
        nbytes INTEGER NOT NULL, PRIMARY KEY(turn,seq))''')
    c.execute('CREATE INDEX IF NOT EXISTS by_turn ON events(turn,seq)')
    c.execute('CREATE INDEX IF NOT EXISTS by_age ON turns(touched)')
    return c


def record(c, dest, event, *, capture=False, key=None):
    kind = event.get('hook_event_name')
    session, prompt = event.get('session_id'), event.get('prompt_id')
    if kind not in EVENTS or not all(isinstance(x, str) and IDENT.fullmatch(x) for x in (session, prompt)):
        return False
    tool = event.get('tool_name') if kind in ('PreToolUse', 'PostToolUse') else None
    if kind in ('PreToolUse', 'PostToolUse') and not (isinstance(tool, str) and IDENT.fullmatch(tool)):
        tool = 'unknown'
    response = event.get('tool_response')
    success = response.get('success') if kind == 'PostToolUse' and isinstance(response, dict) else None
    success = success if type(success) is bool else None
    turn = digest(dest, session, prompt)
    call_id = event.get('tool_use_id')
    call_hash = digest(turn, call_id) if isinstance(call_id, str) and 0 < len(call_id) <= 256 else None
    response = response if kind == 'PostToolUse' and isinstance(response, dict) else {}
    output = response.get('output')
    trailer = EXIT_TRAILER.search(output) if tool == 'exec' and isinstance(output, str) else None
    meta = (call_hash, int(trailer[1]) if trailer else None, byte_size(output), byte_size(response.get('error')))
    prompt_bytes = byte_size(event.get('prompt')) if kind == 'UserPromptSubmit' else None
    fields = capture_fields(kind, tool, event, response, key) if capture else {}
    with c:
        c.execute('BEGIN IMMEDIATE')
        ts = time.time_ns()
        now = ts // 10**9
        c.execute('DELETE FROM turns WHERE id IN (SELECT id FROM turns WHERE touched < ? LIMIT 8)', (now-TTL,))
        c.execute("INSERT OR IGNORE INTO turns(id,dest,session,prompt,state,start,touched) VALUES(?,?,?,?,'open',?,?)",
                  (turn, dest, session, prompt, ts, now))
        if c.execute('SELECT state FROM turns WHERE id=?', (turn,)).fetchone()[0] == 'open':
            seq = None
            c.execute('UPDATE turns SET touched=? WHERE id=?', (now, turn))
            if kind == 'Stop':
                c.execute("UPDATE turns SET state='ready',end=? WHERE id=?", (ts, turn))
            elif kind == 'UserPromptSubmit':
                seq = 0  # SQLite-generated event sequence numbers start at 1.
                if prompt_bytes is not None:
                    c.execute('INSERT OR IGNORE INTO prompt_sizes VALUES(?,?)', (turn, prompt_bytes))
            else:
                n = c.execute('SELECT count(*) FROM events WHERE turn=?', (turn,)).fetchone()[0]
                if n < MAX_EVENTS:
                    seq = c.execute('INSERT INTO events(turn,kind,ts,tool,success) VALUES(?,?,?,?,?)',
                                    (turn, kind, ts, tool, success)).lastrowid
                    if any(value is not None for value in meta):
                        c.execute('INSERT INTO tool_meta VALUES(?,?,?,?,?)', (seq, *meta))
                else:
                    c.execute('UPDATE turns SET dropped=dropped+1 WHERE id=?', (turn,))
            if fields and seq is not None:
                body = json.dumps(fields, ensure_ascii=False, separators=(',', ':'))
                size = byte_size(body)
                used, = c.execute('SELECT coalesce(sum(nbytes),0) FROM captured WHERE turn=?', (turn,)).fetchone()
                if used + size <= TURN_CONTENT_BYTES:
                    c.execute('INSERT OR IGNORE INTO captured VALUES(?,?,?,?)', (turn, seq, body, size))
    return kind == 'Stop'


def attr(k, v):
    if type(v) is bool:
        return {'key': k, 'value': {'boolValue': v}}
    if type(v) is int:
        return {'key': k, 'value': {'intValue': str(v)}}
    return {'key': k, 'value': {'stringValue': v}}


def payload(c, turn, service, *, capture=False):
    session, prompt, start, end, dropped = c.execute(
        'SELECT session,prompt,start,end,dropped FROM turns WHERE id=?', (turn,)).fetchone()
    trace = digest('trace', session, prompt)[:32]
    root_id = digest(trace, 'root')[:16]
    root = dict(traceId=trace, spanId=root_id, name='invoke_agent devin', kind=1,
                startTimeUnixNano=str(start), endTimeUnixNano=str(max(start,end)), attributes=[
                    attr('gen_ai.operation.name','invoke_agent'), attr('gen_ai.agent.name','devin'),
                    attr('gen_ai.conversation.id',session), attr('devin.prompt_id',prompt)])
    if dropped:
        root['attributes'].append(attr('devin.events_dropped', dropped))
    captured = {seq:json.loads(body) for seq,body in c.execute(
        'SELECT seq,body FROM captured WHERE turn=?', (turn,))} if capture else {}
    root['attributes'].extend(attr(k,v) for k,v in captured.get(0, {}).items())
    spans = [root]
    prompt_size = c.execute('SELECT bytes FROM prompt_sizes WHERE turn=?', (turn,)).fetchone()
    if prompt_size:
        root['attributes'].append(attr('devin.prompt.bytes', prompt_size[0]))
    rows = c.execute('''SELECT e.seq,kind,ts,tool,success,call_hash,exit_code,output_bytes,error_bytes
                        FROM events e LEFT JOIN tool_meta m ON e.seq=m.seq
                        WHERE turn=? ORDER BY e.seq''', (turn,)).fetchall()
    identified_tools = {r[3] for r in rows if r[5] is not None}
    pending = {}
    summary = dict(duration_ms=max(end-start, 0)//10**6, tools_completed=0, tools_failed=0,
                   outcome_unknown=0, nonzero_exits=0, compactions=0)
    intervals = []
    slowest = None
    for seq, kind, ts, tool, success, call_hash, code, output_size, error_size in rows:
        if kind == 'PostCompaction':
            summary['compactions'] += 1
            root.setdefault('events', []).append(dict(name='PostCompaction', timeUnixNano=str(ts)))
            continue
        pair = (tool, call_hash)
        count, pre = pending.get(pair, (0, None))
        if kind == 'PreToolUse':
            pending[pair] = (count + 1, None if count else ts)
            continue
        pending[pair] = (max(0, count-1), None)
        # Do not guess across mixed identified/unidentified calls of one tool.
        measured = (count == 1 and pre is not None and pre <= ts
                    and (call_hash is not None or tool not in identified_tools))
        pairing = ('id' if call_hash else 'name') if measured else 'unmatched'
        if measured:
            intervals.append((pre, ts))
            if slowest is None or ts - pre > slowest[0]:
                slowest = (ts - pre, tool)
        summary['tools_completed'] += 1
        summary['tools_failed'] += success == 0
        summary['outcome_unknown'] += success is None
        summary['nonzero_exits'] += code is not None and code != 0
        attrs = [attr('gen_ai.operation.name','execute_tool'), attr('gen_ai.tool.name',tool),
                 attr('devin.prompt_id',prompt), attr('devin.duration_estimated',not measured)]
        attrs.append(attr('devin.tool.pairing', pairing))
        attrs.extend(attr(k,v) for k,v in captured.get(seq, {}).items())
        for field, val in [('observed_output_bytes', output_size), ('observed_error_bytes', error_size)]:
            if val is not None:
                summary[field] = summary.get(field, 0) + val
        for field, val in [('devin.exec.exit_code', code), ('devin.tool.output_bytes', output_size),
                           ('devin.tool.error_bytes', error_size)]:
            if val is not None:
                attrs.append(attr(field, val))
        span = dict(traceId=trace, spanId=digest(trace,seq)[:16], parentSpanId=root_id,
                    name='execute_tool '+tool, kind=1, startTimeUnixNano=str(pre if measured else ts),
                    endTimeUnixNano=str(ts), attributes=attrs)
        if success is not None:
            attrs.append(attr('devin.tool_success',bool(success)))
            if not success:
                span['status'] = {'code': 2}
        spans.append(span)
    if slowest is not None:
        summary['slowest_tool_ms'] = slowest[0] // 10**6
        summary['slowest_tool'] = slowest[1]
        # Union of wall-clock intervals, not a sum of overlapping tool times.
        covered, prev_end = 0, start
        for a, b in sorted(intervals):
            covered += max(0, min(end, b) - max(a, prev_end))
            prev_end = max(prev_end, b)
        summary['measured_tool_ms'] = covered // 10**6
    root['attributes'].extend(attr('devin.turn.' + k, v) for k, v in summary.items())
    return {'resourceSpans':[{'resource':{'attributes':[attr('service.name',service)]}, 'scopeSpans':[
        {'scope':{'name':'devin-observability','version':VERSION}, 'schemaUrl':SCHEMA,'spans':spans}]}]}


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def deliver(cfg, body):
    url, db, _, table, key = cfg
    headers = {'Authorization':'Bearer '+key, 'Content-Type':'application/json','x-rawtree-database':db}
    if table:
        headers['x-rawtree-traces-table'] = table
    req = request.Request(url+'/otlp/v1/traces', data=json.dumps(body).encode(), headers=headers)
    try:
        with request.build_opener(NoRedirect()).open(req, timeout=3) as r:
            if r.status != 200:
                return 'rejected'
            data = r.read(65537)
            if len(data) > 65536:
                return 'retry'
            ack = json.loads(data)
            partial = ack.get('partialSuccess', {})
            if int(partial.get('rejectedSpans', 0)):
                return 'partial'
            return 'warning' if partial.get('errorMessage') else 'sent'
    except error.HTTPError as e:
        with e:
            return 'retry' if e.code in (408, 429, 500, 502, 503, 504) else 'rejected'
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError, EOFError):
        return 'retry'


def drain(c, p, dest, cfg, *, capture=False):
    with (p / 'sender.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for _ in range(8):
            now = int(time.time())
            row = c.execute("SELECT id,attempts FROM turns WHERE dest=? AND state='ready' AND due<=? AND touched>=? ORDER BY end LIMIT 1",
                            (dest, now, now-TTL)).fetchone()
            if not row:
                return
            turn, attempts = row
            state = deliver(cfg, payload(c, turn, cfg[2], capture=capture))  # no database lock during HTTP
            with c:
                c.execute('BEGIN IMMEDIATE')
                if state == 'retry' and attempts < 5:
                    c.execute('UPDATE turns SET attempts=attempts+1,due=? WHERE id=?',
                              (int(time.time()) + 2**(attempts+1), turn))
                    return
                c.execute('UPDATE turns SET state=?,attempts=attempts+1 WHERE id=?',
                          ('exhausted' if state == 'retry' else state, turn))
                c.execute('DELETE FROM captured WHERE turn=?', (turn,))
                c.execute('DELETE FROM events WHERE turn=?', (turn,))


def main():
    cfg = config()
    if cfg is None:
        return
    os.umask(0o077)
    worker = sys.argv[1:] == ['--flush']
    if not worker:
        raw = sys.stdin.buffer.read(LIMIT+1)
        if len(raw) > LIMIT:
            return
        event = json.loads(raw)
        if not isinstance(event, dict) or event.get('hook_event_name') not in EVENTS:
            return
    p = folder()
    # Keep existing default-table queues readable after upgrade.
    dest = digest(*cfg[:4]) if cfg[3] else digest(*cfg[:3])
    capture = os.environ.get('RAWTREE_CAPTURE_MODE') == 'content'
    if capture:
        dest = digest('content-v1', dest)  # opt-out workers must never send queued content
    with contextlib.closing(connect(p)) as c:
        if worker:
            drain(c, p, dest, cfg, capture=capture)
        elif record(c, dest, event, capture=capture, key=cfg[-1]):
            subprocess.Popen([sys.executable, '-I', os.path.abspath(__file__), '--flush'],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        pass  # Never block the agent, emit hook directives, or log event content.
