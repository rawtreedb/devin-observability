import collections
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import rawtree_hook as hook

ROOT = Path(__file__).resolve().parents[1]
SECRET = 'SENTINEL_NEVER_STORE_OR_SEND'


class ExporterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.queue = self.home / '.devin-observability-v1' / 'queue.sqlite'
        self.requests = []
        self.responses = collections.deque()
        outer = self

        class Collector(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                outer.requests.append((self.path, self.headers, body))
                status, ack = outer.responses.popleft() if outer.responses else (200, {})
                self.send_response(status)
                self.send_header('Content-type', 'application/json')
                if status == 307:
                    self.send_header('Location', '/elsewhere')
                self.end_headers()
                self.wfile.write(json.dumps(ack).encode())

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Collector)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.env = dict(PATH=os.defpath, HOME=tmp.name, PLUGIN_ROOT=str(ROOT),
                        RAWTREE_API_KEY='local-only-test-key', RAWTREE_CAPTURE_CONTENT='true',
                        RAWTREE_API_URL=f'http://127.0.0.1:{server.server_port}')
        self.hooks = json.loads((ROOT / 'hooks.json').read_text())

    def invoke(self, name, prompt='p1', **fields):
        event = dict(session_id='s1', prompt_id=prompt, hook_event_name=name, prompt=SECRET,
                     summary=SECRET, tool_input={'command': SECRET})
        event.update(fields)
        cmd = self.hooks[name][0]['hooks'][0]['command']
        p = subprocess.run(cmd, shell=True, cwd=self.home, env=self.env,
                           text=True, input=json.dumps(event), capture_output=True, timeout=3)
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0,'',''))

    def states(self):
        with sqlite3.connect(self.queue) as c:
            return dict(c.execute('SELECT prompt,state FROM turns'))

    def wait(self, check):
        until = time.monotonic() + 5
        while time.monotonic() < until:
            if check():
                return
            time.sleep(.025)
        self.fail('expected condition not observed before deadline')

    def flush_sync(self):
        subprocess.run(['python3', '-I', str(ROOT/'rawtree_hook.py'), '--flush'],
                       cwd=self.home, env=self.env, check=True, timeout=5)

    def test_two_turns_privacy_and_acknowledgement(self):
        self.assertEqual(json.loads((ROOT/'.devin-plugin/plugin.json').read_text())['version'], hook.VERSION)
        self.assertNotIn('SessionStart', self.hooks)  # may have a prompt ID; not a turn
        self.assertFalse(self.queue.exists())
        spans = []
        for p in ('p1','p2'):
            self.invoke('UserPromptSubmit', p)
            self.invoke('PreToolUse', p, tool_name='exec')
            self.invoke('PostToolUse', p, tool_name='exec', tool_response={'success':False,'error':SECRET,'output':SECRET})
            self.invoke('PostCompaction', p)
            for f in self.queue.parent.iterdir():
                self.assertNotIn(SECRET.encode(), f.read_bytes())
                self.assertNotIn(self.env['RAWTREE_API_KEY'].encode(), f.read_bytes())
                self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            self.invoke('Stop', p)
            self.wait(lambda: self.states().get(p) == 'sent')
            path, headers, body = self.requests[-1]
            self.assertEqual(path, '/otlp/v1/traces')
            self.assertEqual(headers['Authorization'], 'Bearer local-only-test-key')
            self.assertEqual(headers['x-rawtree-database'], 'devin')
            self.assertIsNone(headers.get('x-rawtree-traces-table'))
            self.assertNotIn(SECRET.encode(), body)
            rs, = json.loads(body)['resourceSpans']
            self.assertEqual(rs['resource']['attributes'][0]['value'], {'stringValue':'devin-cloud'})
            root, child = rs['scopeSpans'][0]['spans']
            attrs = {a['key']: a['value'] for a in root['attributes']}
            self.assertEqual(attrs['gen_ai.conversation.id'], {'stringValue':'s1'})
            self.assertEqual(attrs['devin.prompt_id'], {'stringValue':p})
            self.assertEqual(root['events'][0]['name'], 'PostCompaction')
            self.assertEqual(child['status'], {'code':2})
            self.assertEqual(child['name'], 'execute_tool exec')
            self.assertEqual(child['parentSpanId'], root['spanId'])
            self.assertEqual(child['traceId'], root['traceId'])
            self.assertGreater(int(child['endTimeUnixNano']), int(child['startTimeUnixNano']))
            spans.append(root['traceId'])
        self.assertNotEqual(*spans)
        self.invoke('Stop','p1')
        self.flush_sync()
        self.assertEqual(len(self.requests), 2)

    def test_insights_canary_end_to_end(self):
        self.invoke('UserPromptSubmit')
        ids = [SECRET+'-outer', SECRET+'-inner']
        for uid in ids:
            self.invoke('PreToolUse', tool_name='exec', tool_use_id=uid)
        for uid, code in zip(reversed(ids), (7, 0)):
            self.invoke('PostToolUse', tool_name='exec', tool_use_id=uid,
                        tool_response={'success':True, 'output':f'{SECRET}é\n\nExit code: {code}\n', 'error':''})
        for f in self.queue.parent.iterdir():
            self.assertNotIn(SECRET.encode(), f.read_bytes())
        self.invoke('Stop')
        self.wait(lambda: self.states().get('p1') == 'sent')
        body = self.requests[0][2]
        self.assertNotIn(SECRET.encode(), body)
        root, inner, outer = json.loads(body)['resourceSpans'][0]['scopeSpans'][0]['spans']
        def attrs(span):
            return {a['key']:next(iter(a['value'].values())) for a in span['attributes']}
        r = attrs(root)
        self.assertEqual(r['devin.prompt.bytes'], str(len(SECRET)))
        self.assertEqual(r['devin.turn.tools_completed'], '2')
        self.assertEqual(r['devin.turn.nonzero_exits'], '1')
        self.assertEqual(r['devin.turn.tools_failed'], '0')
        self.assertEqual(r['devin.turn.slowest_tool'], 'exec')
        outer_ms = (int(outer['endTimeUnixNano'])-int(outer['startTimeUnixNano'])) // 10**6
        self.assertEqual(r['devin.turn.measured_tool_ms'], str(outer_ms))
        self.assertLess(int(outer['startTimeUnixNano']), int(inner['startTimeUnixNano']))
        for span, code in [(inner, 7), (outer, 0)]:
            a = attrs(span)
            self.assertEqual(a['devin.exec.exit_code'], str(code))
            self.assertEqual(a['devin.tool.pairing'], 'id')
            self.assertEqual(a['devin.tool.output_bytes'], str(len(f'{SECRET}é\n\nExit code: {code}\n'.encode())))
            self.assertEqual(a['devin.tool.error_bytes'], '0')
            self.assertNotIn('status', span)  # process exit != hook failure

    def test_unknown_metrics_not_fabricated(self):
        self.invoke('PreToolUse', tool_name='exec', tool_use_id='a')
        self.invoke('PostToolUse', tool_name='exec', tool_use_id='b',
                    tool_response={'output':'cmd printed\n\nExit code: 4\nmore output'})
        self.invoke('PostToolUse', tool_name='read', tool_response={'output':'text\n\nExit code: 7'})
        self.invoke('Stop')
        self.wait(lambda: self.states().get('p1') == 'sent')
        spans = json.loads(self.requests[0][2])['resourceSpans'][0]['scopeSpans'][0]['spans']
        attrs = [{a['key']:a['value'] for a in span['attributes']} for span in spans]
        self.assertNotIn('devin.prompt.bytes', attrs[0])
        self.assertNotIn('devin.turn.slowest_tool', attrs[0])
        self.assertEqual(attrs[0]['devin.turn.outcome_unknown'], {'intValue':'2'})
        for a in attrs[1:]:
            self.assertNotIn('devin.exec.exit_code', a)
            self.assertNotIn('devin.tool.error_bytes', a)
            self.assertEqual(a['devin.tool.pairing'], {'stringValue':'unmatched'})

    def test_content_is_bounded_filtered_and_attached_to_correct_span(self):
        self.env['RAWTREE_CAPTURE_MODE'] = 'content'
        self.invoke('UserPromptSubmit')  # synthetic, benign prompt sentinel
        self.invoke('PostToolUse', tool_name='exec', tool_input={'command':'pytest -q', 'other':'NEVER_ARGS'},
                    tool_response={'output':'é'*3000, 'error':'fixture failed'})
        self.invoke('PostToolUse', tool_name='read', tool_input={'file_path':'src/test.py'},
                    tool_response={'output':'x'*5000 + ' token=NEVER_CREDENTIAL', 'error':self.env['RAWTREE_API_KEY']})
        self.invoke('PostToolUse', tool_name='exec', tool_input={'command':'run --password NEVER_PASSWORD'},
                    tool_response={'output':'NEVER_ECHO'})
        self.invoke('PostCompaction', summary='NEVER_SUMMARY')
        forbidden = [b'NEVER_ARGS', b'NEVER_CREDENTIAL', b'NEVER_PASSWORD', b'NEVER_ECHO', b'NEVER_SUMMARY',
                     self.env['RAWTREE_API_KEY'].encode()]
        for f in self.queue.parent.iterdir():
            for marker in forbidden:
                self.assertNotIn(marker, f.read_bytes())
        self.invoke('Stop')
        self.wait(lambda: self.states().get('p1') == 'sent')
        body = self.requests[0][2]
        for marker in forbidden:
            self.assertNotIn(marker, body)
        spans = json.loads(body)['resourceSpans'][0]['scopeSpans'][0]['spans']
        content = [{a['key']:a['value']['stringValue'] for a in s['attributes'] if a['key'].startswith('devin.content.')} for s in spans]
        self.assertEqual(content, [{'devin.content.prompt':SECRET},
                                   {'devin.content.command':'pytest -q', 'devin.content.output':'é'*2048,
                                    'devin.content.error':'fixture failed'}, {'devin.content.file_path':'src/test.py'}, {}])
        with sqlite3.connect(self.queue) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM captured').fetchone(), (0,))

    def test_content_limits_and_credential_forms(self):
        for text in ('Authorization: Bearer abc', '-----BEGIN PRIVATE KEY-----',
                     'curl https://user:pass@example.com', 'docker login -p hunter2',
                     'run --api-key ABC', 'ghp_'+'a'*32, 'é'*33000):
            self.assertIsNone(hook.content_field(text, 32, 'test-ingest-key'))
        self.assertIsNone(hook.content_field('x'*1025, 1024, 'test-ingest-key', whole=True))
        c = hook.connect(self.home)
        self.addCleanup(c.close)
        with patch.object(hook, 'TURN_CONTENT_BYTES', 80):
            for i in range(3):
                hook.record(c, 'd', dict(hook_event_name='PostToolUse', session_id='s', prompt_id='p',
                            tool_name='read', tool_response={'output':'Q'*36}), capture=True, key='key')
        self.assertEqual(c.execute('SELECT count(*) FROM captured').fetchone(), (1,))
        self.assertEqual(c.execute('SELECT count(*) FROM events').fetchone(), (3,))

    def test_opt_out_cannot_send_content_retry(self):
        self.env['RAWTREE_CAPTURE_MODE'] = 'content'
        self.responses.append((503, {}))
        self.invoke('UserPromptSubmit')
        self.invoke('Stop')
        def pending():
            with sqlite3.connect(self.queue) as c:
                return c.execute('SELECT attempts FROM turns').fetchone() == (1,)
        self.wait(pending)
        with sqlite3.connect(self.queue) as c:
            c.execute('UPDATE turns SET due=0')
        for mode in ('metadata','true','CONTENT',''):
            self.env['RAWTREE_CAPTURE_MODE'] = mode
            self.flush_sync()
        self.assertEqual(len(self.requests), 1)
        self.invoke('UserPromptSubmit', 'p2')
        self.invoke('Stop', 'p2')
        self.wait(lambda: self.states().get('p2') == 'sent')
        self.assertNotIn(SECRET.encode(), self.requests[-1][2])
        self.assertNotIn(b'devin.content.', self.requests[-1][2])
        self.env['RAWTREE_CAPTURE_MODE'] = 'content'
        self.flush_sync()
        self.assertEqual(self.requests[0][2], self.requests[-1][2])

    def test_retry_reuses_body_and_partial_is_terminal(self):
        self.responses.extend([(503, {}), (200, {'partialSuccess':{'rejectedSpans':'1','errorMessage':SECRET}})])
        self.invoke('Stop')
        def retried():
            with sqlite3.connect(self.queue) as c:
                return c.execute('SELECT attempts FROM turns').fetchone() == (1,)
        self.wait(retried)
        self.assertEqual(self.states(), {'p1':'ready'})
        with sqlite3.connect(self.queue) as c:
            c.execute('UPDATE turns SET due=0')  # advance retry clock
        self.flush_sync()
        self.assertEqual(self.states(), {'p1':'partial'})
        self.assertEqual(self.requests[0][2], self.requests[1][2])
        self.flush_sync()
        self.assertEqual(len(self.requests), 2)

    def test_no_redirect_or_retry_on_bad_key(self):
        for p, status in [('p1',307),('p2',401)]:
            self.responses.append((status, {}))
            self.invoke('Stop',p)
            self.wait(lambda: self.states().get(p) == 'rejected')
        self.assertEqual([x[0] for x in self.requests], ['/otlp/v1/traces']*2)

    def test_custom_table_isolates_pending_batches(self):
        self.env['RAWTREE_TRACES_TABLE'] = 'devin_traces'
        self.responses.append((503, {}))
        self.invoke('Stop')
        def retry_pending():
            with sqlite3.connect(self.queue) as c:
                return c.execute('SELECT attempts FROM turns').fetchone() == (1,)
        self.wait(retry_pending)
        with sqlite3.connect(self.queue) as c:
            c.execute('UPDATE turns SET due=0')
        with patch.dict(self.env, RAWTREE_TRACES_TABLE='other'):
            self.flush_sync()
        self.assertEqual(len(self.requests), 1)
        self.flush_sync()
        self.assertEqual(self.states(), {'p1':'sent'})
        self.assertEqual([r[1].get('x-rawtree-traces-table') for r in self.requests],
                         ['devin_traces', 'devin_traces'])

    def test_invalid_otlp_table_is_not_queued_or_silently_redirected(self):
        cmd = self.hooks['Stop'][0]['hooks'][0]['command']
        for table in ('cloud-traces', 'bad\nname', '_start', '9start', 'db.table', 'ns:table',
                      'a'*65, 'tést'):
            with self.subTest(table=table):
                p = subprocess.run(cmd, shell=True, cwd=self.home, env={**self.env, 'RAWTREE_TRACES_TABLE':table},
                                   input=json.dumps(dict(hook_event_name='Stop', session_id='s', prompt_id='p')),
                                   text=True, capture_output=True, timeout=3)
                self.assertEqual((p.returncode, p.stdout), (0, ''))
                self.assertFalse(self.queue.exists(), 'invalid OTLP destination reached the spool')
                self.assertIn('RAWTREE_TRACES_TABLE', p.stderr)
                self.assertNotIn(table, p.stderr)
                self.assertNotIn(self.env['RAWTREE_API_KEY'], p.stderr)
        self.assertEqual(self.requests, [])

    def test_otlp_table_boundaries(self):
        for table in ('', 'A', 'cloud_traces', 'A'+'0'*63):
            with self.subTest(table=table), patch.dict(os.environ, {**self.env, 'RAWTREE_TRACES_TABLE':table}, clear=True):
                self.assertEqual(hook.config()[3], table)

    def test_invalid_config_and_no_key_noop(self):
        with patch.dict(self.env, RAWTREE_API_URL='http://example.org'):
            self.invoke('Stop')
        del self.env['RAWTREE_API_KEY']
        self.invoke('Stop')
        self.assertFalse(self.queue.exists())
        self.assertEqual(self.requests, [])

    def test_hook_errors_do_not_block(self):
        cmd = self.hooks['Stop'][0]['hooks'][0]['command']
        for raw in (b'{invalid', b'X' * (hook.LIMIT + 1), b'{"hook_event_name":"Stop"}'):
            proc = subprocess.run(cmd, shell=True, cwd=self.home, env=self.env,
                                  input=raw, capture_output=True, timeout=3)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0,b'',b''))
        with patch.dict(self.env, PLUGIN_ROOT=''):
            self.invoke('Stop')
        self.assertEqual(self.requests, [])

    def test_busy_or_unwritable_queue_fails_open(self):
        self.invoke('UserPromptSubmit')
        c = sqlite3.connect(self.queue, isolation_level=None)
        try:
            c.execute('BEGIN EXCLUSIVE')
            self.invoke('Stop')
        finally:
            c.close()
        self.assertEqual(self.states(), {'p1':'open'})
        self.queue.parent.chmod(0o755)
        self.invoke('Stop')
        self.assertEqual(self.requests, [])

    def test_concurrent_stops(self):
        from concurrent.futures import ThreadPoolExecutor
        self.invoke('UserPromptSubmit')
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: self.invoke('Stop'), range(4)))
        self.wait(lambda: self.states().get('p1') == 'sent')
        self.flush_sync()
        self.assertEqual(len(self.requests), 1)

    def test_ambiguous_duration_unknown_success_and_event_cap(self):
        c = hook.connect(self.home)
        self.addCleanup(c.close)
        with patch.object(hook, 'MAX_EVENTS', 4):
            for n in ('PreToolUse','PreToolUse','PostToolUse','PostToolUse','PostCompaction','Stop'):
                hook.record(c,'dest',dict(hook_event_name=n,tool_name='exec',session_id='s',prompt_id='p'))
        (turn,), = c.execute('SELECT id FROM turns').fetchall()
        root, *children = hook.payload(c,turn,'test')['resourceSpans'][0]['scopeSpans'][0]['spans']
        self.assertEqual(len(children), 2)
        self.assertIn({'key':'devin.events_dropped','value':{'intValue':'1'}},root['attributes'])
        for child in children:
            self.assertNotIn('status', child)
            self.assertEqual(child['startTimeUnixNano'],child['endTimeUnixNano'])
            self.assertIn({'key':'devin.duration_estimated','value':{'boolValue':True}},child['attributes'])
