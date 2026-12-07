"""Unit tests for extension/verdict.js and extension/config.js, run with node when present."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "extension"
NODE = shutil.which("node")

SCRIPT = r"""
const assert = require('assert');
const V = require(process.argv[1] + '/verdict.js');
require(process.argv[1] + '/config.js');
const C = globalThis.AI360_CONFIG;

// Fallbacks always block; only warn adds "continue".
for (const cat of ['unpaired', 'bridge_unreachable', 'bad_response', 'extension_error', 'nonsense']) {
  const e = V.fallback(cat, 'enforce', 'send');
  assert.strictEqual(e.verdict, 'block'); assert.strictEqual(e.mode, 'enforce');
  assert.deepStrictEqual(V.choices(e, 'send'), ['cancel']);
  const w = V.fallback(cat, 'warn', 'paste');
  assert.strictEqual(w.verdict, 'block'); assert.strictEqual(w.mode, 'warn');
  assert.deepStrictEqual(V.choices(w, 'paste'), ['cancel', 'continue']);
  assert.ok(/[\u4e00-\u9fff]/.test(e.reason));
}
assert.ok(V.fallback('unpaired', 'enforce', 'file').reason.includes('上传文件'));

// Malformed bridge answers fail closed.
for (const bad of [null, 1, 'allow', {}, {verdict: 'ALLOW', reason: 'x'}, {verdict: 'allow'},
                   {verdict: 'redact', reason: 'x'}, {verdict: 'redact', reason: 'x', redacted: ''},
                   {verdict: 'maybe', reason: 'x'}]) {
  const r = V.normalize(bad, 'enforce', 'send');
  assert.strictEqual(r.verdict, 'block', JSON.stringify(bad)); assert.strictEqual(r.category, 'bad_response');
}
// Unknown mode is treated as enforce: a confused bridge never unlocks "continue".
const odd = V.normalize({verdict: 'block', mode: 'WARN', reason: '检测到私钥'}, 'warn', 'send');
assert.strictEqual(odd.mode, 'enforce'); assert.deepStrictEqual(V.choices(odd, 'send'), ['cancel']);

const allow = V.normalize({verdict: 'allow', mode: 'enforce', reason: 'ok', request_id: 'ext:1'}, 'enforce', 'send');
assert.deepStrictEqual(V.choices(allow, 'send'), []);
const red = V.normalize({verdict: 'redact', mode: 'enforce', reason: 'r', redacted: 'a [X] b', count: 1}, 'enforce', 'send');
assert.deepStrictEqual(V.choices(red, 'send'), ['use_redacted', 'cancel']);
assert.deepStrictEqual(V.choices(red, 'file'), ['cancel']);
const redWarn = V.normalize({verdict: 'redact', mode: 'warn', reason: 'r', redacted: 'a', count: 1}, 'enforce', 'send');
assert.deepStrictEqual(V.choices(redWarn, 'send'), ['use_redacted', 'cancel', 'continue']);
assert.ok(V.normalize({verdict: 'block', reason: 'x'.repeat(1000)}, 'enforce', 'send').reason.length <= 300);

// Config: exact host match only.
assert.strictEqual(C.siteForHost('chatgpt.com').id, 'chatgpt');
assert.strictEqual(C.siteForHost('evil-chatgpt.com'), null);
assert.strictEqual(C.siteForHost('chatgpt.com.evil.cn'), null);
assert.strictEqual(C.siteForHost('sub.chat.deepseek.com'), null);
for (const s of C.SITES) { assert.ok(s.composer.length && s.send.length && s.hosts.length, s.id); }
console.log(JSON.stringify({ok: true, sites: C.SITES.map(s => s.id)}));
"""


@pytest.mark.skipif(NODE is None, reason="node not installed")
def test_verdict_and_config_js():
    result = subprocess.run([NODE, "-e", SCRIPT, str(ROOT)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip().splitlines()[-1])["ok"] is True


@pytest.mark.skipif(NODE is None, reason="node not installed")
@pytest.mark.parametrize("name", ["background.js", "content.js", "options.js", "popup.js", "verdict.js", "config.js"])
def test_extension_scripts_parse(name):
    result = subprocess.run([NODE, "--check", str(ROOT / name)], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
