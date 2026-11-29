import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { spawnSync } from 'node:child_process';

test('NOVA browser client inline JavaScript parses without syntax errors', async () => {
  const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
  const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)]
    .map(match => match[1])
    .filter(source => source.trim().length > 0);
  assert.ok(scripts.length > 0, 'index.html contains an inline application script');
  scripts.forEach((source, index) => {
    assert.doesNotThrow(() => new vm.Script(source, { filename: `index.html:inline-script-${index + 1}` }));
  });
});

test('NOVA server JavaScript parses without syntax errors', () => {
  const result = spawnSync(process.execPath, ['--check', 'server.js'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || result.stdout || 'server.js syntax check failed');
});
