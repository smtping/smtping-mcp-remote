import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { extractEmails } from './lib/emails.mjs';
import { fakeApi, bigCsv, UNIQUE, TEXT_CASES } from './test-api.mjs';

let api, handler;
const rpc = async (method, params) => {
  const res = await handler(new Request('https://mcp.test/mcp', { method: 'POST', headers: { 'X-API-Key': 'test-key' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }));
  assert.equal(res.status, 200);
  return res.json();
};
const raw = (name, args) => rpc('tools/call', { name, arguments: args });
const call = async (name, args) => {
  const { result, error } = await raw(name, args);
  assert.ok(result && !result.isError, JSON.stringify(error || result));
  return JSON.parse(result.content[0].text);
};
const refused = async (name, args, re) => {
  const { result, error } = await raw(name, args);
  assert.ok(error || result.isError);
  assert.match(error ? error.message : result.content[0].text, re);
};

before(async () => {
  api = await fakeApi();
  process.env.SMTPING_BASE_URL = api.url;
  handler = (await import('./netlify/functions/mcp.mjs')).default;
});
beforeEach(() => Object.assign(api.state, { creates: [], requests: 0, status: 'Succeeded', failCreate: 0 }));
after(() => api.close());

test('verify_text is listed with a content string', async () => {
  const { result } = await rpc('tools/list');
  const t = result.tools.find((x) => x.name === 'verify_text');
  assert.deepEqual(t.inputSchema.required, ['content']);
  assert.equal(t.inputSchema.properties.content.type, 'string');
});

test('addresses are found in any text', () => {
  for (const [text, want] of TEXT_CASES) assert.deepEqual(extractEmails(text).emails, want, text);
});

test('verify_text, then get_bulk_job page by page: 5,345 addresses', async () => {
  const r = await call('verify_text', { content: bigCsv() });
  assert.equal(r.total_emails, UNIQUE);
  assert.equal(r.duplicates_removed, 200);
  assert.equal(r.results.length, 100);
  assert.equal(r.next_offset, 100);
  assert.equal(api.state.creates.length, 1);
  const seen = [];
  let offset = 0, calls = 0;
  while (offset != null) {
    const p = await call('get_bulk_job', { job_id: r.job_id, offset });
    seen.push(...p.results.map((x) => x.email));
    offset = p.next_offset;
    calls++;
  }
  assert.equal(calls, 6);
  assert.deepEqual(seen, api.state.creates[0]);
});

test('get_bulk_job without the new arguments, and with band', async () => {
  const { job_id } = await call('verify_text', { content: bigCsv() });
  const old = await call('get_bulk_job', { job_id });
  assert.equal(old.results.length, 1000);
  assert.equal(old.total, UNIQUE);
  assert.equal(old.next_offset, 1000);
  const avoid = await call('get_bulk_job', { job_id, band: 'avoid', offset: 1000 });
  assert.equal(avoid.matching, avoid.bands.avoid);
  assert.equal(avoid.results.length, avoid.matching - 1000);
  assert.ok(avoid.results.every((x) => x.band === 'avoid'));
  assert.equal(avoid.next_offset, null);
  await refused('get_bulk_job', { job_id, limit: 1001 }, /limit must be/);
  await refused('get_bulk_job', { job_id, offset: -1 }, /offset must be/);
  await refused('get_bulk_job', { job_id, band: 'good' }, /band must be/);
});

test('allowlisted is safe', async () => {
  const r = await call('verify_text', { content: 'a@example.com b@example.com c@example.com d@example.com' });
  assert.deepEqual(r.bands, { safe: 2, avoid: 1, judgement: 1 });
  assert.equal(r.results[3].status, 'allowlisted');
  assert.equal(r.results[3].band, 'safe');
  assert.equal((await call('verify_email', { email: 'd@example.com' })).band, 'safe');
});

test('a wrong content is refused before any call to the API', async () => {
  await refused('verify_text', {}, /content/);
  await refused('verify_text', { content: ' \r\n' }, /empty.*No ping/);
  await refused('verify_text', { content: 'name,phone\nAnn,123' }, /No email address found.*No ping/);
  assert.equal(api.state.requests, 0);
});

test('a list is never sent twice', async () => {
  api.state.failCreate = 502;
  await refused('verify_text', { content: 'a@example.com' }, /list_bulk_jobs before trying again/);
  assert.equal(api.state.creates.length, 1);
});

test('a running job gives its job_id', async () => {
  api.state.status = 'Processing';
  const r = await call('verify_text', { content: 'a@example.com' });
  assert.equal(r.status, 'Processing');
  assert.ok(r.job_id);
});

test('verify_list never sends the list twice', async () => {
  const emails = Array.from({ length: 11 }, (_, i) => `u${i}@example.com`);
  api.state.failCreate = 502;
  await refused('verify_list', { emails }, /list_bulk_jobs before trying again/);
  assert.equal(api.state.creates.length, 1);
});

test('verify_list still works', async () => {
  assert.equal((await call('verify_list', { emails: ['a@example.com'] })).total, 1);
  const big = await call('verify_list', { emails: Array.from({ length: 1200 }, (_, i) => `u${i}@example.com`) });
  assert.equal(big.results.length, 1000);
  assert.equal(big.next_offset, 1000);
});

test('a huge word without separators does not block the server', { timeout: 5000 }, () => {
  const start = Date.now();
  for (const s of ['a'.repeat(200000) + '@', '@' + 'a.'.repeat(100000), '@'.repeat(200000), 'a@b'.repeat(50000)]) assert.deepEqual(extractEmails(s).emails, []);
  assert.ok(Date.now() - start < 3000);
});
