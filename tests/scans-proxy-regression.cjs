const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { test } = require('node:test');

async function mockScannerProxy(t) {
  const source = await readFile('functions/v1/scans.js', 'utf8');
  const { onRequestPost } = await import('data:text/javascript,' + encodeURIComponent(source));
  const env = {
    VORTEX_BACKEND_BASE_URL: 'https://scanner.invalid',
    VORTEX_PROXY_SHARED_SECRET: 'test-only-placeholder-value',
  };
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('ok'));
  const post = (body, headers = {}) => onRequestPost({
    env,
    request: new Request('https://proxy.invalid/v1/scans', {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '192.0.2.1', ...headers },
      body,
      duplex: 'half',
    }),
  });

  return { fetch, post };
}

test('scanner proxy enforces the body byte limit before forwarding', async (t) => {
  const { fetch, post } = await mockScannerProxy(t);

  // Split a UTF-8 character across chunks at the exact byte limit.
  const expected = 'é'.repeat(2048);
  const bytes = new TextEncoder().encode(expected);
  const exact = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes.subarray(0, 1));
      controller.enqueue(bytes.subarray(1));
      controller.close();
    },
  });
  assert.equal((await post(exact)).status, 200);
  assert.equal(fetch.mock.calls[0].arguments[1].body, expected);

  assert.equal((await post('a', { 'Content-Length': '4097' })).status, 413);
  assert.equal((await post('é'.repeat(2049), { 'Content-Length': '1' })).status, 413);

  let cancelled = false;
  const oversized = new ReadableStream({
    start(controller) {
      controller.enqueue(bytes);
      controller.enqueue(Uint8Array.of(65));
    },
    pull(controller) {
      controller.error(new Error('Reading past the limit'));
    },
    cancel() {
      cancelled = true;
    },
  }, { highWaterMark: 0 });
  assert.equal((await post(oversized)).status, 413);
  assert.equal(cancelled, true);

  const broken = new ReadableStream({
    start(controller) {
      controller.error(new Error('Body read failed'));
    },
  });
  assert.equal((await post(broken)).status, 400);
  assert.equal(fetch.mock.callCount(), 1);
});

test('scanner proxy rejects malformed UTF-8 before forwarding JSON', async (t) => {
  const { fetch, post } = await mockScannerProxy(t);

  const invalidJsonBytes = Uint8Array.of(34, 0xff, 34);
  const response = await post(invalidJsonBytes);
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Request body must be valid UTF-8' });

  assert.equal((await post(Uint8Array.of(0xe2, 0x82))).status, 400);
  assert.equal(fetch.mock.callCount(), 0);

  const validJson = '"\uFFFD"';
  assert.equal((await post(validJson)).status, 200);
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(fetch.mock.calls[0].arguments[1].body, validJson);
});
