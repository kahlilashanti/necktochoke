#!/usr/bin/env node
/**
 * Integration test for the security scanner
 * This MUST pass before deploying to production
 *
 * Run with: node test-scanner.js
 */

const http = require('http');

// Import the handler
const { handler } = require('./netlify/functions/scan.js');

console.log('🧪 Testing security scanner...\n');

const tests = [
  {
    name: 'Valid HTTPS URL',
    event: {
      httpMethod: 'POST',
      headers: { 'x-forwarded-for': '1.2.3.4' },
      body: JSON.stringify({ url: 'https://example.com' })
    },
    shouldPass: true
  },
  {
    name: 'HTTP URL (should reject)',
    event: {
      httpMethod: 'POST',
      headers: { 'x-forwarded-for': '1.2.3.4' },
      body: JSON.stringify({ url: 'http://example.com' })
    },
    shouldPass: false,
    expectedStatus: 400
  },
  {
    name: 'Missing URL',
    event: {
      httpMethod: 'POST',
      headers: { 'x-forwarded-for': '1.2.3.4' },
      body: JSON.stringify({})
    },
    shouldPass: false,
    expectedStatus: 400
  },
  {
    name: 'GET request (should reject)',
    event: {
      httpMethod: 'GET',
      headers: { 'x-forwarded-for': '1.2.3.4' }
    },
    shouldPass: false,
    expectedStatus: 405
  }
];

/**
 * Quantum-ready check tests - fully offline (global.fetch is mocked)
 */
async function runQuantumTests() {
  const { checkQuantumReady, maybeCheckQuantumReady } = require('./netlify/functions/scan.js');
  const realFetch = global.fetch;
  const realToken = process.env.CLOUDFLARE_API_TOKEN;
  let passed = 0;
  let failed = 0;

  const ok = (status, body) => async () => ({ status, json: async () => body });
  const cases = [
    { name: 'Quantum: pq true', token: 'test-token', fetch: ok(200, { success: true, result: { host: 'x', pq: true, kex: 4588, kexName: 'X25519MLKEM768' } }), check: r => r && r.status === 'pass' && r.severity === 'info' && r.title === 'Your site is future-proof.' },
    { name: 'Quantum: pq false', token: 'test-token', fetch: ok(200, { success: true, result: { host: 'x', pq: false, kex: 29, kexName: 'X25519' } }), check: r => r && r.status === 'fail' && r.severity === 'info' && r.recommendation },
    { name: 'Quantum: bugs set', token: 'test-token', fetch: ok(200, { success: true, result: { host: 'x', pq: false, bugs: { hrrFailure: true } } }), check: r => r && r.status === 'bugs' && r.severity === 'info' },
    { name: 'Quantum: no token (no fetch call)', token: undefined, fetch: async () => { throw new Error('fetch must not be called'); }, check: r => r === null },
    { name: 'Quantum: timeout (3s abort)', token: 'test-token', fetch: (u, o) => new Promise((_, reject) => o.signal.addEventListener('abort', () => reject(new Error('aborted')))), check: r => r === null },
    { name: 'Quantum: 429', token: 'test-token', fetch: ok(429, {}), check: r => r === null },
    { name: 'Quantum: success=false', token: 'test-token', fetch: ok(200, { success: false }), check: r => r === null },
    { name: 'Quantum: bad JSON', token: 'test-token', fetch: async () => ({ status: 200, json: async () => { throw new Error('bad json'); } }), check: r => r === null }
  ];

  // Toggle off / not provided: fetch must never be called, even with a token set
  cases.push(
    { name: 'Quantum: toggle off (no fetch call)', token: 'test-token', fetch: async () => { throw new Error('fetch must not be called'); }, run: () => maybeCheckQuantumReady('https://example.com/', false), check: r => r === null },
    { name: 'Quantum: toggle missing (no fetch call)', token: 'test-token', fetch: async () => { throw new Error('fetch must not be called'); }, run: () => maybeCheckQuantumReady('https://example.com/', undefined), check: r => r === null },
    { name: 'Quantum: toggle on (pass)', token: 'test-token', fetch: ok(200, { success: true, result: { host: 'x', pq: true } }), run: () => maybeCheckQuantumReady('https://example.com/', true), check: r => r && r.status === 'pass' }
  );

  for (const c of cases) {
    process.stdout.write(`Testing: ${c.name}... `);
    global.fetch = c.fetch;
    if (c.token === undefined) delete process.env.CLOUDFLARE_API_TOKEN;
    else process.env.CLOUDFLARE_API_TOKEN = c.token;
    try {
      const result = await (c.run ? c.run() : checkQuantumReady('https://example.com/'));
      if (c.check(result)) { console.log('✅ PASSED'); passed++; }
      else { console.log('❌ FAILED (unexpected result)'); failed++; }
    } catch (error) {
      console.log(`❌ FAILED (exception: ${error.message})`);
      failed++;
    }
  }

  global.fetch = realFetch;
  if (realToken === undefined) delete process.env.CLOUDFLARE_API_TOKEN;
  else process.env.CLOUDFLARE_API_TOKEN = realToken;
  return { passed, failed };
}

async function runTests() {
  let passed = 0;
  let failed = 0;

  for (const test of tests) {
    process.stdout.write(`Testing: ${test.name}... `);

    try {
      const result = await handler(test.event, {});

      if (test.expectedStatus && result.statusCode !== test.expectedStatus) {
        console.log(`❌ FAILED (expected ${test.expectedStatus}, got ${result.statusCode})`);
        failed++;
        continue;
      }

      if (test.shouldPass && result.statusCode !== 200) {
        console.log(`❌ FAILED (expected 200, got ${result.statusCode})`);
        if (result.body) {
          const body = JSON.parse(result.body);
          console.log(`   Error: ${body.error}`);
        }
        failed++;
        continue;
      }

      if (test.shouldPass) {
        const body = JSON.parse(result.body);
        if (!body.vulnerabilities || !body.summary) {
          console.log('❌ FAILED (missing vulnerabilities or summary)');
          failed++;
          continue;
        }
      }

      console.log('✅ PASSED');
      passed++;

    } catch (error) {
      console.log(`❌ FAILED (exception: ${error.message})`);
      console.error(error.stack);
      failed++;
    }
  }

  const quantum = await runQuantumTests();
  passed += quantum.passed;
  failed += quantum.failed;

  console.log(`\n${'='.repeat(50)}`);
  console.log(`Results: ${passed} passed, ${failed} failed`);
  console.log('='.repeat(50));

  if (failed > 0) {
    console.log('\n❌ TESTS FAILED - DO NOT DEPLOY\n');
    process.exit(1);
  } else {
    console.log('\n✅ ALL TESTS PASSED - Safe to deploy\n');
    process.exit(0);
  }
}

runTests();
