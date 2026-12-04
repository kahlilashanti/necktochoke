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
  const { checkQuantumReady, maybeCheckQuantumReady, tagCategories, analyzeSiteContext, explainSlowSite, makeRequest } = require('./netlify/functions/scan.js');
  const ResultsLogic = require('./results-logic.js');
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

  // Header findings must be tagged as hardening; real exposures must not be
  cases.push({
    name: 'Categories: headers are hardening, exposures are not',
    token: undefined,
    fetch: async () => { throw new Error('fetch must not be called'); },
    run: async () => tagCategories([
      { title: 'Weak Content Security Policy' }, { title: 'Missing HSTS Header' },
      { title: 'Exposed Sensitive Files' }, { title: 'Hardcoded API Keys in JavaScript' }, { title: 'No HTTPS' }
    ]).map(v => v.category).join(','),
    check: r => r === 'hardening,hardening,exposure,exposure,exposure'
  });

  // Offline logic tests: site detection, slow-site explanations, score and messages
  const V = (severity, category, title = 'x') => ({ severity, category, title });
  const logic = (name, fn, check) => cases.push({ name, token: undefined, fetch: async () => { throw new Error('fetch must not be called'); }, run: async () => fn(), check });

  logic('Site: words like "search"/"comment" do not make a page non-static',
    () => analyzeSiteContext('<html><body><h1>Hi</h1><p>Search our comments and prices</p></body></html>').isStatic, r => r === true);
  logic('Site: a real form is not static',
    () => analyzeSiteContext('<form><input type="text"></form>').isStatic, r => r === false);
  logic('Site: hidden input only is still static',
    () => analyzeSiteContext('<p>hi</p><input type="hidden" name="a">').isStatic, r => r === true);
  logic('Site: JS app shell is not assumed static',
    () => analyzeSiteContext('<div id="root"></div><script src="/a.js"></script>').isStatic, r => r === false);
  logic('Site: password field means login',
    () => analyzeSiteContext('<input type="password">').hasLoginForm, r => r === true);

  logic('Slow: DNS stall explained', () => explainSlowSite('https://a.com', 'dns').description, r => /DNS/.test(r));
  logic('Slow: server never answered explained', () => explainSlowSite('https://a.com', 'waiting').description, r => /never answered/.test(r));
  logic('Slow: HTTPS handshake explained', () => explainSlowSite('https://a.com', 'securing').description, r => /handshake/.test(r));
  logic('Slow: sleeping free host called out', () => explainSlowSite('https://my-app.onrender.com', 'waiting').description, r => /sleep/.test(r) && /try the scan again/.test(r));
  logic('Slow: unknown phase still explains', () => explainSlowSite('https://a.com', undefined).description, r => /10 seconds/.test(r));
  logic('Categories: slow/unreachable are incomplete',
    () => tagCategories([{ title: 'Site Took Too Long to Load' }, { title: 'Could Not Connect' }]).map(v => v.category).join(','), r => r === 'incomplete,incomplete');

  logic('Score: header-only medium is not "At Risk"', () => ResultsLogic.scoreFor({ vulnerabilities: [V('medium', 'hardening')] }).scoreText, r => r === 'Could Be Better');
  logic('Score: real medium is "At Risk"', () => ResultsLogic.scoreFor({ vulnerabilities: [V('medium', 'exposure')] }).scoreText, r => r === 'At Risk');
  logic('Score: critical is "Yikes"', () => ResultsLogic.scoreFor({ vulnerabilities: [V('critical', 'exposure'), V('medium', 'hardening')] }).scoreText, r => r === 'Yikes');
  logic('Score: unfinished scan is not "Pretty Good"', () => ResultsLogic.scoreFor({ vulnerabilities: [V('info', 'incomplete')] }).scoreText, r => r === "Couldn't Finish");
  logic('Score: nothing found is "Pretty Good"', () => ResultsLogic.scoreFor({ vulnerabilities: [] }).scoreText, r => r === 'Pretty Good');
  logic('Counts: tips are separate from issues', () => JSON.stringify(ResultsLogic.counts({ vulnerabilities: [V('medium', 'hardening'), V('low', 'hardening'), V('high', 'exposure')] })), r => { const c = JSON.parse(r); return c.issues === 1 && c.tips === 2 && c.high === 1 && c.medium === 0; });
  logic('Message: header-only says no open door', () => ResultsLogic.whyMessage({ vulnerabilities: [V('medium', 'hardening')] }), r => /nothing here is an open door/.test(r) && !/hijack/.test(r));
  logic('Message: unfinished scan says so', () => ResultsLogic.whyMessage({ vulnerabilities: [V('info', 'incomplete', 'Site Took Too Long to Load')] }), r => /couldn't finish scanning/.test(r));
  logic('Message: exposed files still alarm', () => ResultsLogic.whyMessage({ vulnerabilities: [V('critical', 'exposure', 'Exposed Sensitive Files')] }), r => /secrets are public/.test(r));

  // Regression: a page bigger than the 100KB cap used to hang the scan forever.
  // Local servers only, so this stays offline.
  const http = require('http');
  const bigServer = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html', 'X-Test': 'yes' });
    if (req.url === '/endless') { const t = setInterval(() => res.write('x'.repeat(50000)), 5); res.on('close', () => clearInterval(t)); }
    else res.end('<html>' + 'a'.repeat(700000) + '</html>');
  });
  await new Promise(r => bigServer.listen(0, '127.0.0.1', r));
  const bigUrl = `http://127.0.0.1:${bigServer.address().port}`;
  const within = (ms, p) => Promise.race([p, new Promise(r => setTimeout(() => r('HUNG'), ms))]);
  logic('Large page: 700KB homepage returns instead of hanging',
    () => within(3000, makeRequest(bigUrl, '/')), r => r !== 'HUNG' && r.statusCode === 200 && r.headers['x-test'] === 'yes' && r.body.length >= 100000 && r.body.length < 700000);
  logic('Large page: endless stream is cut off instead of hanging',
    () => within(3000, makeRequest(bigUrl, '/endless')), r => r !== 'HUNG' && r.statusCode === 200 && r.body.length >= 100000);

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

  bigServer.close();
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
