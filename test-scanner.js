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
