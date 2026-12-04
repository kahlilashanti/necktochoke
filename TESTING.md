# Testing Guide

**MANDATORY: All code changes MUST pass tests before deploying to production.**

## Why Testing Matters

On August 9th, 2026, we deployed broken code that crashed the entire scanner. A variable scoping bug (`headers is not defined`) made it to production because there were no tests.

**This cannot happen again.**

## Quick Start

Run tests before every commit:
```bash
npm test
```

That's it. If tests pass, you're good to deploy. If they fail, fix it before committing.

## What Gets Tested

### Integration Tests (`test-scanner.js`)

Tests the scanner (38 tests). Only the first one touches the network (it scans example.com); everything else is offline:

1. **Handler basics** - valid HTTPS URL, HTTP rejection, missing URL, POST-only
2. **Quantum-ready check** - mocked `fetch`: pass, fail, bugs, no token, timeout, 429, bad response, and toggle off/missing means fetch is never called
3. **Site detection** - static vs forms vs JS app shell vs login
4. **Slow-site explanations** - each stalled phase and sleeping free hosts
5. **Categories, score, counts and messages** (`results-logic.js`) - safety-net tips don't read as threats; unfinished scans aren't "Pretty Good"
6. **Large pages** - a 700KB page and an endless stream against local servers must return, not hang

### Syntax Checks

Pre-commit hook checks JavaScript syntax:
- `netlify/functions/scan.js` - Production scanner
- `server.js` - Local development server
- `client.js` - Frontend code
- `results-logic.js` - Score and message logic

Catches obvious errors like:
- Duplicate variable declarations
- Missing brackets
- Syntax errors that would crash immediately

## How It Works

### 1. Pre-Commit Hook (Automatic)

When you `git commit`, the pre-commit hook runs automatically:

```bash
🔍 Running pre-commit checks...
Checking syntax...
Running integration tests...
🧪 Testing security scanner...

Testing: Valid HTTPS URL... ✅ PASSED
Testing: HTTP URL (should reject)... ✅ PASSED
Testing: Missing URL... ✅ PASSED
Testing: GET request (should reject)... ✅ PASSED

==================================================
Results: 4 passed, 0 failed
==================================================

✅ ALL TESTS PASSED - Safe to deploy

✅ All checks passed!
```

**If tests fail, the commit is blocked.** Fix the issue first.

### 2. GitHub Actions CI (Automatic)

Every push to GitHub triggers automated tests:

1. Checkout code
2. Install dependencies
3. Run `npm test`
4. Run syntax checks

If tests fail, you'll see a red ❌ on GitHub. Don't deploy until it's green.

### 3. Manual Testing

Run tests anytime:

```bash
# Run all tests
npm test

# Or run directly
node test-scanner.js

# Check syntax only
node -c netlify/functions/scan.js
node -c server.js
node -c client.js
```

## Adding New Tests

When adding new features, add tests to `test-scanner.js`:

```javascript
{
  name: 'Your new test',
  event: {
    httpMethod: 'POST',
    headers: { 'x-forwarded-for': '1.2.3.4' },
    body: JSON.stringify({ url: 'https://example.com' })
  },
  shouldPass: true  // or false if expecting failure
}
```

Tests should cover:
- Happy path (feature works correctly)
- Error cases (handles bad input)
- Edge cases (unusual but valid scenarios)

## Common Issues

### Tests Pass Locally But Fail on CI

**Cause:** Environment differences (Node version, dependencies)

**Fix:**
```bash
# Match CI environment
node --version  # Should be 18.x
npm ci          # Clean install from lockfile
npm test
```

### Pre-Commit Hook Not Running

**Cause:** Hook not installed or not executable

**Fix:**
```bash
cp pre-commit.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Verify:
```bash
ls -la .git/hooks/pre-commit
# Should show -rwxr-xr-x (executable)
```

### Tests Take Too Long

**Cause:** Integration tests make real HTTP requests

**Expected:** Tests take 10-15 seconds (normal)

**If longer than 30 seconds:** The test site might be slow or down. Tests have a 30-second timeout.

### Test Failures

Read the error message:

```bash
Testing: Valid HTTPS URL... ❌ FAILED (exception: headers is not defined)
```

This tells you:
1. Which test failed
2. What the error was

Fix the bug, then run tests again.

## Deployment Checklist

Before deploying to production:

- [ ] Run `npm test` - all tests pass
- [ ] Check syntax - no errors
- [ ] Test locally with `node server.js`
- [ ] Scan a real URL manually
- [ ] Commit triggers pre-commit hook (tests run automatically)
- [ ] GitHub Actions shows green ✅
- [ ] Deploy to Netlify

## What Tests DON'T Cover

These tests catch most bugs, but NOT everything:

**Not tested:**
- UI/UX issues (requires manual testing)
- Cross-browser compatibility
- Mobile responsiveness
- Performance under load
- Real security vulnerabilities in scanner logic

**Still required:**
- Manual testing of new features
- QA before major releases
- Professional security audits for critical changes

## Test Results Example

```
🧪 Testing security scanner...

Testing: Valid HTTPS URL... [ANALYTICS] Scan started: { url: 'https://example.com/', type: undefined, ip: '1.2.3.4' }
Scanning: https://example.com/
[ANALYTICS] Scan completed: {
  url: 'https://example.com/',
  duration: '5440ms',
  vulnerabilities: { total: 4, critical: 0, high: 0, medium: 1, low: 3 }
}
✅ PASSED
Testing: HTTP URL (should reject)... [ANALYTICS] Invalid URL: { url: 'http://example.com', error: 'Only HTTPS URLs are allowed' }
✅ PASSED
Testing: Missing URL... [ANALYTICS] Missing URL in request
✅ PASSED
Testing: GET request (should reject)... [ANALYTICS] Method not allowed: GET
✅ PASSED

==================================================
Results: 4 passed, 0 failed
==================================================

✅ ALL TESTS PASSED - Safe to deploy
```

## The Rule

**NO CODE REACHES PRODUCTION WITHOUT PASSING TESTS.**

This is not optional. This is not negotiable. Tests exist because we deployed broken code and it crashed the entire site.

If tests are failing and blocking your commit, that's by design. Fix the issue first.

## Emergency Bypass (Use Sparingly)

If you MUST bypass tests (emergencies only):

```bash
git commit --no-verify -m "Emergency fix"
```

**⚠️ WARNING:** This skips all safety checks. Only use for:
- Critical production bug requiring immediate fix
- Tests are broken but code is verified manually
- Reverting a bad commit

**Never use `--no-verify` for regular development.**

## Questions?

- Check test output - it usually tells you what's wrong
- Run tests locally: `npm test`
- Check GitHub Actions logs for CI failures
- Review this guide for common issues

Remember: Tests are here to help you, not slow you down. They catch bugs before users see them.
