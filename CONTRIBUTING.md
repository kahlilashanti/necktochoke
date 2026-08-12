# Contributing to Neck To Choke

## Testing Requirements

**ALL code changes MUST pass automated tests before being merged.**

This is not optional. We deployed broken code on August 9th, 2026 that crashed production because there were no tests. That won't happen again.

### Before You Commit

Run tests:
```bash
npm test
```

All tests must pass. The pre-commit hook will block you if they don't.

### The Pre-Commit Hook

Tests run automatically when you `git commit`. If they fail, your commit is blocked until you fix the issue.

**Never use `git commit --no-verify` to bypass tests.** If tests are failing, there's a bug - fix it.

### What Gets Tested

1. **Integration tests** - Actual scanner functionality with real requests
2. **Syntax checks** - Valid JavaScript in all files
3. **Code runs** - Scanner doesn't crash

See [TESTING.md](TESTING.md) for full details.

## Development Workflow

1. **Clone the repo**
   ```bash
   git clone https://github.com/kahlilashanti/necktochoke.git
   cd necktochoke
   npm install
   ```

2. **Make your changes**
   - Edit code in small, focused commits
   - Test each change independently

3. **Test locally**
   ```bash
   npm test                    # Run automated tests
   node server.js              # Test manually at localhost:8080
   ```

4. **Commit**
   ```bash
   git add .
   git commit -m "Description of changes"
   ```
   Pre-commit hook runs automatically. If it fails, fix the issue.

5. **Push**
   ```bash
   git push origin main
   ```
   GitHub Actions CI runs. Make sure it passes (green ✅).

## Code Standards

### Variable Scoping

**DON'T:**
```javascript
try {
  const headers = response.headers;
} catch (error) {
  // ...
}

// ❌ BUG: headers not defined here
const cors = headers['access-control-allow-origin'];
```

**DO:**
```javascript
try {
  const headers = response.headers;
  // ✅ Use headers inside try block
  const cors = headers['access-control-allow-origin'];
} catch (error) {
  // ...
}
```

This scoping bug crashed production. Tests now catch this.

### Error Handling

Always use try-catch for async operations:

```javascript
try {
  const response = await makeRequest(url);
  // Process response
} catch (error) {
  // Handle error gracefully
  console.error('Request failed:', error.message);
}
```

### Small Commits

Large commits (600+ lines changed) are hard to review and test. Break them up:

**Bad:**
- One commit with scanner refactor + new features + bug fixes

**Good:**
- Commit 1: Fix scoping bug
- Commit 2: Add CORS check
- Commit 3: Add API key detection

Each commit should pass tests independently.

## File Structure

```
necktochoke/
├── netlify/functions/scan.js   # Production scanner (Netlify)
├── server.js                   # Development server (local)
├── client.js                   # Frontend JavaScript
├── index.html                  # Main page
├── styles.css                  # Styling
├── test-scanner.js             # Test suite
├── pre-commit.sh               # Pre-commit hook script
├── package.json                # Dependencies and scripts
├── netlify.toml               # Netlify configuration
├── .github/workflows/test.yml # GitHub Actions CI
├── TESTING.md                 # Testing documentation
└── README.md                  # Main documentation
```

## Key Files

### Production Code (Don't Break These)
- `netlify/functions/scan.js` - Serverless function that scans URLs
- `server.js` - Local development version of scanner
- `client.js` - Frontend interactions

### Tests (Keep These Working)
- `test-scanner.js` - Integration tests
- `pre-commit.sh` - Pre-commit hook
- `.github/workflows/test.yml` - CI configuration

### Documentation
- `README.md` - Project overview
- `TESTING.md` - How to run tests
- `DEPLOY.md` - Deployment guide
- `CONTRIBUTING.md` - This file

## Adding New Features

1. **Write the feature**
2. **Add tests for it**
   - Update `test-scanner.js` with test cases
   - Cover happy path and error cases
3. **Run tests**
   ```bash
   npm test
   ```
4. **Test manually**
   - Run locally: `node server.js`
   - Scan real URLs
   - Verify feature works
5. **Commit and push**

## Common Issues

### "Tests are blocking my commit"

**Good.** That means something is broken. Fix it before committing.

Read the test output - it tells you what failed.

### "Can I skip tests just this once?"

**No.** We deployed broken code because we skipped testing. Never again.

### "Tests pass locally but fail on CI"

Different environment. Check:
- Node version matches CI (v18)
- Dependencies installed with `npm ci` (clean install)
- No reliance on local files/environment variables

### "I need to deploy urgently"

If tests are failing, the code is broken. Don't deploy broken code, even urgently.

If production is down:
1. Revert the bad commit: `git revert <commit-hash>`
2. Push revert (old code should pass tests)
3. Fix the issue properly
4. Test thoroughly
5. Redeploy

## Pull Request Checklist

Before submitting a PR:

- [ ] Tests pass locally (`npm test`)
- [ ] Code tested manually (`node server.js`)
- [ ] Pre-commit hook passes
- [ ] Commit messages are descriptive
- [ ] No `--no-verify` commits
- [ ] Changes are small and focused
- [ ] New features have tests

## Questions?

- Read [TESTING.md](TESTING.md) for testing details
- Check [README.md](README.md) for project overview
- Review [DEPLOY.md](DEPLOY.md) for deployment info

## The Golden Rule

**No code reaches production without passing tests.**

This rule exists because we learned the hard way. Follow it.
