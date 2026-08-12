# Making Testing Mandatory for ALL Claude Code Sessions

This guide explains how to enforce testing requirements across all your projects when working with Claude Code.

## Project-Level Rules (Already Done)

✅ `.claude-rules` in this project enforces testing for this repo

Claude Code will automatically read `.claude-rules` when working in this directory.

## Global Rules for All Projects

To make testing mandatory across ALL your projects:

### Option 1: Copy .claude-rules to Each Project

Whenever you start a new project:

```bash
# In your new project directory
cp /Users/kahlilashanti2/necktochoke/.claude-rules .
```

Add to your project template if you have one.

### Option 2: Create a Personal Prompt Template

Create a file you can reference in every Claude Code session:

```bash
# Create a templates directory
mkdir -p ~/claude-templates

# Copy the rules
cp /Users/kahlilashanti2/necktochoke/.claude-rules ~/claude-templates/testing-rules.md
```

At the start of each Claude Code session, say:
```
Read ~/claude-templates/testing-rules.md and follow those rules for this session
```

### Option 3: Shell Alias for Quick Setup

Add to your `~/.zshrc` or `~/.bashrc`:

```bash
# Quick setup for new projects
alias setup-testing='curl -o .claude-rules https://raw.githubusercontent.com/kahlilashanti/necktochoke/main/.claude-rules && curl -o test-template.js https://raw.githubusercontent.com/kahlilashanti/necktochoke/main/test-scanner.js && curl -o pre-commit.sh https://raw.githubusercontent.com/kahlilashanti/necktochoke/main/pre-commit.sh && chmod +x pre-commit.sh && echo "✅ Testing setup complete"'
```

Then in any new project:
```bash
setup-testing
```

This downloads:
- `.claude-rules` (testing requirements)
- `test-template.js` (test suite template)
- `pre-commit.sh` (git hook)

### Option 4: Git Template Directory

Create a global git template that includes testing setup:

```bash
# Create template directory
mkdir -p ~/.git-templates/hooks

# Copy pre-commit hook
cp /Users/kahlilashanti2/necktochoke/pre-commit.sh ~/.git-templates/hooks/pre-commit
chmod +x ~/.git-templates/hooks/pre-commit

# Copy .claude-rules
cp /Users/kahlilashanti2/necktochoke/.claude-rules ~/.git-templates/

# Configure git to use this template
git config --global init.templateDir ~/.git-templates
```

Now every new `git init` will include:
- Pre-commit hook
- .claude-rules file

## Reminder for Claude Code Sessions

At the start of EVERY Claude Code session, include this in your first message:

```
IMPORTANT: This project requires mandatory testing before any commits.
Read .claude-rules and follow ALL testing requirements.
Never suggest bypassing tests with --no-verify.
```

Or simply:
```
Follow .claude-rules
```

## Enforcing in Your Workflow

### 1. Project Checklist

When starting a new project:
- [ ] Create `.claude-rules` file
- [ ] Set up testing infrastructure (test suite + pre-commit hook)
- [ ] Add testing to package.json scripts
- [ ] Document testing requirements in README
- [ ] Configure GitHub Actions CI

### 2. Template Repository

Create a template repo with testing pre-configured:

```bash
mkdir ~/project-templates/node-project
cd ~/project-templates/node-project

# Copy from necktochoke
cp /Users/kahlilashanti2/necktochoke/.claude-rules .
cp /Users/kahlilashanti2/necktochoke/test-scanner.js ./test-template.js
cp /Users/kahlilashanti2/necktochoke/pre-commit.sh .
cp /Users/kahlilashanti2/necktochoke/.github/workflows/test.yml .github/workflows/

# Create package.json template
cat > package.json << 'EOF'
{
  "name": "project-name",
  "version": "1.0.0",
  "scripts": {
    "test": "node test.js",
    "precommit": "bash pre-commit.sh"
  }
}
EOF
```

New projects:
```bash
cp -r ~/project-templates/node-project my-new-project
cd my-new-project
npm install
```

### 3. Make It Muscle Memory

Every time you work with Claude Code:

1. **Start of session:** "Follow .claude-rules"
2. **After changes:** "Run tests"
3. **Before commit:** Tests run automatically via hook
4. **Before deploy:** Check GitHub Actions passes

## Why This Matters

**August 9th, 2026:** We deployed broken code that crashed production.

The bug:
```javascript
try {
  const headers = response.headers;
} catch (error) {
  // ...
}

// ❌ ReferenceError: headers is not defined
const cors = headers['access-control-allow-origin'];
```

No tests caught it. The entire site was down.

**This setup prevents that from ever happening again.**

## Testing Requirements Summary

Every project should have:

1. **Test suite** - Automated tests that verify code works
2. **Pre-commit hook** - Runs tests automatically, blocks bad commits
3. **CI/CD** - GitHub Actions or similar runs tests on push
4. **.claude-rules** - Instructs Claude Code to enforce testing
5. **Documentation** - TESTING.md, CONTRIBUTING.md

## Verifying It Works

Test that the rules are being followed:

1. Make a breaking change
2. Try to commit
3. Pre-commit hook should block it
4. Claude Code should refuse to bypass tests

If you can commit broken code, the setup isn't working.

## Quick Reference

```bash
# Check if .claude-rules exists in project
ls -la .claude-rules

# Verify pre-commit hook is installed
ls -la .git/hooks/pre-commit

# Run tests
npm test

# Test the pre-commit hook manually
bash pre-commit.sh
```

## Need Help?

See project docs:
- [TESTING.md](TESTING.md) - Complete testing guide
- [CONTRIBUTING.md](CONTRIBUTING.md) - Contribution requirements
- [.claude-rules](.claude-rules) - Claude Code session rules

---

**Remember:** The goal is to make testing so automatic that you can't forget it.

Set it up once, never deploy broken code again.
