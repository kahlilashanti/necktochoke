#!/bin/bash
#
# Pre-commit hook to prevent broken code from being deployed
# Install: cp pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
#

echo "🔍 Running pre-commit checks..."

# Check JavaScript syntax
echo "Checking syntax..."
node -c netlify/functions/scan.js || exit 1
node -c server.js || exit 1
node -c client.js || exit 1
node -c results-logic.js || exit 1

# Run integration tests
echo "Running integration tests..."
node test-scanner.js || exit 1

echo "✅ All checks passed!"
