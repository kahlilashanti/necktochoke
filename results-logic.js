/**
 * Results logic: decides the score label, the "Why should I care?" message and
 * the counts shown to the user. Pure functions (no DOM) so they can be tested.
 *
 * Findings carry a category from the scanner:
 *   - exposure:   a real way in (leaked files/keys, no HTTPS, ...)
 *   - hardening:  extra safety nets (missing/weak headers). Not an open door.
 *   - incomplete: the scan could not finish (site too slow / unreachable)
 */
(function (root) {
  function split(data) {
    const all = (data && data.vulnerabilities) || [];
    return {
      all,
      real: all.filter(v => v.category !== 'hardening' && v.category !== 'incomplete'),
      hardening: all.filter(v => v.category === 'hardening'),
      incomplete: all.filter(v => v.category === 'incomplete')
    };
  }

  function counts(data) {
    const { real, hardening } = split(data);
    const n = sev => real.filter(v => v.severity === sev).length;
    return {
      critical: n('critical'),
      high: n('high'),
      medium: n('medium'),
      low: n('low'),
      issues: real.filter(v => v.severity !== 'info').length,
      tips: hardening.length
    };
  }

  function scoreFor(data) {
    const { incomplete } = split(data);
    const c = counts(data);
    if (incomplete.length > 0 && c.issues === 0) return { scoreClass: 'warning', scoreText: "Couldn't Finish" };
    if (c.critical > 0) return { scoreClass: 'danger', scoreText: 'Yikes' };
    if (c.high > 0) return { scoreClass: 'danger', scoreText: 'Not Great' };
    if (c.medium > 0) return { scoreClass: 'warning', scoreText: 'At Risk' };
    if (c.low > 0 || c.tips > 0) return { scoreClass: 'good', scoreText: 'Could Be Better' };
    return { scoreClass: 'good', scoreText: 'Pretty Good' };
  }

  function whyMessage(data) {
    const { all, incomplete } = split(data);
    const c = counts(data);
    const hasTitle = t => all.some(v => v.title.includes(t));

    if (incomplete.length > 0 && c.issues === 0) {
      return "⏱️ <strong>We couldn't finish scanning your site, so there's no verdict yet.</strong> That's not a security finding. It means your site didn't answer properly, and the explanation is below. Fix that, then scan again.";
    }
    if (hasTitle('Exposed Sensitive Files')) {
      return "🚨 Based on what we found, <strong>your passwords and secrets are public.</strong> Right now, anyone can download your .env file, API keys, or database credentials. This is like leaving your wallet on the sidewalk with a sign that says 'free money.'";
    }
    if (hasTitle('No HTTPS')) {
      return "⚠️ Based on what we found, <strong>everything your users type is visible.</strong> Passwords, credit cards, messages - it's all being sent in plain text. Anyone on the same WiFi can read it. This is illegal in many places and will get you sued.";
    }
    if (c.critical > 0) {
      return "🔥 Based on what we found, <strong>you have a serious security hole.</strong> The kind that gets sites hacked or run up big bills. Fix it first, before anything else on this page.";
    }
    if (c.high > 0) {
      return "⚠️ Based on what we found, <strong>there's something here worth fixing soon.</strong> It makes your site an easier target than it should be. Start with the highest-rated item below.";
    }
    if (c.medium > 0) {
      return "⚡ Based on what we found, <strong>there are a few things worth fixing.</strong> Nothing here means you've been hacked, but it makes an attack easier than it should be. Not urgent, but fixable.";
    }
    if (c.low === 0 && c.tips > 0) {
      return "✅ Based on what we found, <strong>nothing here is an open door.</strong> We didn't find exposed secrets, leaked keys or missing HTTPS. The items below are extra safety nets worth adding when you have time. They only matter if someone finds another way in.";
    }
    if (c.low > 0) {
      return "✅ Based on what we found, <strong>you're mostly good!</strong> A few minor things to tighten up, but nothing urgent. You're better off than 90% of AI-built sites.";
    }
    return "🎉 Based on what we found, <strong>nice work!</strong> We didn't find any obvious security issues. You're in good shape. (But this isn't a guarantee - consider a professional audit for anything important.)";
  }

  const api = { split, counts, scoreFor, whyMessage };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.ResultsLogic = api;
})(typeof window !== 'undefined' ? window : globalThis);
