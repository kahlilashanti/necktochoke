/**
 * Netlify Function - Security Scanner
 *
 * Serverless function that performs security scans on URLs
 */

const http = require('http');
const https = require('https');
const { URL } = require('url');
const dns = require('dns').promises;

// Security headers for all responses
const SECURITY_HEADERS = {
  'Content-Type': 'application/json',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'X-XSS-Protection': '1; mode=block',
  'Referrer-Policy': 'strict-origin-when-cross-origin'
};

// Rate limiting configuration
const RATE_LIMIT = {
  maxRequests: 5,           // Maximum scans per window
  windowMs: 60 * 60 * 1000  // 1 hour in milliseconds
};

// In-memory store for rate limiting (resets on cold starts)
const rateLimitStore = new Map();

/**
 * Clean up old rate limit entries to prevent memory leaks
 */
function cleanupRateLimitStore() {
  const now = Date.now();
  for (const [ip, data] of rateLimitStore.entries()) {
    // Remove entries older than the rate limit window
    if (now - data.firstRequestTime > RATE_LIMIT.windowMs) {
      rateLimitStore.delete(ip);
    }
  }
}

/**
 * Check if IP is rate limited
 * Returns { limited: boolean, retryAfter: number }
 */
function checkRateLimit(ip) {
  // Clean up old entries periodically (every 100 requests)
  if (Math.random() < 0.01) {
    cleanupRateLimitStore();
  }

  const now = Date.now();
  const clientData = rateLimitStore.get(ip);

  if (!clientData) {
    // First request from this IP
    rateLimitStore.set(ip, {
      count: 1,
      firstRequestTime: now
    });
    return { limited: false, retryAfter: 0 };
  }

  // Check if we're still in the rate limit window
  const timeSinceFirst = now - clientData.firstRequestTime;

  if (timeSinceFirst > RATE_LIMIT.windowMs) {
    // Window expired, reset counter
    rateLimitStore.set(ip, {
      count: 1,
      firstRequestTime: now
    });
    return { limited: false, retryAfter: 0 };
  }

  // Still in window, check count
  if (clientData.count >= RATE_LIMIT.maxRequests) {
    // Rate limited
    const retryAfter = Math.ceil((RATE_LIMIT.windowMs - timeSinceFirst) / 1000); // seconds
    return { limited: true, retryAfter };
  }

  // Increment count
  clientData.count++;
  return { limited: false, retryAfter: 0 };
}

/**
 * SSRF Protection - Block requests to internal/private IP ranges
 */
function isPrivateIP(ip) {
  // IPv4 private ranges
  const ipv4Parts = ip.split('.').map(Number);

  if (ipv4Parts.length === 4 && ipv4Parts.every(n => n >= 0 && n <= 255)) {
    // 127.0.0.0/8 - Loopback
    if (ipv4Parts[0] === 127) return true;

    // 10.0.0.0/8 - Private
    if (ipv4Parts[0] === 10) return true;

    // 172.16.0.0/12 - Private
    if (ipv4Parts[0] === 172 && ipv4Parts[1] >= 16 && ipv4Parts[1] <= 31) return true;

    // 192.168.0.0/16 - Private
    if (ipv4Parts[0] === 192 && ipv4Parts[1] === 168) return true;

    // 169.254.0.0/16 - Link-local
    if (ipv4Parts[0] === 169 && ipv4Parts[1] === 254) return true;

    // 0.0.0.0/8 - Current network
    if (ipv4Parts[0] === 0) return true;
  }

  // IPv6 loopback and private
  if (ip === '::1' || ip === '::' || ip.startsWith('fe80:') || ip.startsWith('fc00:') || ip.startsWith('fd00:')) {
    return true;
  }

  return false;
}

async function validateUrl(urlString) {
  let parsedUrl;

  try {
    parsedUrl = new URL(urlString);
  } catch (error) {
    throw new Error('Invalid URL format');
  }

  // Only allow https
  if (parsedUrl.protocol !== 'https:') {
    throw new Error('Only HTTPS URLs are allowed');
  }

  const hostname = parsedUrl.hostname.toLowerCase();

  // Block localhost variations
  if (hostname === 'localhost' || hostname === '0.0.0.0' || hostname.endsWith('.local')) {
    throw new Error('Cannot scan localhost or internal hostnames');
  }

  // If it's an IP address, check if it's private
  if (isPrivateIP(hostname)) {
    throw new Error('Cannot scan private IP addresses');
  }

  // Resolve hostname to IP and check if it resolves to private IP
  try {
    const addresses = await dns.resolve4(hostname).catch(() => []);
    const addresses6 = await dns.resolve6(hostname).catch(() => []);

    for (const ip of [...addresses, ...addresses6]) {
      if (isPrivateIP(ip)) {
        throw new Error('Cannot scan domains that resolve to private IP addresses');
      }
    }
  } catch (error) {
    // If DNS resolution fails, let the scan attempt continue
    // (it will fail naturally when trying to connect)
  }

  return parsedUrl.toString();
}

// Common exposed files that should never be publicly accessible
const EXPOSED_FILES = [
  '/.env',
  '/.git/config',
  '/.aws/credentials',
  '/config.json',
  '/config.yml',
  '/config.yaml',
  '/.npmrc',
  '/credentials.json',
  '/secrets.json',
  '/database.yml',
  '/.htpasswd',
  '/web.config',
  '/phpinfo.php',
  '/.ssh/id_rsa',
  '/backup.sql',
  '/dump.sql'
];

/**
 * Make HTTP/HTTPS request and return response details
 */
function makeRequest(url, path = '/') {
  return new Promise((resolve, reject) => {
    const targetUrl = new URL(path, url);
    const protocol = targetUrl.protocol === 'https:' ? https : http;

    const options = {
      method: 'GET',
      timeout: 10000, // 10 seconds - Lighthouse recommends <2.5s but we need to be forgiving
      headers: {
        'User-Agent': 'NeckToChoke-Scanner/1.0'
      }
    };

    // Track where the request is so a timeout can say WHY it was slow
    let phase = require('net').isIP(targetUrl.hostname.replace(/^\[|\]$/g, '')) ? 'connecting' : 'dns'; // IPs skip DNS

    const req = protocol.get(targetUrl.toString(), options, (res) => {
      phase = 'downloading';
      let data = '';

      // We only need the headers and the start of the page. Finish as soon as we have
      // enough (or the response ends/aborts); destroying the request without resolving
      // first used to hang the whole scan on any page over 100KB.
      const finish = () => {
        clearTimeout(deadline);
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          body: data
        });
      };

      res.on('data', (chunk) => {
        data += chunk;
        // Prevent massive responses
        if (data.length > 100000) {
          finish();
          req.destroy();
        }
      });

      res.on('end', finish);
      res.on('close', finish);
      res.on('error', () => {}); // errors from our own destroy() are expected
    });

    // Hard overall limit: the idle timeout below never fires if a server keeps trickling data
    const deadline = setTimeout(() => {
      req.destroy();
      const err = new Error('TIMEOUT');
      err.phase = phase;
      reject(err);
    }, 10000);

    req.on('error', (error) => {
      clearTimeout(deadline);
      reject(error);
    });

    req.on('socket', (socket) => {
      if (!socket.connecting) {
        phase = 'waiting'; // reused connection
        return;
      }
      socket.on('lookup', () => { phase = 'connecting'; });
      socket.on('connect', () => { phase = targetUrl.protocol === 'https:' ? 'securing' : 'waiting'; });
      socket.on('secureConnect', () => { phase = 'waiting'; });
    });

    req.on('timeout', () => {
      clearTimeout(deadline);
      req.destroy();
      const err = new Error('TIMEOUT');
      err.phase = phase;
      reject(err);
    });
  });
}

/**
 * Analyze the HTML to understand what kind of site this is
 * Returns context about forms, inputs, and functionality
 */
function analyzeSiteContext(htmlBody) {
  if (!htmlBody) {
    return {
      hasLoginForm: false,
      hasForms: false,
      hasPasswordFields: false,
      hasUserInput: false,
      hasEcommerce: false,
      isSpaShell: false,
      isStatic: true
    };
  }

  const html = htmlBody.toLowerCase();

  // Real signals only: actual form/input elements, not words that happen to appear in the page
  const hasForms = /<form[\s>]/.test(html);
  const hasPasswordFields = /<input\b[^>]*\btype\s*=\s*["']?password/.test(html);

  // Text-entry elements (ignores hidden fields, buttons, checkboxes, radios)
  const hasUserInput = /<textarea[\s>]/.test(html) ||
                       html.includes('contenteditable') ||
                       /<input\b(?![^>]*\btype\s*=\s*["']?(?:hidden|submit|button|checkbox|radio|image)\b)[^>]*>/.test(html);

  // Login: a password field, or a link/form pointing at a login page
  const hasLoginForm = hasPasswordFields ||
                       /(?:href|action)\s*=\s*["'][^"']*\/(?:login|signin|sign-in|log-in)\b/.test(html);

  // E-commerce: cart/checkout links or buttons, not the word "price"
  const hasEcommerce = /add[\s-]to[\s-]cart|buy now/.test(html) ||
                       /(?:href|action)\s*=\s*["'][^"']*\/(?:cart|checkout)\b/.test(html);

  // JS-rendered apps ship an empty shell, so we can't see their forms. Don't assume "static".
  const isSpaShell = /<div[^>]+\bid\s*=\s*["'](?:root|app|__next|__nuxt)["']/.test(html);

  const isStatic = !hasForms && !hasUserInput && !isSpaShell;

  return {
    hasLoginForm,
    hasForms,
    hasPasswordFields,
    hasUserInput,
    hasEcommerce,
    isSpaShell,
    isStatic
  };
}

/**
 * Explain WHY a site was too slow, based on where the request stalled.
 */
function explainSlowSite(url, phase) {
  let host = '';
  try { host = new URL(url).hostname.toLowerCase(); } catch (e) {}

  const sleepyHosts = ['onrender.com', 'herokuapp.com', 'fly.dev', 'railway.app', 'repl.co', 'replit.app', 'glitch.me', 'streamlit.app', 'hf.space'];
  const sleepyHost = sleepyHosts.find(h => host.endsWith(h));

  const causes = {
    dns: {
      what: 'We could not even find your site\'s address within 10 seconds. That points to a DNS problem: a domain that was just set up or changed, a slow DNS provider, or a typo in the records.',
      fix: 'Check your domain\'s DNS records with your registrar or host. If you changed them recently, give it up to a few hours to settle.'
    },
    connecting: {
      what: 'We found your site\'s address but could not connect to the server. It may be down, overloaded, or refusing connections from outside.',
      fix: 'Check that your server or hosting plan is running and that nothing (a firewall, for example) is blocking visitors.'
    },
    securing: {
      what: 'We reached your server, but the secure (HTTPS) handshake stalled. This is often a certificate or hosting configuration problem.',
      fix: 'Check your SSL certificate is valid and renewed, and that your host finished setting up HTTPS for this domain.'
    },
    waiting: {
      what: 'We connected to your server, but it never answered. Usual causes: a free hosting plan that puts your site to sleep when nobody visits (and takes a while to wake up), a homepage that waits on a slow database or backend, or a server that blocks automated visitors like this scanner.',
      fix: 'Open your site yourself and see how long it takes. If it is slow on a first visit but fast after, your host is sleeping your app: a paid plan or a keep-alive ping fixes that. If it is always slow, ask your AI tool: "My homepage takes over 10 seconds to respond. Help me find out why."'
    },
    downloading: {
      what: 'Your server started answering but did not finish sending the page in time. The page may be very heavy, or the server is struggling under load.',
      fix: 'Compress your images and assets, and check your server is not overloaded. Ask your AI tool: "How do I make my homepage smaller and faster?"'
    }
  };

  const c = causes[phase] || causes.waiting;
  let description = 'We could not finish scanning because your site did not respond within 10 seconds. ' + c.what;
  if (sleepyHost) {
    description += ' Your site is on ' + sleepyHost + ', whose free plans often sleep when idle. Our visit probably woke it up, so try the scan again in a minute.';
  }
  description += ' This is a speed problem, not a security hole, but visitors will give up long before 10 seconds, and we could not check the rest.';
  return { description, recommendation: c.fix };
}

/**
 * Check security headers
 */
async function checkSecurityHeaders(url) {
  const vulnerabilities = [];

  try {
    const response = await makeRequest(url);
    const headers = response.headers;
    const htmlBody = response.body;

    // Analyze what kind of site this is
    const siteContext = analyzeSiteContext(htmlBody);

    // Check for HTTPS
    const parsedUrl = new URL(url);
    if (parsedUrl.protocol !== 'https:') {
      vulnerabilities.push({
        severity: 'high',
        title: 'No HTTPS',
        description: 'Your site is not using HTTPS. All traffic is sent in plain text, including passwords and sensitive data.',
        recommendation: 'Enable HTTPS with a free SSL certificate from Let\'s Encrypt.'
      });
    }

    // Check for Strict-Transport-Security (HSTS)
    if (!headers['strict-transport-security']) {
      const hstsMessages = [
        {
          description: 'No Strict-Transport-Security (HSTS) header found. Even though you\'re using HTTPS, browsers won\'t remember to always use it. Users who type "yoursite.com" (no https://) could be intercepted on first visit. It\'s like installing a great security system on your house but not telling anyone to actually use it - people might just walk through the unlocked side door.',
          recommendation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains. This tells browsers to always use HTTPS for your site for the next year. Paste this into your AI tool and ask it to add this header to your server config or hosting platform settings.'
        },
        {
          description: 'Missing HSTS header. Without this, users can still access your site over HTTP if they type the wrong URL or click an old link. This creates an opportunity for man-in-the-middle attacks. Imagine sending a postcard (HTTP) instead of a sealed envelope (HTTPS) - anyone can read it as it travels through the mail system.',
          recommendation: 'Implement HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. The "preload" directive gets you into browsers\' hardcoded HTTPS lists. Copy this recommendation and ask ChatGPT/Claude how to add it to your specific hosting platform.'
        },
        {
          description: 'Your site is missing the HSTS (HTTP Strict Transport Security) header. This means if someone shares a link to "http://yoursite.com" instead of "https://", users might connect insecurely before being redirected. It\'s like having a bouncer at your club who sometimes forgets to check IDs - most of the time it\'s fine, but when they forget, anyone gets in.',
          recommendation: 'Add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains. Set max-age to at least 1 year (31536000 seconds). If you\'re on Netlify, Vercel, or similar, they usually have a toggle for this in settings.'
        }
      ];

      const randomMsg = hstsMessages[Math.floor(Math.random() * hstsMessages.length)];

      vulnerabilities.push({
        severity: 'medium',
        title: 'Missing HSTS Header',
        description: randomMsg.description,
        recommendation: randomMsg.recommendation
      });
    } else {
      // HSTS is present - check if max-age is too short
      const hstsValue = headers['strict-transport-security'];
      const maxAgeMatch = hstsValue.match(/max-age=(\d+)/i);

      if (maxAgeMatch) {
        const maxAge = parseInt(maxAgeMatch[1]);
        const oneYear = 31536000;

        if (maxAge < oneYear) {
          const days = Math.floor(maxAge / 86400);
          vulnerabilities.push({
            severity: 'low',
            title: 'HSTS Max-Age Too Short',
            description: `You have HSTS enabled, but max-age is only ${days} days. This is too short. Your HSTS header: "${hstsValue}"`,
            recommendation: `Increase max-age to at least 1 year (31536000 seconds). Current value: ${maxAge} seconds.`
          });
        }
      }
    }

    // Check for X-Frame-Options (skip if CSP frame-ancestors is present)
    const cspHeader = headers['content-security-policy'] || '';
    const hasFrameAncestors = cspHeader.includes('frame-ancestors');

    if (!headers['x-frame-options'] && !hasFrameAncestors) {
      // Adjust severity based on whether they have login forms or payment flows
      let severity = 'low';
      let contextNote = '';

      if (siteContext.hasLoginForm || siteContext.hasEcommerce) {
        severity = 'medium';
        contextNote = ' We detected login forms or payment flows on your site, which makes clickjacking a real risk.';
      } else if (siteContext.isStatic) {
        contextNote = ' Your site appears to be static with no login forms, so this is low priority. Clickjacking mainly matters when there are buttons worth tricking users into clicking.';
      }

      const xfoMessages = [
        {
          description: 'Missing X-Frame-Options header. Your site can be loaded in an iframe on any other site.' + contextNote + ' Attackers use this for "clickjacking" - they load your site invisibly and put fake buttons on top of your real buttons. When users think they\'re clicking "Close Ad," they\'re actually clicking "Transfer All Money" on your hidden page underneath. It\'s like putting a clear plastic sheet with fake buttons over your ATM screen.',
          recommendation: 'Add X-Frame-Options: DENY (blocks all iframing) or X-Frame-Options: SAMEORIGIN (allows iframing only by your own site). Or use the modern CSP approach: Content-Security-Policy: frame-ancestors \'none\'. If you built with Lovable/v0, copy this and ask your AI tool to add it.'
        },
        {
          description: 'No X-Frame-Options header detected. Anyone can embed your site in an iframe.' + contextNote + ' This enables clickjacking attacks where hackers load your site invisibly in the background and trick users into clicking your login button or "Delete Account" button when they think they\'re clicking something harmless. It\'s like those prank shows where someone puts an invisible barrier in a doorway - except instead of walking into plastic wrap, users are clicking buttons they can\'t see.',
          recommendation: 'Set X-Frame-Options: DENY if you never need your site in an iframe, or SAMEORIGIN if you only need to iframe your own pages. This blocks malicious sites from embedding yours. Ask ChatGPT/Claude: "How do I add X-Frame-Options: DENY to my [hosting platform] site?"'
        }
      ];

      const randomMsg = xfoMessages[Math.floor(Math.random() * xfoMessages.length)];

      vulnerabilities.push({
        severity: severity,
        title: 'Missing X-Frame-Options',
        description: randomMsg.description,
        recommendation: randomMsg.recommendation
      });
    }

    // Check for X-Content-Type-Options
    if (!headers['x-content-type-options']) {
      vulnerabilities.push({
        severity: 'low',
        title: 'Missing X-Content-Type-Options',
        description: 'Browsers might incorrectly guess file types, potentially leading to XSS attacks. Think of it like this: you send someone a text file, but their computer decides "this looks like it could be a program" and runs it. Without this header, browsers might execute files that should just be displayed as text.',
        recommendation: 'Add the header: X-Content-Type-Options: nosniff. This is an easy one-liner. Copy "X-Content-Type-Options: nosniff" and ask your AI tool to add it to your response headers.'
      });
    }

    // Check for Content-Security-Policy
    if (!headers['content-security-policy']) {
      // Adjust severity and message based on site type
      let severity = 'medium';
      let contextNote = '';

      if (siteContext.isStatic) {
        severity = 'low';
        contextNote = ' Your site appears to be static (no forms or user input), so this is lower priority - but still good practice.';
      } else if (siteContext.hasUserInput || siteContext.hasForms) {
        severity = 'medium';
        contextNote = ' We detected forms or user input on your site, which makes this more important.';
      }

      // Vary the message slightly to avoid looking cookie-cutter
      const cspMessages = [
        {
          description: 'No Content-Security-Policy header found. Without CSP, attackers can inject malicious scripts into your pages (XSS attacks). This is one of the most common ways sites get compromised.' + contextNote + ' Think of it like this: you built a house but didn\'t put locks on the windows. Sure, you locked the front door, but anyone can climb through a window and rearrange your furniture - or worse, steal everything.',
          recommendation: 'Add a Content-Security-Policy header that whitelists trusted sources for scripts, styles, and other resources. Start strict (e.g., default-src \'self\') and expand as needed. If you\'re using Lovable, v0, or similar tools, ask your AI to add this header to your deployment config.'
        },
        {
          description: 'Missing Content-Security-Policy header. CSP is your defense against cross-site scripting (XSS) attacks - where hackers inject malicious code into your site. Without it, you\'re wide open.' + contextNote + ' It\'s like leaving your car unlocked with the keys in the ignition and a sign that says "free car" - you\'re just making it easy for them.',
          recommendation: 'Implement a CSP header to control which scripts can run on your site. Even a basic policy like "default-src \'self\'; script-src \'self\' https://cdn.example.com" is better than nothing. Copy this exact recommendation and paste it into ChatGPT/Claude/Cursor and they\'ll help you add it.'
        },
        {
          description: 'No CSP (Content Security Policy) detected. This means if an attacker finds any way to inject code into your page - even through a comment field - they can run whatever JavaScript they want.' + contextNote + ' It\'s kind of like giving them your entire keyring and daring them to guess which key opens your front door. Eventually they\'ll find the right one.',
          recommendation: 'Add Content-Security-Policy: default-src \'self\' as a starting point. This blocks all external resources until you explicitly allow them. Yes, it might break things initially, but that\'s the point - you need to know what\'s loading. Ask your AI tool to implement this and fix any breakages.'
        }
      ];

      const randomMsg = cspMessages[Math.floor(Math.random() * cspMessages.length)];

      vulnerabilities.push({
        severity: severity,
        title: 'Missing Content Security Policy',
        description: randomMsg.description,
        recommendation: randomMsg.recommendation
      });
    } else {
      // CSP is present - acknowledge it and check if it's too permissive
      const cspValue = headers['content-security-policy'];

      // Check for unsafe CSP directives
      const hasUnsafeInline = cspValue.includes("'unsafe-inline'");
      const hasUnsafeEval = cspValue.includes("'unsafe-eval'");
      const hasWildcard = cspValue.includes('*') && !cspValue.includes("'*'"); // wildcard sources (excluding 'unsafe-*')

      if (hasUnsafeInline || hasUnsafeEval || hasWildcard) {
        let issues = [];
        if (hasUnsafeInline) issues.push("'unsafe-inline' (allows any inline scripts)");
        if (hasUnsafeEval) issues.push("'unsafe-eval' (allows eval() and similar dangerous functions)");
        if (hasWildcard) issues.push("wildcard (*) sources (allows loading from anywhere)");

        // A loose CSP is a weakened safety net, not an open door. Rank it by whether
        // the site even has a way for attackers to inject code (same logic as a missing CSP).
        const weakCspSeverity = siteContext.isStatic ? 'low' : 'medium';
        const weakCspNote = siteContext.isStatic
          ? ' Your site looks static (no forms or user input), so there is little for an attacker to inject into - low priority.'
          : ' We saw forms or user input on your site, so this is worth tightening when you have time.';

        vulnerabilities.push({
          severity: weakCspSeverity,
          title: 'Weak Content Security Policy',
          description: `You have a CSP header, but it's on the loose side. Your policy includes: ${issues.join(', ')}. A CSP is a safety net, not a lock on the door: it only matters if an attacker finds some other way to slip code into your pages, and a loose one gives that code more room to run.${weakCspNote}`,
          recommendation: `This is common, and many sites need these settings for their framework or analytics, so tighten it only if it won't break anything. If you want to: replace 'unsafe-inline' with nonces or hashes, drop 'unsafe-eval', and replace wildcards with specific trusted domains. Ask your AI tool: "Can my CSP be stricter without breaking my site?"`
        });
      }
    }

    // Check for Server header exposure
    // Skip if it's a platform header that can't be removed (Netlify, Vercel, Cloudflare, etc.)
    const serverHeader = headers['server'];
    const unavoidablePlatforms = ['netlify', 'vercel', 'cloudflare'];
    const isPlatformHeader = serverHeader && unavoidablePlatforms.some(platform =>
      serverHeader.toLowerCase().includes(platform)
    );

    if (serverHeader && !isPlatformHeader) {
      // Show the actual server header value to prove we scanned
      vulnerabilities.push({
        severity: 'low',
        title: 'Server Information Exposure',
        description: `Your site is broadcasting its server technology: "${serverHeader}". This tells attackers exactly what software you're running, making it easier to find known vulnerabilities. It's like putting a "Protected by ADT Security" sign on your door - except you're telling burglars which lock-picking tutorial to watch.`,
        recommendation: `Remove or obscure the Server header. Most web servers let you disable this. For example: nginx can use "server_tokens off;" Apache can use "ServerTokens Prod". Or replace it with something generic like "Server: webserver"`
      });
    }

    // Check for permissive CORS
    const corsHeader = headers['access-control-allow-origin'];
    if (corsHeader === '*') {
      // "*" is normal for public static content (many hosts add it). It only matters
      // when there is an API or logged-in data behind it.
      vulnerabilities.push({
        severity: siteContext.isStatic ? 'low' : 'medium',
        title: 'Permissive CORS Policy',
        description: `Your site allows requests from ANY domain (Access-Control-Allow-Origin: *). For a public page that's often fine. It becomes a problem if you have API endpoints or logged-in data, because any website could then make requests to your backend on your users' behalf.${siteContext.isStatic ? ' Your site looks static, so this is low priority.' : ' We saw forms or a JavaScript app, so check what your API allows.'} This is common in AI-generated code that copies CORS examples without understanding them.`,
        recommendation: `Change your CORS policy to only allow specific trusted domains. Instead of "*", use your actual domain like "https://yoursite.com". If you're using Netlify/Vercel, check your API route configuration. Ask your AI tool: "My CORS is set to * which is insecure, change it to only allow my domain."`
      });
    }

  } catch (error) {
    // If the site timed out, report it as a performance/availability issue
    if (error.message === 'TIMEOUT') {
      const why = explainSlowSite(url, error.phase);
      vulnerabilities.push({
        severity: 'info',
        title: 'Site Took Too Long to Load',
        description: why.description,
        recommendation: why.recommendation
      });
    } else {
      vulnerabilities.push({
        severity: 'info',
        title: 'Could Not Connect',
        description: `Unable to connect to ${url}: ${error.message}`,
        recommendation: 'Make sure the URL is correct and publicly accessible.'
      });
    }
  }

  return vulnerabilities;
}

/**
 * Check for AI-builder specific risks
 * Runs all checks in parallel for efficiency
 */
async function checkAIBuilderRisks(url) {
  const vulnerabilities = [];

  // Check for exposed .map files (source maps reveal original code)
  const mapFiles = ['/main.js.map', '/bundle.js.map', '/app.js.map', '/index.js.map'];

  // Check for hardcoded API keys in common JS files
  const jsFiles = ['/main.js', '/app.js', '/bundle.js', '/index.js', '/script.js'];

  // Run all file checks in parallel for speed
  const allFileChecks = [
    ...mapFiles.map(file => makeRequest(url, file).catch(() => null)),
    ...jsFiles.map(file => makeRequest(url, file).catch(() => null))
  ];

  const results = await Promise.all(allFileChecks);

  // Check .map file results (first 4 results)
  for (let i = 0; i < mapFiles.length; i++) {
    const response = results[i];
    if (response && response.statusCode === 200 && response.body && response.body.includes('"sources"')) {
      vulnerabilities.push({
        severity: 'low',
        title: 'Exposed Source Map Files',
        description: `Your JavaScript source maps are publicly accessible (${mapFiles[i]}). These files reveal your original source code, including comments, variable names, and potentially API endpoints or logic you wanted to keep private. Most AI code generators include these by default for debugging, but they shouldn't be in production.`,
        recommendation: `Remove .map files from production builds. If you're using Vite, set "sourcemap: false" in production. For webpack, remove "devtool" in prod config. For Netlify/Vercel, add a build script that deletes *.map files. Ask your AI tool: "Remove source maps from my production build."`
      });
      break; // Only flag once if we find any
    }
  }

  // Check JS file results for API keys (next 5 results)
  const apiKeyPatterns = [
    /['\"]?api[_-]?key['\"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{20,})['"]/i,
    /['\"]?apikey['\"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{20,})['"]/i,
    /['\"]?secret['\"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{20,})['"]/i,
    /sk-[A-Za-z0-9]{20,}/,  // OpenAI keys
    /AIza[A-Za-z0-9_-]{35}/,  // Google API keys
    /AKIA[A-Z0-9]{16}/,  // AWS keys
  ];

  for (let i = 0; i < jsFiles.length; i++) {
    const response = results[mapFiles.length + i];
    if (response && response.statusCode === 200 && response.body) {
      const body = response.body;

      // Tier by how sure we are the key is secret:
      //  - OpenAI / AWS keys are never meant to be public -> critical
      //  - generic "api_key"/"secret" assignments might be public IDs -> high
      //  - Google keys (AIza...) are often public by design (Maps, Firebase) -> medium
      const isDefinitelySecret = [apiKeyPatterns[3], apiKeyPatterns[5]].some(re => re.test(body));
      const isGenericSecret = [apiKeyPatterns[0], apiKeyPatterns[1], apiKeyPatterns[2]].some(re => re.test(body));
      const isGoogleKey = apiKeyPatterns[4].test(body);
      const foundKey = isDefinitelySecret || isGenericSecret || isGoogleKey;

      if (foundKey && !isDefinitelySecret && !isGenericSecret) {
        vulnerabilities.push({
          severity: 'medium',
          title: 'Google API Key in JavaScript',
          description: `We found a Google API key in your JavaScript (${jsFiles[i]}). Some Google keys (Maps, Firebase) are meant to be public, so this may be fine. It's only a problem if the key is unrestricted, because then anyone can use it and run up your bill.`,
          recommendation: `In the Google Cloud console, open the key and restrict it to your website's domain and only the APIs you use. If it is a Firebase web key, that is normal, but make sure your Firebase security rules are locked down. Ask your AI tool: "Is this Google API key safe to be public, and how do I restrict it?"`
        });
        break;
      }

      if (foundKey) {
        vulnerabilities.push({
          severity: isDefinitelySecret ? 'critical' : 'high',
          title: 'Hardcoded API Keys in JavaScript',
          description: `We found what looks like ${isDefinitelySecret ? 'a secret API key' : 'an API key or secret'} in your JavaScript files (${jsFiles[i]}). This is common in AI-generated code because ChatGPT/Claude don't know you're deploying to production. Anyone can view your JavaScript, copy the key, and rack up charges on your API accounts or reach your backend.${isDefinitelySecret ? '' : ' We can\'t be sure it is secret (some keys are meant to be public), so check what it unlocks.'}`,
          recommendation: `${isDefinitelySecret ? 'URGENT: Rotate that key now, since anyone can already see it. ' : 'If it is a private key, rotate it. '}Move all API keys to environment variables on the server-side. Never put API keys in client-side JavaScript. Use a backend API route that holds the keys securely. Ask your AI tool: "My API keys are exposed in client JavaScript, move them to server-side environment variables."`
        });
        break; // Only flag once
      }
    }
  }

  return vulnerabilities;
}

/**
 * Detect if the site uses catch-all routing (returns 200 for non-existent paths)
 * This prevents false positives in file exposure checks
 */
async function detectCatchAllRouting(url) {
  try {
    // Test with a random path that should never exist
    const randomPath = '/nonexistent-random-path-' + Math.random().toString(36).substring(7);
    const response = await makeRequest(url, randomPath);

    // If the site returns 200 for a non-existent path, it's using catch-all routing
    return response.statusCode === 200;
  } catch (error) {
    // If request fails, assume no catch-all routing
    return false;
  }
}

/**
 * Check if response body contains HTML tags
 * Used to distinguish actual file content from catch-all HTML pages
 */
function containsHtmlTags(body) {
  if (!body) return false;

  // Check for common HTML tags that indicate this is an HTML page, not a raw file
  const htmlPatterns = [
    /<html/i,
    /<head/i,
    /<body/i,
    /<div/i,
    /<script/i,
    /<!DOCTYPE/i,
    /<meta/i
  ];

  return htmlPatterns.some(pattern => pattern.test(body));
}

/**
 * Validate if a file response contains legitimate file content (not a catch-all HTML page)
 * Returns true only if we can confirm the file is genuinely exposed
 * When in doubt, returns false to avoid false positives
 */
function isLegitimateFileExposure(filePath, response) {
  const { statusCode, headers, body } = response;

  // Must be HTTP 200
  if (statusCode !== 200) {
    return false;
  }

  // Must have meaningful content
  if (!body || body.length < 20) {
    return false;
  }

  // Get content type from headers
  const contentType = headers['content-type'] || '';

  // If Content-Type is NOT text/html, it's likely a real file
  // (e.g., application/octet-stream, text/plain, application/json, etc.)
  const isHtmlContentType = contentType.toLowerCase().includes('text/html');

  // Check if body contains HTML tags (indicates catch-all HTML page)
  const hasHtmlTags = containsHtmlTags(body);

  // File-specific validation rules
  // When in doubt, we skip flagging to avoid false positives

  if (filePath === '/phpinfo.php') {
    // phpinfo.php: only flag if body contains "PHP Version" string
    // This is a distinctive marker that appears in actual phpinfo() output
    return body.includes('PHP Version');
  }

  if (filePath === '/.env') {
    // .env files: should contain key=value pairs and NO HTML tags
    // Check for equals signs (environment variable syntax) and absence of HTML
    const hasKeyValuePairs = body.includes('=');
    return hasKeyValuePairs && !hasHtmlTags;
  }

  if (filePath === '/.git/config') {
    // .git/config: should contain git config syntax like [core] or [remote]
    // No HTML tags should be present
    const hasGitConfigSyntax = /\[(core|remote|branch|user)\]/i.test(body);
    return hasGitConfigSyntax && !hasHtmlTags;
  }

  if (filePath === '/.aws/credentials') {
    // .aws/credentials: should contain [default] or [profile] sections
    // aws_access_key_id and aws_secret_access_key entries
    const hasAwsCredentialsSyntax = body.includes('aws_access_key_id') ||
                                    body.includes('aws_secret_access_key') ||
                                    /\[default\]|\[profile\s/i.test(body);
    return hasAwsCredentialsSyntax && !hasHtmlTags;
  }

  if (filePath.endsWith('.json')) {
    // JSON files (config.json, credentials.json, secrets.json, package.json, etc.)
    // Must be valid-looking JSON and not HTML
    // Check for JSON structure markers: curly braces, quotes, colons
    const looksLikeJson = body.trim().startsWith('{') &&
                         body.trim().endsWith('}') &&
                         body.includes(':') &&
                         !hasHtmlTags;
    return looksLikeJson;
  }

  if (filePath.endsWith('.yml') || filePath.endsWith('.yaml')) {
    // YAML files (config.yml, database.yml, etc.)
    // Should contain key: value pairs and no HTML
    // YAML uses colons and indentation, no angle brackets
    const looksLikeYaml = body.includes(':') && !hasHtmlTags;
    return looksLikeYaml;
  }

  if (filePath === '/.npmrc' || filePath === '/.htpasswd') {
    // Configuration files with key=value or key:value format
    // No HTML tags
    const hasConfigSyntax = (body.includes('=') || body.includes(':')) && !hasHtmlTags;
    return hasConfigSyntax;
  }

  if (filePath === '/web.config') {
    // web.config: should contain XML configuration, not HTML page
    // Look for <?xml or <configuration> tags specific to web.config
    const hasWebConfigSyntax = body.includes('<?xml') ||
                               body.includes('<configuration>') ||
                               body.includes('<system.web>');
    return hasWebConfigSyntax && !body.includes('<html');
  }

  if (filePath.endsWith('.sql')) {
    // SQL dump files (backup.sql, dump.sql)
    // Should contain SQL syntax like CREATE, INSERT, SELECT, etc.
    // No HTML tags
    const hasSqlSyntax = /\b(CREATE|INSERT|SELECT|DROP|ALTER|TABLE|DATABASE)\b/i.test(body);
    return hasSqlSyntax && !hasHtmlTags;
  }

  if (filePath === '/.ssh/id_rsa' || filePath.endsWith('id_rsa')) {
    // SSH private key files
    // Should contain "BEGIN RSA PRIVATE KEY" or similar header
    const hasPrivateKeyHeader = body.includes('BEGIN') &&
                               body.includes('PRIVATE KEY');
    return hasPrivateKeyHeader && !hasHtmlTags;
  }

  // Default rule for all other files:
  // Only flag if Content-Type is NOT text/html AND body doesn't contain HTML tags
  // This ensures we only flag files that are genuinely exposed, not catch-all HTML responses
  if (!isHtmlContentType && !hasHtmlTags) {
    return true;
  }

  // When in doubt, don't flag it (avoid false positives)
  return false;
}

/**
 * Check for exposed sensitive files
 * Uses strict validation to avoid false positives from catch-all routing
 */
async function checkExposedFiles(url) {
  const vulnerabilities = [];

  // First, detect if the site uses catch-all routing
  const hasCatchAllRouting = await detectCatchAllRouting(url);

  if (hasCatchAllRouting) {
    // Site uses catch-all routing - skip file exposure checks to avoid false positives
    vulnerabilities.push({
      severity: 'info',
      title: 'File Exposure Checks Skipped',
      description: 'This site uses catch-all routing — file exposure checks skipped to avoid false positives.',
      recommendation: 'Your site returns HTTP 200 for all paths. File exposure checks cannot be performed reliably on sites with this routing pattern.'
    });
    return vulnerabilities;
  }

  const foundFiles = [];

  for (const file of EXPOSED_FILES) {
    try {
      const response = await makeRequest(url, file);

      // Use strict validation to determine if file is genuinely exposed
      // Only flag files we can confirm are real, not catch-all HTML responses
      if (isLegitimateFileExposure(file, response)) {
        foundFiles.push(file);
      }
    } catch (error) {
      // Expected - file not found or connection error
      // Don't flag as error, just skip
    }
  }

  if (foundFiles.length > 0) {
    vulnerabilities.push({
      severity: 'critical',
      title: 'Exposed Sensitive Files',
      description: `We found ${foundFiles.length} sensitive file(s) that are publicly accessible: ${foundFiles.join(', ')}`,
      recommendation: 'These files should NEVER be publicly accessible. Remove them or block access via your web server config.'
    });
  }

  return vulnerabilities;
}

/**
 * Future-proof (quantum-ready) check (informational only, never scored).
 * Asks Cloudflare Radar whether the host negotiates post-quantum TLS.
 * Fails soft: any problem returns null and the scan carries on.
 */
async function checkQuantumReady(url) {
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!token) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);

  try {
    const hostname = new URL(url).hostname;
    const response = await fetch(
      'https://api.cloudflare.com/client/v4/radar/post_quantum/tls/support?host=' + encodeURIComponent(hostname),
      { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal }
    );
    if (response.status !== 200) return null;

    const data = await response.json();
    if (!data || data.success !== true || !data.result || typeof data.result.pq !== 'boolean') return null;

    const { pq, bugs } = data.result;
    const hasBugs = !!bugs && Object.values(bugs).some(v => v === true);

    if (hasBugs) {
      return {
        status: 'bugs',
        severity: 'info',
        title: 'Your site trips over the newer lock.',
        description: 'Some visitors\' browsers may fail to connect.',
        recommendation: 'Ask your host or AI tool to check your TLS settings.'
      };
    }
    if (pq) {
      return {
        status: 'pass',
        severity: 'info',
        title: 'Your site is future-proof.',
        description: 'It already uses the newer lock, built to hold up against quantum computers. Even if someone records your visitors\' traffic today, it\'s designed to stay protected later.'
      };
    }
    return {
      status: 'fail',
      severity: 'info',
      title: 'Your site isn\'t future-proof yet.',
      description: 'Today you\'re fine. But someone could record your visitors\' traffic now and try to unlock it years from now with a quantum computer, like mailing a postcard in a code that will one day be easy to crack.',
      recommendation: 'Most hosts turn this on for you. Ask your AI tool: \'Is my hosting platform using post-quantum TLS (X25519MLKEM768)? How do I enable it?\' If you\'re behind Cloudflare, it\'s usually already on.'
    };
  } catch (error) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs the quantum check only when the user switched it on.
 * When off, no request is made to Cloudflare.
 */
async function maybeCheckQuantumReady(url, enabled) {
  if (enabled !== true) return null;
  return checkQuantumReady(url);
}

/**
 * Findings that are extra safety nets (defense in depth), not open doors.
 * The UI uses this so hardening tips don't read like active threats.
 */
const INCOMPLETE_TITLES = new Set(['Site Took Too Long to Load', 'Could Not Connect']);

const HARDENING_TITLES = new Set([
  'Missing HSTS Header',
  'HSTS Max-Age Too Short',
  'Missing X-Frame-Options',
  'Missing X-Content-Type-Options',
  'Missing Content Security Policy',
  'Weak Content Security Policy',
  'Server Information Exposure'
]);

function tagCategories(vulnerabilities) {
  vulnerabilities.forEach(v => {
    v.category = HARDENING_TITLES.has(v.title) ? 'hardening'
      : INCOMPLETE_TITLES.has(v.title) ? 'incomplete'
      : 'exposure';
  });
  return vulnerabilities;
}

/**
 * Main security scan function
 */
async function scanUrl(url, options = {}) {
  console.log(`Scanning: ${url}`);

  const scanStartTime = Date.now();

  const results = {
    url: url,
    scannedAt: new Date().toISOString(),
    vulnerabilities: []
  };

  // Run header checks first
  const headerVulns = await checkSecurityHeaders(url);

  // If site timed out on homepage, stop here - don't waste time on other checks
  const hasTimeout = headerVulns.some(v => v.title === 'Site Took Too Long to Load');

  if (hasTimeout) {
    // Site is too slow - just return the timeout error and skip everything else
    results.vulnerabilities = headerVulns;
  } else {
    // Site is responsive - continue with other checks
    const [fileVulns, aiBuilderVulns, quantum] = await Promise.all([
      checkExposedFiles(url),
      checkAIBuilderRisks(url),
      maybeCheckQuantumReady(url, options.quantum)
    ]);
    results.vulnerabilities = [...headerVulns, ...fileVulns, ...aiBuilderVulns];
    if (quantum) results.quantum = quantum;
  }

  tagCategories(results.vulnerabilities);

  // Calculate summary
  const critical = results.vulnerabilities.filter(v => v.severity === 'critical').length;
  const high = results.vulnerabilities.filter(v => v.severity === 'high').length;
  const medium = results.vulnerabilities.filter(v => v.severity === 'medium').length;
  const low = results.vulnerabilities.filter(v => v.severity === 'low').length;

  const scanDuration = Date.now() - scanStartTime;

  results.summary = {
    total: results.vulnerabilities.length,
    critical,
    high,
    medium,
    low
  };

  // Add scan metadata to prove we actually scanned this specific site
  results.scanMetadata = {
    duration: scanDuration,
    timestamp: Date.now()
  };

  return results;
}

// Exported for tests
exports.checkQuantumReady = checkQuantumReady;
exports.maybeCheckQuantumReady = maybeCheckQuantumReady;
exports.tagCategories = tagCategories;
exports.analyzeSiteContext = analyzeSiteContext;
exports.explainSlowSite = explainSlowSite;
exports.makeRequest = makeRequest;

/**
 * Netlify Function Handler
 */
exports.handler = async (event, context) => {
  const startTime = Date.now();

  // Only allow POST requests
  if (event.httpMethod !== 'POST') {
    console.log('[ANALYTICS] Method not allowed:', event.httpMethod);
    return {
      statusCode: 405,
      headers: SECURITY_HEADERS,
      body: JSON.stringify({ error: 'Method not allowed' })
    };
  }

  try {
    // Get client IP for rate limiting
    const clientIP = event.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
                     event.headers['client-ip'] ||
                     'unknown';

    // Check rate limit
    const { limited, retryAfter } = checkRateLimit(clientIP);
    if (limited) {
      const minutes = Math.ceil(retryAfter / 60);
      console.log('[ANALYTICS] Rate limit hit:', {
        ip: clientIP,
        retryAfter: minutes + ' minutes'
      });
      return {
        statusCode: 429,
        headers: {
          ...SECURITY_HEADERS,
          'Retry-After': retryAfter.toString()
        },
        body: JSON.stringify({
          error: `Slow down there. You've used your ${RATE_LIMIT.maxRequests} free scans. Come back in ${minutes} minute${minutes === 1 ? '' : 's'}.`,
          retryAfter: retryAfter
        })
      };
    }

    // Parse request body
    const body = JSON.parse(event.body);
    const { url, type, quantum } = body;

    if (!url) {
      console.log('[ANALYTICS] Missing URL in request');
      return {
        statusCode: 400,
        headers: SECURITY_HEADERS,
        body: JSON.stringify({ error: 'URL is required' })
      };
    }

    // Validate URL format and check for SSRF
    let validatedUrl;
    try {
      validatedUrl = await validateUrl(url);
    } catch (error) {
      console.log('[ANALYTICS] Invalid URL:', {
        url: url,
        error: error.message
      });
      return {
        statusCode: 400,
        headers: SECURITY_HEADERS,
        body: JSON.stringify({ error: error.message })
      };
    }

    console.log('[ANALYTICS] Scan started:', {
      url: validatedUrl,
      type: type,
      ip: clientIP
    });

    // Run the scan
    const results = await scanUrl(validatedUrl, { quantum: quantum === true });

    const duration = Date.now() - startTime;
    console.log('[ANALYTICS] Scan completed:', {
      url: validatedUrl,
      duration: duration + 'ms',
      vulnerabilities: {
        total: results.summary.total,
        critical: results.summary.critical,
        high: results.summary.high,
        medium: results.summary.medium,
        low: results.summary.low
      }
    });

    return {
      statusCode: 200,
      headers: SECURITY_HEADERS,
      body: JSON.stringify(results)
    };

  } catch (error) {
    console.error('[ANALYTICS] Scan error:', {
      error: error.message,
      stack: error.stack
    });
    return {
      statusCode: 500,
      headers: SECURITY_HEADERS,
      body: JSON.stringify({ error: 'Scan failed: ' + error.message })
    };
  }
};
