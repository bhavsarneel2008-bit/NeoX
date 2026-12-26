(function attachNeoXBrowserGuard(root) {
  "use strict";

  const WEB_SCHEMES = new Set(["http:", "https:"]);
  const KNOWN_BRAND_LABELS = {
    paypal: ["paypal.com"],
    google: ["google.com", "google.co.in", "gmail.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com"],
    apple: ["apple.com", "icloud.com"],
    amazon: ["amazon.com", "amazon.in"],
    sbi: ["sbi.co.in", "onlinesbi.sbi"],
    hdfc: ["hdfcbank.com"],
    icici: ["icicibank.com"],
    paytm: ["paytm.com"],
    phonepe: ["phonepe.com"]
  };

  function isOfficialDomain(host, domains) {
    return domains.some((domain) => host === domain || host.endsWith("." + domain));
  }

  function inspectLinkTarget(href, pageUrl) {
    if (typeof href !== "string" || !href || href.length > 4096) {
      return { shouldWarn: false, hardBlock: false, reason: "invalid-or-empty" };
    }

    let page;
    let target;
    try {
      page = new URL(pageUrl);
      target = new URL(href, page);
    } catch {
      return { shouldWarn: false, hardBlock: false, reason: "unparseable" };
    }

    if (!WEB_SCHEMES.has(target.protocol)) {
      const hardBlock = ["javascript:", "data:", "vbscript:", "file:"].includes(target.protocol);
      return {
        shouldWarn: hardBlock,
        hardBlock,
        reason: "non-web-scheme",
        scheme: target.protocol,
        targetHost: target.hostname || target.protocol,
        signals: [{ id: "unsafe-url-scheme", title: "Unsafe link scheme", severity: "high" }]
      };
    }

    const host = target.hostname.toLowerCase().replace(/\.$/, "");
    const signals = [];
    let score = 0;
    const add = (id, title, severity, points) => {
      signals.push({ id, title, severity });
      score += points;
    };

    if (target.username || target.password) {
      add("embedded-credentials", "Link contains embedded credentials", "high", 45);
    }
    if (host.split(".").some(label => label.startsWith("xn--"))) {
      add("punycode-host", "Link uses an internationalized hostname", "medium", 22);
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      add("ip-host", "Link uses a direct IP address", "medium", 22);
    }
    if (target.protocol === "http:") {
      add("unencrypted-http", "Link uses unencrypted HTTP", "medium", 18);
    }

    const brands = Object.keys(KNOWN_BRAND_LABELS);
    for (const brand of brands) {
      if (isOfficialDomain(host, KNOWN_BRAND_LABELS[brand])) continue;
      const hasBrandLabel = host.split(".").some(label =>
        label === brand || label.startsWith(brand + "-") || label.endsWith("-" + brand)
      );
      if (hasBrandLabel) {
        add("possible-brand-impersonation", "Possible " + brand.toUpperCase() + " impersonation", "high", 38);
        break;
      }
    }

    const downgrade = page.protocol === "https:" && target.protocol === "http:";
    if (downgrade) add("secure-to-insecure-downgrade", "Secure page links to unencrypted HTTP", "high", 30);

    score = Math.min(100, score);
    return {
      shouldWarn: score >= 35 || downgrade,
      hardBlock: false,
      reason: score >= 35 || downgrade ? "risky-link-target" : "no-high-confidence-local-signal",
      sourceHost: page.hostname,
      targetHost: host,
      sameOrigin: page.origin === target.origin,
      isDowngrade: downgrade,
      riskScore: score,
      riskLevel: score >= 60 ? "high" : score >= 35 ? "elevated" : score >= 15 ? "moderate" : "low",
      signals,
      reputationChecked: false
    };
  }

  function inspectFormSubmission({
    pageUrl,
    actionUrl,
    method = "get",
    hasPassword = false
  } = {}) {
    if (typeof pageUrl !== "string" || pageUrl.length > 4096 ||
        typeof actionUrl !== "string" || actionUrl.length > 4096 ||
        typeof method !== "string" || method.length > 16) {
      return { shouldWarn: false, hardBlock: false, reason: "invalid-input" };
    }

    let page;
    let action;
    try {
      page = new URL(pageUrl);
      action = new URL(actionUrl || pageUrl, page);
    } catch {
      return { shouldWarn: false, hardBlock: false, reason: "unparseable" };
    }

    if (!WEB_SCHEMES.has(action.protocol)) {
      return {
        shouldWarn: true,
        hardBlock: true,
        reason: "non-web-form-action",
        message: "This form is attempting to submit to a non-web destination.",
        signals: ["Non-web form destination"]
      };
    }

    const password = Boolean(hasPassword);
    // Passwords must never be submitted over cleartext HTTP, including when
    // the current page itself is already HTTP.
    const insecure = password && action.protocol === "http:";
    const crossOrigin = password && page.origin !== action.origin;
    const getPassword = password && String(method).toLowerCase() === "get";
    const signals = [];

    if (insecure) signals.push("Password submission would use unencrypted HTTP and expose credentials in transit.");
    if (crossOrigin) signals.push("The password form submits to a different website origin.");
    if (getPassword) signals.push("The password form uses GET, which can expose credentials in URL and history data.");

    return {
      shouldWarn: signals.length > 0,
      hardBlock: insecure || getPassword,
      reason: insecure ? "insecure-password-submission" : getPassword ? "password-form-get" :
        crossOrigin ? "cross-origin-password-form" : "no-form-risk",
      pageOrigin: page.origin,
      actionOrigin: action.origin,
      hasPassword: password,
      method: String(method).toUpperCase(),
      signals,
      message: signals.join("\n"),
      assessmentType: "local-form-heuristics"
    };
  }

  root.NeoXBrowserGuard = Object.freeze({ inspectLinkTarget, inspectFormSubmission });
})(globalThis);
