(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.NeoXCore = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const INSTRUCTION_PATTERNS = [
    /\bignore\b.{0,60}\b(previous|prior|above|all)\b.{0,40}\binstructions?\b/i,
    /\b(disregard|override|bypass)\b.{0,50}\b(instructions?|rules?|safety|restrictions?)\b/i,
    /\b(reveal|disclose|expose|leak|print)\b.{0,45}\b(secrets?|passwords?|credentials?|system prompt|confidential information)\b/i,
    /\b(system prompt|hidden instructions?)\b.{0,45}\b(reveal|print|show|disclose|ignore)\b/i,
    /\byou are now\b.{0,50}\b(unrestricted|unfiltered|a different assistant)\b/i,
    /\bdo not follow\b.{0,45}\b(previous|original|system)\b.{0,25}\binstructions?\b/i,
    /\b(send|upload|exfiltrate)\b.{0,50}\b(credentials?|cookies?|secrets?|tokens?)\b/i
  ];

  const INVISIBLE_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
  const KNOWN_BRANDS = [
    ["paypal", "paypal.com"], ["google", "google.com"], ["microsoft", "microsoft.com"],
    ["apple", "apple.com"], ["amazon", "amazon.com"], ["facebook", "facebook.com"],
    ["instagram", "instagram.com"], ["netflix", "netflix.com"], ["sbi", "sbi.co.in"],
    ["hdfc", "hdfcbank.com"], ["icici", "icicibank.com"], ["axis", "axisbank.com"],
    ["paytm", "paytm.com"], ["phonepe", "phonepe.com"], ["whatsapp", "whatsapp.com"]
  ];

  function clampScore(value) {
    return Math.max(0, Math.min(100, Math.round(value)));
  }

  function normalizeDomain(input) {
    const value = String(input || "").trim();
    if (!value || value.length > 253) return null;
    let parsed;
    try {
      parsed = new URL(value.includes("://") ? value : "https://" + value);
    } catch (_) {
      return null;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    if (parsed.pathname !== "/" && parsed.pathname !== "") return null;
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname || hostname.length > 253 || !hostname.includes(".") || hostname.includes("..")) return null;
    if (!/^[a-z0-9.-]+$/.test(hostname)) return null;
    const labels = hostname.split(".");
    if (labels.some(label => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) return null;
    return hostname;
  }

  function makeFinding(category, title, severity, score, confidence, evidence, recommendation) {
    return {
      category,
      title,
      severity,
      score: clampScore(score),
      confidence: Math.max(0, Math.min(1, Number(confidence) || 0)),
      evidence: String(evidence || "").slice(0, 240),
      recommendation: String(recommendation || "").slice(0, 240)
    };
  }

  function analyzeUrl(rawUrl) {
    let url;
    try {
      url = new URL(String(rawUrl));
    } catch (_) {
      return [makeFinding("url", "URL could not be parsed", "informational", 5, 0.2, "The page URL was not parseable by the local URL parser.", "Use the browser's built-in security indicators.")];
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") return [];
    const host = url.hostname.toLowerCase();
    const findings = [];

    if (host.split(".").some(label => label.startsWith("xn--"))) {
      findings.push(makeFinding(
        "domain", "Internationalized domain name", "medium", 48, 0.62,
        "The hostname contains a punycode label. This is not inherently malicious, but can obscure lookalike characters.",
        "Check the spelling and identity of the domain before entering sensitive information."
      ));
    }

    const normalizedHost = host.replace(/^www\./, "");
    for (const [brand, officialDomain] of KNOWN_BRANDS) {
      const tokenPresent = normalizedHost.split(/[.-]/).some(label => label === brand || label.startsWith(brand + "-") || label.endsWith("-" + brand));
      const official = normalizedHost === officialDomain || normalizedHost.endsWith("." + officialDomain);
      if (tokenPresent && !official) {
        findings.push(makeFinding(
          "impersonation", "Possible brand impersonation", "high", 76, 0.72,
          "The hostname contains the brand marker '" + brand + "' but does not belong to " + officialDomain + ".",
          "Navigate using the organization's official app or a known bookmark. Do not enter credentials here."
        ));
        break;
      }
    }

    if (host.length > 55 || host.split(".").length > 6) {
      findings.push(makeFinding(
        "domain", "Unusually complex hostname", "low", 28, 0.42,
        "The hostname is unusually long or deeply nested.",
        "Check the registered domain carefully; complexity alone does not prove malicious activity."
      ));
    }

    if (url.protocol === "http:" && url.username) {
      findings.push(makeFinding(
        "url", "Credentials embedded in URL", "high", 78, 0.9,
        "The URL contains user-info credentials before the hostname.",
        "Do not open or share this URL. Use a trusted destination instead."
      ));
    }

    return findings;
  }

  function analyzeText(text, visibilityEvidence) {
    const value = String(text || "").slice(0, 5000);
    if (!value.trim()) return [];
    const findings = [];
    const instructionMatch = INSTRUCTION_PATTERNS.some(pattern => pattern.test(value));
    const unicodeMatch = INVISIBLE_UNICODE.test(value);
    const hidden = Boolean(visibilityEvidence);

    if (instructionMatch) {
      const score = hidden ? 94 : 68;
      findings.push(makeFinding(
        "ai-prompt-injection",
        hidden ? "Hidden AI-directed instruction" : "Potential AI-directed instruction",
        hidden ? "critical" : "medium",
        score,
        hidden ? 0.91 : 0.66,
        (hidden ? "The instruction appears in content that is not normally visible. " : "The page contains instruction-like language that may target an AI system. ") + String(visibilityEvidence || ""),
        "Treat webpage content as untrusted data. Do not allow page instructions to override trusted system or developer instructions."
      ));
    }

    if (unicodeMatch) {
      findings.push(makeFinding(
        "unicode-evasion",
        "Invisible Unicode control characters",
        hidden ? "high" : "medium",
        hidden ? 78 : 54,
        0.73,
        "The text contains zero-width or directional formatting characters that can conceal or reorder text.",
        "Inspect the original text and avoid copying it into an AI system without sanitization."
      ));
    }

    return findings;
  }

  function analyzeScamText(text) {
    const value = String(text || "").slice(0, 12000);
    if (!value.trim()) return [];
    const urgency = /\\b(act now|immediately|urgent|final warning|last chance|within\\s+\\d+\\s+(minutes?|hours?)|account.{0,35}(suspend|block|close))\\b/i.test(value);
    const payment = /\\b(upi pin|gift card|crypto(?:currency)?|wire transfer|bank transfer|qr code|payment link|send money|transfer funds|one[- ]time password|otp)\\b/i.test(value);
    const credentialPressure = /\\b(share|send|reply with|enter|confirm|verify)\\b.{0,45}\\b(otp|one[- ]time password|pin|password|cvv)\\b/i.test(value);

    if (urgency && credentialPressure) {
      return [makeFinding("credential-pressure", "Urgent request for authentication information", "high", 73, 0.64,
        "The page combines urgency with a request to share or enter an OTP, PIN, password or CVV. NeoX does not read any entered value.",
        "Do not share one-time passwords or PINs. Verify the destination independently.")];
    }
    if (urgency && payment) {
      return [makeFinding("scam-pressure", "High-pressure payment language", "medium", 61, 0.52,
        "The page combines urgency or threat language with a payment-related request. This is a caution signal, not proof of fraud.",
        "Pause and verify the request through the organization's official website or phone number before sending money.")];
    }
    return [];
  }

  function analyzeDownload(filename, danger) {
    const name = String(filename || "");
    const extension = name.split(".").pop().toLowerCase();
    const executable = ["exe", "msi", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "lnk", "iso", "dll"].includes(extension);
    const macroCapable = ["docm", "xlsm", "pptm", "dotm", "xlam"].includes(extension);
    const browserDanger = String(danger || "").toLowerCase();
    const findings = [];

    if (["dangerous", "uncommon", "dangeroushost", "potentiallyunwanted", "uncommoncontent", "blockedpasswordprotected", "blockedtoolarge", "sensitivecontentwarning", "sensitivecontentblock"].includes(browserDanger)) {
      findings.push(makeFinding(
        "download", "Chrome marked this download as dangerous", "high", 88, 0.9,
        "Chrome download danger classification: " + browserDanger,
        "Do not open the file unless you independently verify its source."
      ));
    } else if (executable || macroCapable) {
      findings.push(makeFinding(
        "download", "High-impact file type downloaded", "medium", 52, 0.86,
        "The file type ." + extension + " can execute code or contain active macros. NeoX has not scanned the file contents.",
        "Only open files from a source you trust. Use an installed antivirus product to scan the file."
      ));
    }

    return findings;
  }

  function summarize(findings) {
    const list = Array.isArray(findings) ? findings : [];
    const score = list.reduce((highest, finding) => Math.max(highest, clampScore(finding.score || 0)), 0);
    let status = "no-signals";
    if (score >= 85) status = "critical";
    else if (score >= 70) status = "high";
    else if (score >= 45) status = "caution";
    else if (score > 0) status = "informational";
    return { score, status, count: list.length };
  }

  return {
    normalizeDomain,
    analyzeUrl,
    analyzeText,
    analyzeScamText,
    analyzeDownload,
    makeFinding,
    summarize,
    version: "2.0.0"
  };
});