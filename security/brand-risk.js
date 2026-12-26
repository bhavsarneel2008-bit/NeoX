(function attachNeoXBrandRisk(root) {
  "use strict";

  const BRANDS = [
    { name: "PayPal", labels: ["paypal"], domains: ["paypal.com"] },
    { name: "Google", labels: ["google", "gmail"], domains: ["google.com", "google.co.in", "gmail.com"] },
    { name: "Microsoft", labels: ["microsoft", "outlook", "office365"], domains: ["microsoft.com", "live.com", "outlook.com", "office.com"] },
    { name: "Apple", labels: ["apple", "icloud"], domains: ["apple.com", "icloud.com"] },
    { name: "Amazon", labels: ["amazon"], domains: ["amazon.com", "amazon.in", "amazonaws.com"] },
    { name: "State Bank of India", labels: ["sbi", "onlinesbi"], domains: ["sbi.co.in", "onlinesbi.sbi"] },
    { name: "HDFC Bank", labels: ["hdfc", "hdfcbank"], domains: ["hdfcbank.com"] },
    { name: "ICICI Bank", labels: ["icici"], domains: ["icicibank.com"] },
    { name: "Paytm", labels: ["paytm"], domains: ["paytm.com"] },
    { name: "PhonePe", labels: ["phonepe"], domains: ["phonepe.com"] },
    { name: "Visa", labels: ["visa"], domains: ["visa.com"] },
    { name: "Mastercard", labels: ["mastercard"], domains: ["mastercard.com"] }
  ];

  const CONFUSABLES = Object.freeze({
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "8": "b"
  });

  function canonicalizeLabel(label) {
    return String(label).toLowerCase()
      .replace(/[01358]/g, character => CONFUSABLES[character] || character);
  }

  function editDistanceAtMostOne(left, right) {
    if (left === right) return 0;
    if (Math.abs(left.length - right.length) > 1) return 2;

    let i = 0;
    let j = 0;
    let edits = 0;
    while (i < left.length && j < right.length) {
      if (left[i] === right[j]) {
        i += 1;
        j += 1;
        continue;
      }
      edits += 1;
      if (edits > 1) return 2;
      if (left.length > right.length) i += 1;
      else if (right.length > left.length) j += 1;
      else { i += 1; j += 1; }
    }
    if (i < left.length || j < right.length) edits += 1;
    return edits;
  }

  function isOfficialHost(host, domains) {
    return domains.some(domain => host === domain || host.endsWith("." + domain));
  }

  function detectBrandImpersonation(hostname) {
    if (typeof hostname !== "string" || hostname.length > 253) return null;
    const host = hostname.toLowerCase().replace(/\.$/, "");
    const labels = host.split(".").filter(Boolean);
    if (!labels.length) return null;

    for (const brand of BRANDS) {
      if (isOfficialHost(host, brand.domains)) continue;
      for (const label of labels) {
        const canonical = canonicalizeLabel(label);
        for (const token of brand.labels) {
          if (canonical === token || canonical.startsWith(token + "-") || canonical.endsWith("-" + token)) {
            return {
              brand: brand.name,
              matchedLabel: label,
              reason: canonical === token ? "confusable-character-substitution" : "brand-like-label"
            };
          }
          if (token.length >= 5 && canonical.length >= 5 && editDistanceAtMostOne(canonical, token) === 1) {
            return {
              brand: brand.name,
              matchedLabel: label,
              reason: "one-character-brand-lookalike"
            };
          }
        }
      }
    }
    return null;
  }

  root.NeoXBrandRisk = Object.freeze({
    canonicalizeLabel,
    editDistanceAtMostOne,
    detectBrandImpersonation
  });
})(globalThis);
