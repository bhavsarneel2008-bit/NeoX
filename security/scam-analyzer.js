(function attachNeoXScamAnalyzer(root) {
  "use strict";

  const URGENCY = /\b(urgent|immediately|within\s+\d+\s+(minutes?|hours?)|account\s+(suspended|locked|disabled)|final\s+notice|act\s+now)\b/i;
  const CREDENTIAL_PRESSURE = /\b(verify\s+(your\s+)?(account|identity|password)|confirm\s+(your\s+)?(password|credentials)|login\s+to\s+avoid|update\s+your\s+bank)\b/i;
  const PAYMENT_PRESSURE = /\b(pay\s+(a\s+)?(fee|deposit|tax)|claim\s+(your\s+)?prize|guaranteed\s+(returns?|profit)|double\s+your\s+money|urgent\s+payment)\b/i;

  function analyzeScamSignals(input) {
    const data = input && typeof input === "object" ? input : {};
    const visibleText = typeof data.visibleText === "string" ? data.visibleText.slice(0, 30000) : "";
    const findings = [];

    const urgency = URGENCY.test(visibleText);
    const credentialPressure = CREDENTIAL_PRESSURE.test(visibleText);
    const paymentPressure = PAYMENT_PRESSURE.test(visibleText);

    if (urgency && (credentialPressure || paymentPressure)) {
      const themes = [
        urgency ? "urgency or threat language" : null,
        credentialPressure ? "account or credential request" : null,
        paymentPressure ? "payment or financial inducement" : null
      ].filter(Boolean);

      findings.push({
        id: "combined-social-engineering-language",
        title: "Combination of social-engineering indicators",
        detail: "The visible page text combines " + themes.join(" with ") + ". This is a weak contextual signal and may also occur on legitimate notices.",
        severity: "medium",
        source: "visible-page-text-patterns"
      });
    }

    const forms = Array.isArray(data.forms) ? data.forms.slice(0, 100) : [];
    for (const form of forms) {
      if (!form || !Number.isFinite(form.passwordFieldCount) || form.passwordFieldCount < 1) continue;

      let pageUrl;
      let actionUrl;
      try {
        pageUrl = new URL(form.pageUrl);
        actionUrl = new URL(form.actionUrl || form.pageUrl, pageUrl);
      } catch {
        findings.push({
          id: "invalid-credential-form-action",
          title: "Credential form has an invalid destination",
          detail: "A password form has a destination that could not be safely parsed.",
          severity: "high",
          source: "form-structure"
        });
        continue;
      }

      if (pageUrl.protocol === "https:" && actionUrl.protocol === "http:") {
        findings.push({
          id: "insecure-credential-form-action",
          title: "Password form submits over HTTP",
          detail: "A password form appears to submit to an unencrypted HTTP destination.",
          severity: "high",
          source: "form-structure"
        });
      } else if (actionUrl.origin !== pageUrl.origin) {
        findings.push({
          id: "cross-origin-credential-form",
          title: "Password form submits to another origin",
          detail: "A password form submits to a different origin. This can be legitimate for identity providers, but the destination should be verified.",
          severity: "medium",
          source: "form-structure"
        });
      }
    }

    const seen = new Set();
    return findings.filter((finding) => {
      if (seen.has(finding.id)) return false;
      seen.add(finding.id);
      return true;
    });
  }

  root.NeoXScamAnalyzer = Object.freeze({ analyzeScamSignals });
})(globalThis);
