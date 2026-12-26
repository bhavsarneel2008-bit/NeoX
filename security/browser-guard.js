import { analyzeUrl } from "./url-analyzer.js";

const SAFE_WEB_SCHEMES = new Set(["http:", "https:"]);

export function inspectLinkTarget(href, pageUrl) {
  if (typeof href !== "string" || href.length === 0 || href.length > 4096) {
    return { shouldWarn: false, reason: "invalid-or-empty" };
  }

  let page;
  let target;
  try {
    page = new URL(pageUrl);
    target = new URL(href, page);
  } catch {
    return { shouldWarn: false, reason: "unparseable" };
  }

  if (!SAFE_WEB_SCHEMES.has(target.protocol)) {
    const dangerousScheme = ["javascript:", "data:", "vbscript:"].includes(target.protocol);
    return {
      shouldWarn: dangerousScheme,
      hardBlock: dangerousScheme,
      reason: "non-web-scheme",
      scheme: target.protocol,
      displayHost: target.hostname || target.protocol
    };
  }

  const analysis = analyzeUrl(target.href);
  const signals = [...analysis.signals];
  const isDowngrade = page.protocol === "https:" && target.protocol === "http:";
  if (isDowngrade) {
    signals.push({
      id: "secure-page-to-http-link",
      title: "Link leaves the secure page for unencrypted HTTP",
      detail: "This link opens an unencrypted HTTP destination.",
      severity: "high",
      points: 30
    });
  }

  const score = Math.min(100, analysis.riskScore + (isDowngrade ? 30 : 0));
  const sameOrigin = page.origin === target.origin;
  const shouldWarn = score >= 35 || isDowngrade;

  return {
    shouldWarn,
    hardBlock: false,
    reason: shouldWarn ? "risky-link-target" : "no-high-confidence-local-signal",
    sourceHost: page.hostname,
    targetHost: target.hostname,
    sameOrigin,
    isDowngrade,
    riskScore: score,
    riskLevel: score >= 60 ? "high" : score >= 35 ? "elevated" : analysis.riskLevel,
    signals,
    assessmentType: "local-link-heuristics",
    reputationChecked: false
  };
}

export function inspectFormSubmission({ pageUrl, actionUrl, method = "get", hasPassword = false } = {}) {
  if (typeof pageUrl !== "string" || pageUrl.length > 4096 ||
      typeof actionUrl !== "string" || actionUrl.length > 4096) {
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

  if (!SAFE_WEB_SCHEMES.has(action.protocol)) {
    return {
      shouldWarn: true,
      hardBlock: true,
      reason: "non-web-form-action",
      message: "This form is attempting to submit to a non-web destination."
    };
  }

  const insecureCredentialSubmission =
    Boolean(hasPassword) && page.protocol === "https:" && action.protocol === "http:";
  const crossOriginCredentialSubmission =
    Boolean(hasPassword) && page.origin !== action.origin;
  const methodUnsafe = String(method).toLowerCase() === "get" && Boolean(hasPassword);

  const signals = [];
  if (insecureCredentialSubmission) {
    signals.push("Password submission would leave the secure page over unencrypted HTTP.");
  }
  if (crossOriginCredentialSubmission) {
    signals.push("The password form submits to a different website origin.");
  }
  if (methodUnsafe) {
    signals.push("The password form uses GET, which can expose credentials in URL and history data.");
  }

  return {
    shouldWarn: signals.length > 0,
    hardBlock: insecureCredentialSubmission || methodUnsafe,
    reason: insecureCredentialSubmission
      ? "insecure-password-submission"
      : methodUnsafe
        ? "password-form-get"
        : crossOriginCredentialSubmission
          ? "cross-origin-password-form"
          : "no-form-risk",
    pageOrigin: page.origin,
    actionOrigin: action.origin,
    hasPassword: Boolean(hasPassword),
    method: String(method).toUpperCase(),
    signals,
    message: signals.join("\n"),
    assessmentType: "local-form-heuristics"
  };
}
