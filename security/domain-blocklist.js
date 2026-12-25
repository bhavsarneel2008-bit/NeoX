import { PUBLIC_SUFFIX_RULES } from "./public-suffix-rules.js";

export const MAX_BLOCKED_DOMAINS = 1000;
export const NEOX_RULE_ID_MIN = 50000;
export const NEOX_RULE_ID_RANGE = 500000;

function toAsciiSuffixRule(rule) {
  const prefix = rule.startsWith("!") ? "!" : rule.startsWith("*.") ? "*." : "";
  const hostname = rule.slice(prefix.length);
  try {
    const ascii = new URL("https://" + hostname).hostname.toLowerCase().replace(/\.$/, "");
    return prefix + ascii;
  } catch {
    return null;
  }
}

// The source PSL includes Unicode rules. Convert them to the same ASCII IDNA
// representation returned by URL.hostname, once per service-worker lifetime.
const ASCII_PUBLIC_SUFFIX_RULES = new Set(
  [...PUBLIC_SUFFIX_RULES].map(toAsciiSuffixRule).filter(Boolean)
);

export function getPublicSuffixLabelCount(hostname) {
  const labels = hostname.toLowerCase().split(".").filter(Boolean);
  if (!labels.length) return 0;

  let prevailingRuleLabels = 1; // PSL default rule: "*".
  let exceptionRuleLabels = 0;

  for (let index = 0; index < labels.length; index += 1) {
    const candidate = labels.slice(index).join(".");
    const count = labels.length - index;

    if (ASCII_PUBLIC_SUFFIX_RULES.has("!" + candidate)) {
      exceptionRuleLabels = Math.max(exceptionRuleLabels, count);
    }
    if (ASCII_PUBLIC_SUFFIX_RULES.has(candidate)) {
      prevailingRuleLabels = Math.max(prevailingRuleLabels, count);
    }

    if (index > 0 && ASCII_PUBLIC_SUFFIX_RULES.has("*." + candidate)) {
      // A wildcard rule matches exactly one label immediately before suffix.
      prevailingRuleLabels = Math.max(prevailingRuleLabels, count + 1);
    }
  }

  if (exceptionRuleLabels > 0) return Math.max(1, exceptionRuleLabels - 1);
  return prevailingRuleLabels;
}

export function isPublicSuffix(hostname) {
  const labels = hostname.toLowerCase().split(".").filter(Boolean);
  return labels.length > 0 && labels.length <= getPublicSuffixLabelCount(hostname);
}

export function normalizeDomain(input) {
  if (typeof input !== "string" || input.trim().length === 0 || input.length > 512) {
    throw new Error("Enter a valid domain name.");
  }

  const raw = input.trim();
  if (raw.includes("*") || raw.includes("@")) {
    throw new Error("Wildcards and credentials are not accepted. Enter a domain only.");
  }

  // URL parsers normalize explicit default ports away. Inspect the raw
  // authority first so "example.com:443" is still rejected as a host:port.
  const withoutScheme = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const rawAuthority = withoutScheme.split(/[/?#]/, 1)[0];
  if (rawAuthority.includes(":")) {
    throw new Error("Enter only a domain, without a port.");
  }

  let parsed;
  try {
    parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw);
  } catch {
    throw new Error("The website address is not valid.");
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only HTTP and HTTPS website domains can be blocked.");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Enter only a domain, without credentials, query or fragment.");
  }
  if (parsed.pathname !== "/" || parsed.port) {
    throw new Error("Enter only a domain, without a path or port.");
  }

  const domain = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (
    domain.length > 253 ||
    domain.startsWith("[") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(domain)
  ) {
    throw new Error("Enter a public DNS domain name, not an IP address or local hostname.");
  }

  const labels = domain.split(".");
  const valid = labels.every((label) =>
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
  if (!valid) throw new Error("The domain contains invalid characters.");

  // Check the PSL before rejecting single-label hostnames so known suffixes
  // such as "com" receive the correct specific validation error.
  if (isPublicSuffix(domain)) {
    throw new Error("Enter a registrable website domain, not a public suffix such as co.uk.");
  }

  if (domain.length < 4 || !domain.includes(".")) {
    throw new Error("Enter a public DNS domain name, not an IP address or local hostname.");
  }

  return domain;
}

export function hashDomain(domain) {
  let hash = 2166136261;
  for (let index = 0; index < domain.length; index += 1) {
    hash ^= domain.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return NEOX_RULE_ID_MIN + ((hash >>> 0) % NEOX_RULE_ID_RANGE);
}

export function chooseRuleId(domain, usedIds) {
  let ruleId = hashDomain(domain);
  let attempts = 0;
  while (usedIds.has(ruleId) && attempts < NEOX_RULE_ID_RANGE) {
    ruleId = NEOX_RULE_ID_MIN + ((ruleId - NEOX_RULE_ID_MIN + 1) % NEOX_RULE_ID_RANGE);
    attempts += 1;
  }
  if (attempts >= NEOX_RULE_ID_RANGE) {
    throw new Error("No available NeoX blocking rule IDs remain.");
  }
  return ruleId;
}

export function isNeoXRuleId(ruleId) {
  return Number.isInteger(ruleId) &&
    ruleId >= NEOX_RULE_ID_MIN &&
    ruleId < NEOX_RULE_ID_MIN + NEOX_RULE_ID_RANGE;
}

export function buildBlockRule(domain, ruleId) {
  return {
    id: ruleId,
    priority: 1,
    action: { type: "block" },
    condition: { urlFilter: "||" + domain + "^" }
  };
}
