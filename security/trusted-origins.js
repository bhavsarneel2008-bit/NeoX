(function attachNeoXTrustUtils(root) {
  "use strict";
  const MAX_TRUSTED_ORIGINS = 500;

  function normalizeTrustedOrigins(value) {
    if (!Array.isArray(value)) return [];
    const normalized = [];
    const seen = new Set();
    for (const candidate of value.slice(0, MAX_TRUSTED_ORIGINS)) {
      if (typeof candidate !== "string" || candidate.length > 2048) continue;
      try {
        const parsed = new URL(candidate);
        if (!["http:", "https:"].includes(parsed.protocol)) continue;
        if (parsed.username || parsed.password || parsed.origin !== candidate) continue;
        if (seen.has(parsed.origin)) continue;
        seen.add(parsed.origin);
        normalized.push(parsed.origin);
      } catch {
        // Ignore corrupt legacy entries.
      }
    }
    return normalized;
  }

  function addTrustedOrigin(value, candidate) {
    const list = normalizeTrustedOrigins(value);
    let origin;
    try {
      const parsed = new URL(candidate);
      if (!["http:", "https:"].includes(parsed.protocol) ||
          parsed.username || parsed.password ||
          parsed.origin !== candidate) {
        return { ok: false, changed: false, error: "Only a canonical HTTP or HTTPS origin can be trusted.", origins: list };
      }
      origin = parsed.origin;
    } catch {
      return { ok: false, changed: false, error: "The origin is invalid.", origins: list };
    }

    if (list.includes(origin)) return { ok: true, changed: false, origins: list };
    if (list.length >= MAX_TRUSTED_ORIGINS) {
      return { ok: false, changed: false, error: "The trusted website limit has been reached.", origins: list };
    }
    return { ok: true, changed: true, origins: [...list, origin] };
  }

  function removeTrustedOrigin(value, candidate) {
    const list = normalizeTrustedOrigins(value);
    if (typeof candidate !== "string") return list;
    return list.filter((origin) => origin !== candidate);
  }

  function isTrustedExtensionPage(sender, extensionId, allowedPaths = ["/popup.html", "/options.html"]) {
    if (
      !sender ||
      typeof extensionId !== "string" ||
      !/^[a-p]{32}$/.test(extensionId) ||
      sender.id !== extensionId ||
      typeof sender.url !== "string" ||
      sender.url.length > 2048 ||
      !Array.isArray(allowedPaths)
    ) {
      return false;
    }

    try {
      const parsed = new URL(sender.url);
      return parsed.protocol === "chrome-extension:" &&
        parsed.hostname === extensionId &&
        !parsed.username &&
        !parsed.password &&
        !parsed.port &&
        !parsed.search &&
        !parsed.hash &&
        allowedPaths.includes(parsed.pathname);
    } catch {
      return false;
    }
  }

  root.NeoXTrustUtils = Object.freeze({
    MAX_TRUSTED_ORIGINS,
    normalizeTrustedOrigins,
    addTrustedOrigin,
    removeTrustedOrigin,
    isTrustedExtensionPage
  });
})(globalThis);
