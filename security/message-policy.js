/**
 * Strict sender policy for privileged NeoX service-worker messages.
 * Only the extension's popup and options control surfaces are trusted.
 */
const ALLOWED_EXTENSION_PATHS = new Set(["/popup.html", "/options.html"]);

export function isTrustedExtensionSender(sender, extensionId) {
  if (
    !sender ||
    typeof extensionId !== "string" ||
    !/^[a-p]{32}$/.test(extensionId) ||
    sender.id !== extensionId ||
    typeof sender.url !== "string" ||
    sender.url.length > 2048
  ) {
    return false;
  }

  try {
    const parsed = new URL(sender.url);
    // chrome-extension: can have an opaque URL.origin. Validate every
    // authority component and the exact privileged page path instead.
    return parsed.protocol === "chrome-extension:" &&
      parsed.hostname === extensionId &&
      !parsed.username &&
      !parsed.password &&
      !parsed.port &&
      !parsed.search &&
      !parsed.hash &&
      ALLOWED_EXTENSION_PATHS.has(parsed.pathname);
  } catch {
    return false;
  }
}
