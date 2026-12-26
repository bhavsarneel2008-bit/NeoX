/**
 * Strict sender policy for privileged NeoX service-worker messages.
 * Only extension-owned pages from this exact extension ID are trusted.
 */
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
    // chrome-extension: is a non-special URL scheme; URL.origin may be
    // the opaque string "null". Validate its parsed authority components.
    return parsed.protocol === "chrome-extension:" &&
      parsed.hostname === extensionId &&
      !parsed.username &&
      !parsed.password &&
      !parsed.port;
  } catch {
    return false;
  }
}
