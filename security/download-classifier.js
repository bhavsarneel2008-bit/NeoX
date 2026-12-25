/**
 * Maps Chrome's download danger states to cautious, user-facing interpretations.
 * Chrome is the source of these signals; NeoX has not inspected file bytes.
 */
const CLASSIFICATIONS = {
  file: {
    level: "suspicious",
    severity: "medium",
    title: "Chrome flagged a suspicious filename",
    message: "Chrome considers the download filename suspicious. Review the file and source before opening it."
  },
  url: {
    level: "malicious",
    severity: "critical",
    title: "Chrome reports a known-malicious download URL",
    message: "Chrome reports that the download URL is known to be malicious. Do not open the file."
  },
  content: {
    level: "malicious",
    severity: "critical",
    title: "Chrome reports malicious downloaded content",
    message: "Chrome reports that the downloaded content is known to be malicious. Do not open the file."
  },
  host: {
    level: "malicious",
    severity: "high",
    title: "Chrome flags the download host",
    message: "Chrome reports that the host is known to distribute malicious binaries. Do not open the file."
  },
  unwanted: {
    level: "suspicious",
    severity: "medium",
    title: "Chrome flags potentially unwanted software",
    message: "Chrome considers the download potentially unwanted or unsafe. Review before proceeding."
  },
  uncommon: {
    level: "suspicious",
    severity: "medium",
    title: "Chrome flags an uncommon download",
    message: "Chrome says the URL is not commonly downloaded and could be dangerous. This is not a malware confirmation."
  },
  accountCompromise: {
    level: "review",
    severity: "high",
    title: "Chrome raised an account-compromise warning",
    message: "Chrome raised an account-compromise warning associated with this download. This is not a standalone malware verdict; do not bypass the browser warning."
  },
  deepScannedOpenedDangerous: {
    level: "malicious",
    severity: "critical",
    title: "Chrome's deep scan found dangerous content",
    message: "Chrome's deep scan classified the download as dangerous. Do not open it."
  },
  blockedTooLarge: {
    level: "review",
    severity: "review",
    title: "Chrome blocked a download that could not be scanned due to size",
    message: "Chrome blocked the download because it exceeded a scanning limit. This is an incomplete scan result, not a malware verdict."
  },
  blockedScanFailed: {
    level: "review",
    severity: "review",
    title: "Chrome blocked a download after a scan failure",
    message: "Chrome could not complete its scan and blocked the download. NeoX does not know whether the file is malicious."
  },
  deepScannedFailed: {
    level: "review",
    severity: "review",
    title: "Chrome's deep scan did not complete",
    message: "Chrome could not complete deep scanning. Treat the file as unverified."
  },
  sensitiveContentWarning: {
    level: "review",
    severity: "review",
    title: "Chrome issued a sensitive-content warning",
    message: "Chrome issued a sensitive-content warning. This is not necessarily a malware finding."
  },
  sensitiveContentBlock: {
    level: "review",
    severity: "review",
    title: "Chrome blocked sensitive content",
    message: "Chrome blocked the download due to a sensitive-content policy. This is not necessarily a malware finding."
  },
  passwordProtected: {
    level: "review",
    severity: "review",
    title: "Chrome could not inspect a password-protected download",
    message: "The download is password protected and may require a supported local scan. NeoX has not inspected its contents."
  },
  promptForScanning: {
    level: "review",
    severity: "review",
    title: "Chrome requests a download scan decision",
    message: "Chrome is requesting a scan-related decision. Review the browser's own prompt before proceeding."
  },
  promptForLocalPasswordScanning: {
    level: "review",
    severity: "review",
    title: "Chrome requests local password-protected file scanning",
    message: "Chrome requests a local scan for a password-protected download. NeoX has not inspected its contents."
  },
  accepted: {
    level: "accepted",
    severity: "high",
    title: "A previously flagged download was accepted",
    message: "Chrome reports that a previously dangerous download was accepted by the user. This does not make the file safe."
  }
};

export function classifyDownloadDanger(danger) {
  if (typeof danger !== "string") return null;
  const classification = CLASSIFICATIONS[danger];
  return classification ? { danger, ...classification } : null;
}
