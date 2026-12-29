import { cp, mkdir, readFile, rm, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const output = join(root, "dist", "neox");

const runtimeFiles = [
  "manifest.json",
  "background.js",
  "content.js",
  "popup.html",
  "popup.css",
  "popup.js",
  "options.html",
  "options.css",
  "options.js",
  "security/url-analyzer.js",
  "security/download-classifier.js",
  "security/domain-blocklist.js",
  "security/public-suffix-rules.js",
  "security/blocklist-manager.js",
  "security/scam-analyzer.js",
  "security/browser-guard.js",
  "security/trusted-origins.js",
  "security/navigation-monitor.js",
  "security/message-policy.js",
  "LICENSES/MPL-2.0.txt",
  "THIRD_PARTY_NOTICES.md"
];

const manifest = JSON.parse(await readFile(join(root, "manifest.json"), "utf8"));
if (manifest.manifest_version !== 3) {
  throw new Error("NeoX release package must use Manifest V3.");
}

const referencedFiles = [
  manifest.background?.service_worker,
  manifest.action?.default_popup,
  manifest.options_ui?.page,
  ...(manifest.content_scripts || []).flatMap((entry) => entry.js || [])
].filter(Boolean);

const requiredFiles = new Set([...runtimeFiles, ...referencedFiles]);
await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });

for (const relativePath of requiredFiles) {
  const source = join(root, relativePath);
  const destination = join(output, relativePath);
  const details = await stat(source).catch(() => null);
  if (!details?.isFile()) {
    throw new Error("Required extension file is missing: " + relativePath);
  }
  await mkdir(dirname(destination), { recursive: true });
  await cp(source, destination);
}

const packagedManifest = JSON.parse(await readFile(join(output, "manifest.json"), "utf8"));
const packageFiles = new Set();
async function collectFiles(directory, prefix = "") {
  const { readdir } = await import("node:fs/promises");
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const relative = join(prefix, entry.name).replaceAll("\\", "/");
    if (entry.isDirectory()) await collectFiles(join(directory, entry.name), relative);
    else packageFiles.add(relative);
  }
}
await collectFiles(output);

for (const file of referencedFiles) {
  if (!packageFiles.has(file)) {
    throw new Error("Package is missing manifest-referenced file: " + file);
  }
}

const forbidden = [...packageFiles].filter((file) => {
  const segments = file.split("/").map((segment) => segment.toLowerCase());
  return segments.some((segment) =>
    ["test", "tests", "doc", "docs", "demo", "dist"].includes(segment) ||
    segment.includes("backup")
  );
});
if (forbidden.length) {
  throw new Error("Development-only files entered the release package: " + forbidden.join(", "));
}

console.log("NeoX extension package built at dist/neox");
console.log("Manifest version: " + packagedManifest.version);
console.log("Packaged files: " + packageFiles.size);
