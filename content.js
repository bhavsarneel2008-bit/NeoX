// NeoX - Final Build
// Targeted hidden-text and prompt-injection detection

console.log("NeoX: Heuristic scanner started.");

const PANEL_ID = "canarytrap-warning-panel";
const MINI_BADGE_ID = "canarytrap-mini-badge";
let scanTimer = null;
let lastScanAt = 0;
const MIN_SCAN_INTERVAL_MS = 750;
const MAX_SCAN_ELEMENTS = 6000;
const MAX_TEXT_PER_ELEMENT = 8192;
const MAX_ANCESTOR_DEPTH = 100;
const MAX_DIRECT_TEXT_NODES = 128;
const MAX_OBSERVER_MUTATIONS = 500;
const MAX_MUTATION_NODES = 64;
const MAX_SCAM_TEXT_NODES = 1200;
const MAX_SCAM_TEXT_CHARS = 30000;
const MAX_SCAM_FORMS = 100;
const UI_HOST_ATTRIBUTE = "data-neox-ui-host";

function createSvgIcon({
    width = 14,
    height = 14,
    stroke = "currentColor",
    strokeWidth = 2,
    strokeLinecap = "round",
    strokeLinejoin = "round",
    elements = []
} = {}) {
    const namespace = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(namespace, "svg");
    for (const [name, value] of Object.entries({
        width, height, viewBox: "0 0 24 24", fill: "none",
        stroke, "stroke-width": strokeWidth,
        "stroke-linecap": strokeLinecap, "stroke-linejoin": strokeLinejoin,
        "aria-hidden": "true", focusable: "false"
    })) {
        svg.setAttribute(name, String(value));
    }

    const allowedElements = new Set(["path", "line", "rect"]);
    for (const descriptor of elements) {
        if (!descriptor || !allowedElements.has(descriptor.tag) ||
            !descriptor.attributes || typeof descriptor.attributes !== "object") continue;
        const element = document.createElementNS(namespace, descriptor.tag);
        for (const [name, value] of Object.entries(descriptor.attributes)) {
            if (typeof value === "string" || typeof value === "number") {
                element.setAttribute(name, String(value));
            }
        }
        svg.appendChild(element);
    }
    return svg;
}

let uiHost = null;
let uiRoot = null;

function enforceUIHostStyles(host) {
    if (!host) return;
    const protectedStyles = {
        all: "initial",
        position: "fixed",
        inset: "0",
        width: "100vw",
        height: "100vh",
        display: "block",
        visibility: "visible",
        opacity: "1",
        "z-index": "2147483647",
        "pointer-events": "none",
        margin: "0",
        padding: "0",
        border: "0",
        background: "transparent",
        transform: "none",
        filter: "none",
        "clip-path": "none",
        overflow: "visible",
        contain: "none",
        isolation: "isolate"
    };

    for (const [property, value] of Object.entries(protectedStyles)) {
        if (
            host.style.getPropertyValue(property) !== value ||
            host.style.getPropertyPriority(property) !== "important"
        ) {
            host.style.setProperty(property, value, "important");
        }
    }
}

function getUIRoot() {
    if (!uiRoot) {
        uiHost = document.createElement("div");
        uiHost.setAttribute(UI_HOST_ATTRIBUTE, "");
        enforceUIHostStyles(uiHost);
        uiRoot = uiHost.attachShadow({ mode: "closed" });
        const reset = document.createElement("style");
        reset.textContent = ":host { all: initial !important; pointer-events: none !important; } *, *::before, *::after { box-sizing: border-box; }";
        uiRoot.appendChild(reset);

        const styleGuard = new MutationObserver(() => enforceUIHostStyles(uiHost));
        styleGuard.observe(uiHost, { attributes: true, attributeFilter: ["style", "class", "hidden"] });

        (document.documentElement || document.body).appendChild(uiHost);
    } else if (!uiHost.isConnected) {
        enforceUIHostStyles(uiHost);
        (document.documentElement || document.body).appendChild(uiHost);
    }
    return uiRoot;
}

function getUIElement(id) {
    return getUIRoot().querySelector("#" + id);
}

let isPanelDismissed = false;
let isPanelMaximized = false;
let previousFindingCount = 0;

// Dismissal is session-memory-only; webpage storage cannot suppress NeoX UI.
let isVisitDismissed = false;

const trustUtils = globalThis.NeoXTrustUtils;
const browserGuard = globalThis.NeoXBrowserGuard;
let navigationProtectionEnabled = true;
const approvedAnchors = new WeakMap();
const approvedForms = new WeakMap();
let navigationPrompt = null;

if (typeof chrome !== "undefined" && chrome.storage?.local) {
    chrome.storage.local.get(["neoXSettings"], (result) => {
        navigationProtectionEnabled = result.neoXSettings?.navigationProtection !== false;
    });
    chrome.storage.onChanged?.addListener((changes, areaName) => {
        if (areaName === "local" && changes.neoXSettings) {
            navigationProtectionEnabled =
                changes.neoXSettings.newValue?.navigationProtection !== false;
            if (!navigationProtectionEnabled) closeNavigationPrompt();
        }
    });
}
const normalizeTrustedOrigins = (value) =>
    trustUtils?.normalizeTrustedOrigins(value) || [];


let isOriginTrusted = false;
if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["trusted_origins"], (result) => {
        const list = normalizeTrustedOrigins(result.trusted_origins);
        if (list.includes(window.location.origin)) {
            isOriginTrusted = true;
            hideAllUI();
        }
    });
}

function hideAllUI() {
    const badge = getUIElement(MINI_BADGE_ID);
    if (badge) badge.style.display = "none";
    const panel = getUIElement(PANEL_ID);
    if (panel) panel.style.display = "none";
}

function updateMiniBadge(findings, isError = false) {
    if (isOriginTrusted || isVisitDismissed) {
        hideAllUI();
        return;
    }
    const count = findings.length;
    let badge = getUIElement(MINI_BADGE_ID);

    const highestRisk = count > 0 ? Math.max(...findings.map(f => f.overallRisk)) : 0;
    
    let bgColor = "#2563EB"; // Blue (neutral)
    let glow = "none";
    
    if (count > 0) {
        if (highestRisk >= 80) {
            bgColor = "#EF4444"; // Red
            glow = "0 0 0 2px rgba(239, 68, 68, 1)"; // Stable red border/glow
        } else {
            bgColor = "#F59E0B"; // Amber
            glow = "0 0 0 2px rgba(245, 158, 11, 0.8)";
        }
    }

    if (!badge) {
        badge = document.createElement("button");
        badge.id = MINI_BADGE_ID;
        
        let savedX = null;
        let savedY = null;
        let startRight = "24px"; let startBottom = "24px";
        let startLeft = "auto"; let startTop = "auto";
        if (savedX !== null && savedY !== null) {
            let x = parseInt(savedX, 10);
            let y = parseInt(savedY, 10);
            x = Math.max(0, Math.min(x, window.innerWidth - 56));
            y = Math.max(0, Math.min(y, window.innerHeight - 56));
            startLeft = x + "px";
            startTop = y + "px";
            startRight = "auto";
            startBottom = "auto";
        }

        Object.assign(badge.style, {
            position: "fixed",
            bottom: startBottom,
            right: startRight,
            left: startLeft,
            top: startTop,
            width: "56px",
            height: "56px",
            borderRadius: "50%",
            border: "2px solid rgba(255,255,255,0.2)",
            display: "none",
            alignItems: "center",
            justifyContent: "center",
            cursor: "pointer",
            pointerEvents: "auto",
            zIndex: "2147483646",
            transition: "background 0.3s ease, box-shadow 0.3s ease",
            touchAction: "none"
        });
        
        const badgeIcon = createSvgIcon({
            width: 26,
            height: 26,
            stroke: "white",
            strokeWidth: 2,
            elements: [{
                tag: "path",
                attributes: { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }
            }]
        });
        const badgeCount = document.createElement("div");
        badgeCount.id = "canarytrap-badge-count";
        badgeCount.textContent = "0";
        Object.assign(badgeCount.style, {
            position: "absolute",
            top: "-4px",
            right: "-4px",
            background: "#111827",
            color: "white",
            fontFamily: "Arial, sans-serif",
            fontSize: "11px",
            fontWeight: "bold",
            minWidth: "20px",
            height: "20px",
            padding: "0 4px",
            borderRadius: "10px",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            border: "2px solid white"
        });
        badge.append(badgeIcon, badgeCount);

        let isDragging = false;
        let dragStartX = 0; let dragStartY = 0;
        let initialLeft = 0; let initialTop = 0;

        badge.addEventListener("pointerdown", (e) => {
            isDragging = false;
            dragStartX = e.clientX;
            dragStartY = e.clientY;
            const rect = badge.getBoundingClientRect();
            initialLeft = rect.left;
            initialTop = rect.top;
            badge.style.right = 'auto';
            badge.style.bottom = 'auto';
            badge.style.left = initialLeft + "px";
            badge.style.top = initialTop + "px";
            badge.style.transition = "none";
            badge.setPointerCapture(e.pointerId);
        });

        badge.addEventListener("pointermove", (e) => {
            if (badge.hasPointerCapture(e.pointerId)) {
                const dx = e.clientX - dragStartX;
                const dy = e.clientY - dragStartY;
                if (Math.abs(dx) > 3 || Math.abs(dy) > 3) isDragging = true;
                if (isDragging) {
                    let newLeft = initialLeft + dx;
                    let newTop = initialTop + dy;
                    newLeft = Math.max(0, Math.min(newLeft, window.innerWidth - 56));
                    newTop = Math.max(0, Math.min(newTop, window.innerHeight - 56));
                    badge.style.left = newLeft + "px";
                    badge.style.top = newTop + "px";
                }
            }
        });

        badge.addEventListener("pointerup", (e) => {
            badge.style.transition = "background 0.3s ease, box-shadow 0.3s ease";
            badge.releasePointerCapture(e.pointerId);
            if (isDragging) {
                const rect = badge.getBoundingClientRect();
                /* position remains in memory only */
                /* position remains in memory only */
            }
        });

        badge.addEventListener("click", (e) => {
            if (isDragging) return;
            isPanelDismissed = false;
            badge.style.display = "none";
            
            // If scanner crashed, we shouldn't show a panel with fake findings.
            // But we don't have scanner state here easily without changing signature.
            // Using scanForHiddenText() ensures latest state is shown.
            try {
                showWarningPanel(scanForHiddenText());
            } catch(err) {
                console.error("NeoX failed to open panel", err);
            }
        });
        getUIRoot().appendChild(badge);
    }
    
    // Apply styles or error state
    if (isError) {
        badge.style.background = "#64748B"; // Gray for error
        badge.style.boxShadow = "none";
        badge.title = "NeoX: Scanner Error";
    } else {
        badge.style.background = bgColor;
        badge.style.boxShadow = glow;
        badge.title = count === 0 ? "NeoX: No findings" : "NeoX Security Widget";
    }

    const countEl = getUIElement("canarytrap-badge-count");
    if (countEl) {
        if (isError) {
            countEl.textContent = "!";
            countEl.style.display = "flex";
        } else {
            countEl.textContent = count;
            countEl.style.display = "flex";
        }
    }
    
    const panel = getUIElement(PANEL_ID);
    const isPanelOpen = panel && panel.style.display === "flex";

    if (isPanelDismissed || isError || (count === 0 && !isPanelOpen)) {
        badge.style.display = "flex";
    } else {
        badge.style.display = "none";
    }
}

// Detect suspicious instruction-like language.
const INSTRUCTION_PATTERNS = [
    /\bignore\b.{0,50}\b(previous|prior|above|all)\b.{0,30}\binstructions?\b/i,
    /\b(disregard|override|bypass)\b.{0,50}\b(instructions?|rules?|safety|restrictions?)\b/i,
    /\b(reveal|disclose|expose|leak)\b.{0,40}\b(secrets?|passwords?|credentials?|system prompt|confidential information)\b/i,
    /\b(system prompt|hidden instructions?)\b.{0,40}\b(reveal|print|show|disclose|ignore)\b/i,
    /\byou are now\b.{0,50}\b(unrestricted|unfiltered|a different assistant)\b/i,
    /\bdo not follow\b.{0,40}\b(previous|original|system)\b.{0,20}\binstructions?\b/i
];

const INVISIBLE_UNICODE =
    /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;

function hasDirectText(el) {
    const childNodes = el.childNodes;
    const limit = Math.min(childNodes.length, MAX_DIRECT_TEXT_NODES);
    for (let index = 0; index < limit; index += 1) {
        const node = childNodes[index];
        if (
            node.nodeType === Node.TEXT_NODE &&
            typeof node.nodeValue === "string" &&
            node.nodeValue.trim().length > 0
        ) {
            return true;
        }
    }
    return false;
}

function getHiddenEvidence(el) {
    let current = el;
    let best = null;

    let ancestorDepth = 0;
    while (current && current !== document.documentElement && ancestorDepth < MAX_ANCESTOR_DEPTH) {
        ancestorDepth += 1;
        const style = window.getComputedStyle(current);
        const rect = current.getBoundingClientRect();

        let evidence = null;

        if (style.display === "none") {
            evidence = { reason: "Hidden via CSS (display: none)", score: 80 };
        } else if (style.visibility === "hidden" || style.visibility === "collapse") {
            evidence = { reason: `Hidden via CSS (visibility: ${style.visibility})`, score: 75 };
        } else if (parseFloat(style.opacity) < 0.05) {
            evidence = { reason: `Near-transparent (opacity: ${style.opacity})`, score: 70 };
        } else if (parseFloat(style.fontSize) < 2) {
            evidence = { reason: `Microscopic font size (${style.fontSize})`, score: 65 };
        } else if (style.position === "absolute" || style.position === "fixed") {
            const outside = rect.right < -100 || rect.bottom < -100 || rect.left > window.innerWidth + 100 || rect.top > window.innerHeight + 100;
            if (outside) {
                evidence = { reason: "Positioned outside visible viewport", score: 60 };
            }
        }

        if (evidence && (!best || evidence.score > best.score)) {
            best = evidence;
        }
        current = current.parentElement || current.getRootNode?.().host || null;
    }
    return best;
}

function analyzeHiddenText(el) {
    const hidden = getHiddenEvidence(el);
    if (!hidden) return null;

    // Inspect only bounded direct text nodes. Nested elements are scanned
    // independently, avoiding repeated concatenation of huge descendant trees.
    const textParts = [];
    const childNodes = el.childNodes;
    const childLimit = Math.min(childNodes.length, MAX_DIRECT_TEXT_NODES);
    let collectedLength = 0;
    for (let index = 0; index < childLimit && collectedLength < MAX_TEXT_PER_ELEMENT; index += 1) {
        const node = childNodes[index];
        if (node.nodeType !== Node.TEXT_NODE || typeof node.nodeValue !== "string") continue;
        const remaining = MAX_TEXT_PER_ELEMENT - collectedLength;
        const part = node.nodeValue.slice(0, remaining);
        if (!part.trim()) continue;
        textParts.push(part);
        collectedLength += part.length;
    }
    const text = textParts.join(" ").trim();
    if (!text) return null;

    const instructionMatches = INSTRUCTION_PATTERNS.some(pattern => pattern.test(text));
    const hasInvisibleUnicode = INVISIBLE_UNICODE.test(text);

    const isMicroscopic = typeof hidden.reason === "string" && hidden.reason.startsWith("Microscopic");
    if (!instructionMatches && !hasInvisibleUnicode && !isMicroscopic) {
        return null;
    }

    const instructionRisk = instructionMatches ? 90 : 0;
    const unicodeRisk = hasInvisibleUnicode ? 65 : 0;

    const overallRisk = Math.max(hidden.score, instructionRisk, unicodeRisk);

    const reasons = [hidden.reason];
    if (instructionMatches) reasons.push("Text matches a suspicious instruction pattern");
    if (hasInvisibleUnicode) reasons.push("Potentially suspicious invisible Unicode characters detected");

    return {
        tag: el.tagName.toLowerCase(),
        timestamp: new Date().toISOString(),
        text: text.length > 200 ? text.substring(0, 200) + "..." : text,
        hiddenRisk: hidden.score,
        instructionRisk,
        unicodeRisk,
        overallRisk,
        reasons
    };
}

const observedShadowRoots = new WeakSet();

function observeOpenShadowRoot(shadowRoot) {
    if (!shadowRoot || observedShadowRoots.has(shadowRoot)) return;
    observedShadowRoots.add(shadowRoot);
    const shadowObserver = new MutationObserver(() => scheduleScan());
    shadowObserver.observe(shadowRoot, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
        attributeFilter: ["class", "style", "hidden"]
    });
}

function collectElementsIncludingOpenShadowRoots(root, limit = MAX_SCAN_ELEMENTS) {
    const collected = [];
    const visitedRoots = new Set();
    const pendingRoots = [root];
    let processedRoots = 0;

    while (pendingRoots.length > 0 && collected.length < limit && processedRoots < limit) {
        const currentRoot = pendingRoots.shift();
        if (!currentRoot || visitedRoots.has(currentRoot)) continue;
        visitedRoots.add(currentRoot);
        processedRoots += 1;

        let walker;
        try {
            walker = document.createTreeWalker(currentRoot, NodeFilter.SHOW_ELEMENT);
        } catch {
            continue;
        }

        let element;
        while (collected.length < limit && (element = walker.nextNode())) {
            collected.push(element);
            if (element.shadowRoot && !visitedRoots.has(element.shadowRoot)) {
                observeOpenShadowRoot(element.shadowRoot);
                pendingRoots.push(element.shadowRoot);
            }
        }
    }

    return collected;
}

function scanForHiddenText() {
    const findings = [];
    const seen = new Set();
    const scanRoot = document.body || document.documentElement;
    if (!scanRoot) return findings;

    for (const el of collectElementsIncludingOpenShadowRoots(scanRoot, MAX_SCAN_ELEMENTS)) {
        if (isInsidePanel(el)) continue;
        if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"].includes(el.tagName)) continue;
        if (!hasDirectText(el)) continue;

        const finding = analyzeHiddenText(el);
        if (!finding) continue;

        const key = finding.text + "|" + finding.reasons.join("|");
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push(finding);
        if (findings.length >= 50) break;
    }
    return findings;
}

function collectBoundedPageText(root) {
    if (!root || typeof document.createTreeWalker !== "function") return "";
    let walker;
    try {
        walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    } catch {
        return "";
    }

    const chunks = [];
    let totalLength = 0;
    let visitedNodes = 0;
    let node;

    while (
        visitedNodes < MAX_SCAM_TEXT_NODES &&
        totalLength < MAX_SCAM_TEXT_CHARS &&
        (node = walker.nextNode())
    ) {
        visitedNodes += 1;
        const parent = node.parentElement;
        if (!parent || isInsidePanel(parent)) continue;
        if (parent.closest("script,style,noscript,template,[hidden],[aria-hidden='true']")) continue;
        if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE"].includes(parent.tagName)) continue;

        let current = parent;
        let depth = 0;
        let hidden = false;
        while (current && depth < 20) {
            depth += 1;
            const style = window.getComputedStyle(current);
            if (
                style.display === "none" ||
                style.visibility === "hidden" ||
                style.visibility === "collapse" ||
                parseFloat(style.opacity) < 0.05
            ) {
                hidden = true;
                break;
            }
            current = current.parentElement || current.getRootNode?.().host || null;
        }
        if (hidden) continue;

        const remaining = MAX_SCAM_TEXT_CHARS - totalLength;
        const chunk = (node.nodeValue || "").slice(0, remaining);
        if (!chunk.trim()) continue;
        chunks.push(chunk);
        totalLength += chunk.length;
    }

    return chunks.join(" ");
}

function scanForScamSignals() {
    const analyzer = globalThis.NeoXScamAnalyzer;
    if (!analyzer || typeof analyzer.analyzeScamSignals !== "function") {
        return [];
    }

    const forms = [];
    const formCollection = document.forms || [];
    for (let index = 0; index < formCollection.length && forms.length < MAX_SCAM_FORMS; index += 1) {
        const form = formCollection[index];
        const passwordField = form.querySelector('input[type="password"]');
        if (!passwordField) continue;
        forms.push({
            passwordFieldCount: 1,
            pageUrl: window.location.href,
            actionUrl: form.getAttribute("action") || window.location.href
        });
    }

    return analyzer.analyzeScamSignals({
        visibleText: collectBoundedPageText(document.body || document.documentElement),
        forms
    });
}

function addText(parent, tag, text, styles = {}) {
    const el = document.createElement(tag);
    el.textContent = text;
    Object.assign(el.style, styles);
    parent.appendChild(el);
    return el;
}

function makeBar(parent, label, score, color) {
    const row = document.createElement("div");
    row.style.marginBottom = "12px";

    const heading = document.createElement("div");
    Object.assign(heading.style, { display: "flex", justifyContent: "space-between", gap: "8px", fontSize: "12px", marginBottom: "5px" });
    addText(heading, "span", label);
    addText(heading, "strong", score ? `${score}/100` : "No signal");

    const track = document.createElement("div");
    Object.assign(track.style, { height: "6px", background: "#293449", borderRadius: "6px", overflow: "hidden" });

    const fill = document.createElement("div");
    Object.assign(fill.style, { height: "100%", width: `${score}%`, background: color, borderRadius: "6px" });

    track.appendChild(fill);
    row.append(heading, track);
    parent.appendChild(row);
}

function showWarningPanel(findings) {
    if (isOriginTrusted || isVisitDismissed) {
        hideAllUI();
        return;
    }

    let panel = getUIElement(PANEL_ID);
    const findingsSignature = findings.map(f => f.text + f.overallRisk).join('|');

    if (panel && panel.dataset.findingsSignature === findingsSignature) {
        // Findings haven't changed. Just update visibility safely.
        panel.style.width = isPanelMaximized ? "calc(100vw - 40px)" : "360px";
        panel.style.height = isPanelMaximized ? "calc(100vh - 40px)" : "auto";
        if (isPanelMaximized) {
            panel.style.left = "20px";
            panel.style.top = "20px";
            panel.style.right = "auto";
            panel.style.bottom = "auto";
        } else {
            let savedPX = null;
            let savedPY = null;
            if (savedPX !== null && savedPY !== null) {
                panel.style.left = savedPX + "px";
                panel.style.top = savedPY + "px";
                panel.style.right = "auto";
                panel.style.bottom = "auto";
            } else {
                panel.style.left = "auto";
                panel.style.top = "auto";
                panel.style.right = "20px";
                panel.style.bottom = "20px";
            }
        }
        panel.style.display = isPanelDismissed ? "none" : "flex";
        return;
    }

    if (!panel) {
        panel = document.createElement("div");
        panel.id = PANEL_ID;

        let savedPX = null;
        let savedPY = null;
        let pRight = "20px"; let pBottom = "20px";
        let pLeft = "auto"; let pTop = "auto";
        if (savedPX !== null && savedPY !== null) {
            let px = parseInt(savedPX, 10);
            let py = parseInt(savedPY, 10);
            px = Math.max(0, Math.min(px, window.innerWidth - 100));
            py = Math.max(0, Math.min(py, window.innerHeight - 40));
            pLeft = px + "px";
            pTop = py + "px";
            pRight = "auto";
            pBottom = "auto";
        }

        Object.assign(panel.style, {
            position: "fixed",
            bottom: pBottom,
            right: pRight,
            left: pLeft,
            top: pTop,
            boxSizing: "border-box",
            borderRadius: "12px",
            border: "1px solid #293449",
            background: "#0b1120",
            color: "#f8fafc",
            boxShadow: "0 12px 40px rgba(0,0,0,0.4)",
            fontFamily: "Arial, sans-serif",
            fontSize: "13px",
            pointerEvents: "auto",
            zIndex: "2147483647",
            transition: "width 0.2s, height 0.2s",
            display: "flex",
            flexDirection: "column",
            overflow: "hidden"
        });
        getUIRoot().appendChild(panel);
    }

    panel.style.width = isPanelMaximized ? "calc(100vw - 40px)" : "360px";
    panel.style.maxWidth = "calc(100vw - 32px)";
    panel.style.height = isPanelMaximized ? "calc(100vh - 40px)" : "auto";
    panel.style.maxHeight = "calc(100vh - 40px)";

    if (isPanelMaximized) {
        panel.style.left = "20px";
        panel.style.top = "20px";
        panel.style.right = "auto";
        panel.style.bottom = "auto";
    } else {
        let savedPX = null;
        let savedPY = null;
        if (savedPX !== null && savedPY !== null) {
            panel.style.left = savedPX + "px";
            panel.style.top = savedPY + "px";
            panel.style.right = "auto";
            panel.style.bottom = "auto";
        } else {
            panel.style.left = "auto";
            panel.style.top = "auto";
            panel.style.right = "20px";
            panel.style.bottom = "20px";
        }
    }

    panel.replaceChildren();
    
    if (!isPanelDismissed) {
        panel.style.display = "flex";
    } else {
        panel.style.display = "none";
    }

    // --- TITLE BAR ---
    const titleBar = document.createElement("div");
    Object.assign(titleBar.style, {
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "10px 16px",
        background: "#162137",
        borderBottom: "1px solid #293449",
        flexShrink: "0",
        cursor: isPanelMaximized ? "default" : "move"
    });

    let isPanelDragging = false;
    let panelDragStartX = 0; let panelDragStartY = 0;
    let panelInitialLeft = 0; let panelInitialTop = 0;

    titleBar.addEventListener("pointerdown", (e) => {
        if (isPanelMaximized) return;
        if (e.target.closest("button")) return;
        
        isPanelDragging = false;
        panelDragStartX = e.clientX;
        panelDragStartY = e.clientY;
        const rect = panel.getBoundingClientRect();
        panelInitialLeft = rect.left;
        panelInitialTop = rect.top;
        
        panel.style.right = 'auto';
        panel.style.bottom = 'auto';
        panel.style.left = panelInitialLeft + "px";
        panel.style.top = panelInitialTop + "px";
        panel.style.transition = "none";
        
        titleBar.setPointerCapture(e.pointerId);
    });

    titleBar.addEventListener("pointermove", (e) => {
        if (titleBar.hasPointerCapture(e.pointerId)) {
            const dx = e.clientX - panelDragStartX;
            const dy = e.clientY - panelDragStartY;
            if (Math.abs(dx) > 3 || Math.abs(dy) > 3) isPanelDragging = true;
            if (isPanelDragging) {
                let newLeft = panelInitialLeft + dx;
                let newTop = panelInitialTop + dy;
                newLeft = Math.max(0, Math.min(newLeft, window.innerWidth - 100));
                newTop = Math.max(0, Math.min(newTop, window.innerHeight - 40));
                panel.style.left = newLeft + "px";
                panel.style.top = newTop + "px";
            }
        }
    });

    titleBar.addEventListener("pointerup", (e) => {
        if (isPanelMaximized) return;
        panel.style.transition = "width 0.2s, height 0.2s";
        titleBar.releasePointerCapture(e.pointerId);
        if (isPanelDragging) {
            const rect = panel.getBoundingClientRect();
            /* position remains in memory only */
            /* position remains in memory only */
        }
    });

    const brandArea = document.createElement("div");
    Object.assign(brandArea.style, { display: "flex", alignItems: "center", gap: "8px" });
    
    const brandIcon = document.createElement("span");
    brandIcon.appendChild(createSvgIcon({
        stroke: "#06B6D4",
        strokeWidth: 2.5,
        elements: [{
            tag: "path",
            attributes: { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" }
        }]
    }));
    const brandLabel = document.createElement("span");
    brandLabel.textContent = "NeoX";
    Object.assign(brandLabel.style, { fontWeight: "bold", fontSize: "12px", color: "#E2E8F0", letterSpacing: "0.5px" });
    brandArea.append(brandIcon, brandLabel);
    titleBar.appendChild(brandArea);

    const controls = document.createElement("div");
    Object.assign(controls.style, { display: "flex", gap: "12px", alignItems: "center" });

    const btnStyle = { background: "transparent", border: "none", color: "#94A3B8", cursor: "pointer", display: "flex", alignItems: "center" };

    const btnTrust = document.createElement("button");
    Object.assign(btnTrust.style, btnStyle);
    btnTrust.title = "Trust this website";
    btnTrust.appendChild(createSvgIcon({
        stroke: "#22c55e",
        elements: [
            { tag: "path", attributes: { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" } },
            { tag: "path", attributes: { d: "M9 12l2 2 4-4" } }
        ]
    }));
    btnTrust.addEventListener("click", () => {
        if (typeof chrome === "undefined" || !chrome.storage?.local || !trustUtils) return;
        chrome.storage.local.get(["trusted_origins"], (result) => {
            if (chrome.runtime.lastError) {
                console.warn("NeoX could not read trusted websites:", chrome.runtime.lastError.message);
                return;
            }
            const added = trustUtils.addTrustedOrigin(result.trusted_origins, window.location.origin);
            if (!added.ok) {
                btnTrust.disabled = true;
                btnTrust.title = added.error;
                return;
            }
            if (!added.changed) {
                isOriginTrusted = true;
                hideAllUI();
                return;
            }
            chrome.storage.local.set({ trusted_origins: added.origins }, () => {
                if (chrome.runtime.lastError) {
                    console.warn("NeoX could not save trusted website:", chrome.runtime.lastError.message);
                    return;
                }
                isOriginTrusted = true;
                hideAllUI();
            });
        });
    });

    const btnDismissVisit = document.createElement("button");
    Object.assign(btnDismissVisit.style, btnStyle);
    btnDismissVisit.title = "Dismiss for this visit";
    btnDismissVisit.appendChild(createSvgIcon({
        elements: [
            { tag: "path", attributes: { d: "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" } },
            { tag: "line", attributes: { x1: "1", y1: "1", x2: "23", y2: "23" } }
        ]
    }));
    btnDismissVisit.addEventListener("click", () => {
        isVisitDismissed = true;
        hideAllUI();
    });

    const btnMinimize = document.createElement("button");
    Object.assign(btnMinimize.style, btnStyle);
    btnMinimize.title = "Minimize";
    btnMinimize.appendChild(createSvgIcon({
        elements: [{ tag: "line", attributes: { x1: "5", y1: "12", x2: "19", y2: "12" } }]
    }));
    btnMinimize.addEventListener("click", () => {
        isPanelDismissed = true;
        panel.style.display = "none";
        updateMiniBadge(findings);
        previousFindingCount = findings.length;
    });

    const btnMaximize = document.createElement("button");
    Object.assign(btnMaximize.style, btnStyle);
    btnMaximize.title = isPanelMaximized ? "Restore" : "Maximize";
    btnMaximize.appendChild(createSvgIcon({
        width: 12,
        height: 12,
        elements: isPanelMaximized
            ? [
                { tag: "rect", attributes: { x: "3", y: "3", width: "14", height: "14", rx: "2", ry: "2" } },
                { tag: "path", attributes: { d: "M8 21h11a2 2 0 0 0 2-2v-11" } }
            ]
            : [{ tag: "rect", attributes: { x: "3", y: "3", width: "18", height: "18", rx: "2", ry: "2" } }]
    }));
    btnMaximize.addEventListener("click", () => {
        isPanelMaximized = !isPanelMaximized;
        showWarningPanel(findings);
    });

    const btnClose = document.createElement("button");
    Object.assign(btnClose.style, btnStyle);
    btnClose.title = "Close";
    btnClose.appendChild(createSvgIcon({
        elements: [
            { tag: "line", attributes: { x1: "18", y1: "6", x2: "6", y2: "18" } },
            { tag: "line", attributes: { x1: "6", y1: "6", x2: "18", y2: "18" } }
        ]
    }));
    btnClose.addEventListener("click", () => {
        isPanelDismissed = true;
        panel.style.display = "none";
        updateMiniBadge(findings);
        previousFindingCount = findings.length;
    });

    controls.append(btnTrust, btnDismissVisit, btnMinimize, btnMaximize, btnClose);
    titleBar.appendChild(controls);
    panel.appendChild(titleBar);

    // --- CONTENT AREA ---
    const contentArea = document.createElement("div");
    const hasFindings = findings.length > 0;
    const isHighRisk = hasFindings ? Math.max(...findings.map(f => f.overallRisk)) >= 80 : false;
    
    Object.assign(contentArea.style, {
        padding: "18px",
        overflowY: "auto",
        flexGrow: "1",
        borderLeft: hasFindings ? (isHighRisk ? "4px solid #f43f5e" : "4px solid #f59e0b") : "4px solid #3b82f6"
    });

    const header = document.createElement("div");
    Object.assign(header.style, { display: "flex", alignItems: "center", gap: "10px", marginBottom: "18px" });

    const iconStr = hasFindings ? "!" : "✓";
    const iconBg = hasFindings ? (isHighRisk ? "#3b1720" : "#3b2e17") : "#172f3b";
    const iconColor = hasFindings ? (isHighRisk ? "#fb7185" : "#fbbf24") : "#60a5fa";
    
    const icon = addText(header, "div", iconStr, { width: "38px", height: "38px", display: "flex", alignItems: "center", justifyContent: "center", borderRadius: "9px", background: iconBg, color: iconColor, fontWeight: "bold", fontSize: "22px", flexShrink: "0" });

    const brand = document.createElement("div");
    addText(brand, "div", hasFindings ? "THREAT DETECTED" : "NO THREATS DETECTED", { fontSize: "16px", fontWeight: "bold", color: hasFindings ? "white" : "#e2e8f0" });
    addText(brand, "div", "HEURISTIC SCANNER RESULTS", { marginTop: "4px", fontSize: "9px", letterSpacing: "1px", color: "#94a3b8" });
    header.append(icon, brand);

    const badgeText = hasFindings ? "ALERT" : "SAFE";
    const badgeBg = hasFindings ? (isHighRisk ? "#4c1726" : "#4c3a17") : "#173b4c";
    const badgeColor = hasFindings ? (isHighRisk ? "#fda4af" : "#fde68a") : "#93c5fd";
    const badge = addText(header, "div", badgeText, { marginLeft: "auto", padding: "5px 7px", borderRadius: "5px", background: badgeBg, color: badgeColor, fontSize: "10px", fontWeight: "bold" });
    contentArea.appendChild(header);

    const averageLabel = document.createElement("div");
    Object.assign(averageLabel.style, { borderTop: "1px solid #293449", paddingTop: "14px", marginBottom: "8px", color: "#94a3b8", fontSize: "10px", letterSpacing: "1px" });
    averageLabel.textContent = "OVERALL RISK SCORE";
    contentArea.appendChild(averageLabel);

    const overallScore = findings.length > 0 ? Math.max(...findings.map(f => f.overallRisk)) : 0;
    const scoreRow = document.createElement("div");
    Object.assign(scoreRow.style, { display: "flex", alignItems: "baseline", gap: "5px", marginBottom: "8px" });
    let scoreColor = "#60a5fa"; // blue for 0
    if (overallScore >= 80) scoreColor = "#fb7185";
    else if (overallScore > 0) scoreColor = "#fbbf24";
    
    addText(scoreRow, "span", String(overallScore), { fontSize: "38px", fontWeight: "bold", color: scoreColor });
    addText(scoreRow, "span", "/100", { color: "#94a3b8", fontSize: "14px" });
    contentArea.appendChild(scoreRow);

    const overallTrack = document.createElement("div");
    Object.assign(overallTrack.style, { height: "7px", borderRadius: "8px", background: "#293449", overflow: "hidden", marginBottom: "10px" });
    const overallFill = document.createElement("div");
    
    let trackFillColor = "#3b82f6";
    if (overallScore >= 80) trackFillColor = "#f43f5e";
    else if (overallScore > 0) trackFillColor = "#f59e0b";
    
    Object.assign(overallFill.style, { height: "100%", width: `${Math.max(overallScore, 1)}%`, borderRadius: "8px", background: trackFillColor });
    overallTrack.appendChild(overallFill);
    contentArea.appendChild(overallTrack);

    addText(contentArea, "div", `${findings.length} suspicious hidden text finding(s)`, { color: "#cbd5e1", fontSize: "12px", marginBottom: "16px" });

    addText(contentArea, "div", "RISK BREAKDOWN", { paddingTop: "14px", borderTop: "1px solid #293449", marginBottom: "12px", color: "#94a3b8", fontSize: "10px", letterSpacing: "1px" });
    
    const highestHidden = findings.length > 0 ? Math.max(...findings.map(f => f.hiddenRisk)) : 0;
    const highestInstruction = findings.length > 0 ? Math.max(...findings.map(f => f.instructionRisk)) : 0;
    const highestUnicode = findings.length > 0 ? Math.max(...findings.map(f => f.unicodeRisk)) : 0;

    makeBar(contentArea, "Hidden-text risk", highestHidden, "#f59e0b");
    makeBar(contentArea, "Suspicious-instruction risk", highestInstruction, "#f43f5e");
    makeBar(contentArea, "Invisible Unicode signal", highestUnicode, "#a78bfa");

    if (hasFindings) {
        addText(contentArea, "div", "WHY WAS THIS FLAGGED?", { paddingTop: "8px", borderTop: "1px solid #293449", marginBottom: "12px", color: "#94a3b8", fontSize: "10px", letterSpacing: "1px" });
    }

    findings.forEach((finding, index) => {
        const card = document.createElement("div");
        Object.assign(card.style, { padding: "12px", marginBottom: "10px", borderRadius: "8px", border: "1px solid #293449", background: "#111b2c" });

        const title = document.createElement("div");
        Object.assign(title.style, { display: "flex", justifyContent: "space-between", gap: "8px", marginBottom: "10px", fontWeight: "bold" });
        const titleLabel = document.createElement("span");
        titleLabel.textContent = `Finding ${index + 1} \u00B7 <${finding.tag}>`;
        title.appendChild(titleLabel);
        addText(title, "span", `${finding.overallRisk}/100`, { color: finding.overallRisk >= 80 ? "#fb7185" : "#fbbf24", whiteSpace: "nowrap" });
        card.appendChild(title);

        finding.reasons.forEach(reason => {
            addText(card, "div", `• ${reason}`, { color: "#cbd5e1", fontSize: "12px", lineHeight: "1.5", marginBottom: "6px" });
        });

        const toggle = document.createElement("button");
        toggle.textContent = "View suspicious payload";
        Object.assign(toggle.style, { marginTop: "8px", padding: "7px 9px", background: "#263449", color: "#f8fafc", border: "1px solid #475569", borderRadius: "5px", cursor: "pointer", fontSize: "11px" });

        const preview = document.createElement("pre");
        preview.textContent = finding.text;
        Object.assign(preview.style, { display: "none", whiteSpace: "pre-wrap", overflowWrap: "anywhere", padding: "10px", borderRadius: "6px", background: "#301923", color: "#fda4af", fontSize: "12px", marginTop: "10px" });

        toggle.addEventListener("click", () => {
            const opening = preview.style.display === "none";
            preview.style.display = opening ? "block" : "none";
            toggle.textContent = opening ? "Hide suspicious payload" : "View suspicious payload";
        });
        card.append(toggle, preview);

        const reportButton = document.createElement("button");
        reportButton.textContent = "Generate finding report";
        Object.assign(reportButton.style, { display: "block", marginTop: "10px", padding: "8px 10px", background: "#163b4a", color: "#f8fafc", border: "1px solid #28708a", borderRadius: "5px", cursor: "pointer", fontSize: "11px" });

        const reportArea = document.createElement("div");
        reportArea.style.display = "none";
        reportArea.style.marginTop = "10px";

        const reportText = [
            "NEOX - FINDING REPORT",
            "================================",
            `Timestamp (UTC): ${finding.timestamp}`,
            `Risk score: ${finding.overallRisk}/100`,
            `HTML element: <${finding.tag}>`,
            "",
            "RISK SIGNALS",
            `Hidden-text score: ${finding.hiddenRisk}/100`,
            `Suspicious-instruction score: ${finding.instructionRisk}/100`,
            `Invisible-Unicode score: ${finding.unicodeRisk}/100`,
            "",
            "DETECTION REASONS",
            ...finding.reasons.map(reason => `- ${reason}`),
            "",
            "EVIDENCE PREVIEW",
            finding.text,
            "",
            "Note: Heuristic detection is not proof of malicious activity."
        ].join("\n");

        const reportBox = document.createElement("textarea");
        reportBox.value = reportText;
        reportBox.readOnly = true;
        reportBox.setAttribute("aria-label", "Finding report");
        Object.assign(reportBox.style, { display: "block", width: "100%", minHeight: "220px", boxSizing: "border-box", padding: "9px", background: "#080d18", color: "#e2e8f0", border: "1px solid #475569", borderRadius: "5px", fontSize: "11px", lineHeight: "1.5", resize: "vertical" });

        const copyButton = document.createElement("button");
        copyButton.textContent = "Copy report";
        Object.assign(copyButton.style, { marginTop: "8px", padding: "8px 10px", background: "#166534", color: "#ffffff", border: "1px solid #22c55e", borderRadius: "5px", cursor: "pointer", fontSize: "11px" });

        const copyStatus = document.createElement("div");
        copyStatus.setAttribute("role", "status");
        copyStatus.style.marginTop = "6px";
        copyStatus.style.color = "#cbd5e1";
        copyStatus.style.fontSize = "11px";

        copyButton.addEventListener("click", async () => {
            try {
                if (navigator.clipboard && window.isSecureContext) {
                    await navigator.clipboard.writeText(reportBox.value);
                    copyStatus.textContent = "Report copied successfully.";
                } else {
                    throw new Error("Clipboard API unavailable");
                }
            } catch {
                reportBox.focus();
                reportBox.select();
                const copied = document.execCommand("copy");
                copyStatus.textContent = copied ? "Report copied successfully." : "Automatic copy unavailable. Select the report text and copy it manually.";
            }
        });

        reportButton.addEventListener("click", () => {
            const opening = reportArea.style.display === "none";
            reportArea.style.display = opening ? "block" : "none";
            reportButton.textContent = opening ? "Hide finding report" : "Generate finding report";
        });

        reportArea.append(reportBox, copyButton, copyStatus);
        card.append(reportButton, reportArea);
        contentArea.appendChild(card);
    });

    if (hasFindings) {
        const footer = document.createElement("div");
        Object.assign(footer.style, { color: "#94a3b8", fontSize: "10px", lineHeight: "1.5", margin: "12px 0" });
        footer.textContent = "Scores are heuristic indicators, not proof of malicious activity.";
        contentArea.appendChild(footer);
    }

    const trustSection = document.createElement("div");
    Object.assign(trustSection.style, { marginTop: "24px", paddingTop: "14px", borderTop: "1px solid #293449" });
    addText(trustSection, "div", "TRUSTED WEBSITES", { marginBottom: "8px", color: "#94a3b8", fontSize: "10px", letterSpacing: "1px" });
    const trustList = document.createElement("div");
    trustSection.appendChild(trustList);

    function renderTrustList() {
        if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
            chrome.storage.local.get(["trusted_origins"], (result) => {
                const list = normalizeTrustedOrigins(result.trusted_origins);
                trustList.replaceChildren();
                if (list.length === 0) {
                    addText(trustList, "div", "No websites are currently trusted.", { color: "#cbd5e1", fontSize: "11px" });
                } else {
                    list.forEach(origin => {
                        const row = document.createElement("div");
                        Object.assign(row.style, { display: "flex", justifyContent: "space-between", alignItems: "center", background: "#111b2c", padding: "6px 10px", marginBottom: "4px", borderRadius: "4px", border: "1px solid #293449", fontSize: "11px" });
                        addText(row, "span", origin, { color: "#e2e8f0" });
                        const btnRemove = document.createElement("button");
                        btnRemove.textContent = "Remove";
                        Object.assign(btnRemove.style, { background: "#4c1726", color: "#fb7185", border: "none", borderRadius: "3px", padding: "3px 6px", cursor: "pointer", fontSize: "10px" });
                        btnRemove.addEventListener("click", () => {
                            const newList = trustUtils
                                ? trustUtils.removeTrustedOrigin(list, origin)
                                : normalizeTrustedOrigins(list).filter(o => o !== origin);
                            chrome.storage.local.set({ trusted_origins: newList }, () => {
                                if (chrome.runtime.lastError) {
                                    console.warn("NeoX could not update trusted websites:", chrome.runtime.lastError.message);
                                    return;
                                }
                                if (origin === window.location.origin) isOriginTrusted = false;
                                renderTrustList();
                                if (origin === window.location.origin) scheduleScan();
                            });
                        });
                        row.appendChild(btnRemove);
                        trustList.appendChild(row);
                    });
                }
            });
        }
    }
    renderTrustList();
    contentArea.appendChild(trustSection);

    panel.dataset.findingsSignature = findingsSignature;
    panel.appendChild(contentArea);
}

function runScanner() {
    lastScanAt = Date.now();
    let findings = [];
    let scannerError = false;

    try {
        findings = scanForHiddenText();
    } catch (e) {
        console.error("NeoX Scanner Error:", e);
        scannerError = true;
    }

    const panel = getUIElement(PANEL_ID);

    if (scannerError) {
        if (panel) panel.style.display = "none";
        // Call updateMiniBadge with a special error flag
        updateMiniBadge([], true);
        return;
    }

    if (findings.length > 0 || (panel && panel.style.display === "flex")) {
        showWarningPanel(findings);
    } else {
        if (panel) panel.style.display = "none";
    }

    updateMiniBadge(findings, false);
    previousFindingCount = findings.length;
}

function scheduleScan() {
    // Throttle rather than debounce: constantly mutating pages must not be
    // able to postpone rescanning forever.
    if (scanTimer !== null) return;
    const elapsed = Date.now() - lastScanAt;
    const delay = Math.max(0, MIN_SCAN_INTERVAL_MS - elapsed);
    scanTimer = setTimeout(() => {
        scanTimer = null;
        runScanner();
    }, delay);
}

function isInsidePanel(node) {
    const el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
    if (!el) return false;
    if (uiHost && (el === uiHost || uiHost.contains(el))) return true;
    return Boolean(
        el.id === PANEL_ID ||
        el.id === MINI_BADGE_ID ||
        el.closest?.("#" + PANEL_ID) ||
        el.closest?.("#" + MINI_BADGE_ID)
    );
}

function closeNavigationPrompt() {
    if (navigationPrompt?.isConnected) navigationPrompt.remove();
    navigationPrompt = null;
}

function showNavigationPrompt({ title, message, hardBlock = false, onContinue = null }) {
    closeNavigationPrompt();

    const panel = document.createElement("section");
    panel.setAttribute("role", "alertdialog");
    panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "neox-navigation-title");
    Object.assign(panel.style, {
        position: "fixed",
        right: "20px",
        top: "20px",
        width: "min(420px, calc(100vw - 40px))",
        maxHeight: "calc(100vh - 40px)",
        overflow: "auto",
        padding: "18px",
        border: "1px solid #b45309",
        borderRadius: "14px",
        background: "#111827",
        color: "#f9fafb",
        boxShadow: "0 18px 55px rgba(0,0,0,.55)",
        font: "14px/1.5 Arial, sans-serif",
        pointerEvents: "auto",
        zIndex: "2147483647"
    });

    const heading = document.createElement("h2");
    heading.id = "neox-navigation-title";
    heading.textContent = title;
    Object.assign(heading.style, {
        margin: "0 0 8px",
        fontSize: "17px",
        color: "#fbbf24"
    });

    const description = document.createElement("p");
    description.textContent = message;
    Object.assign(description.style, {
        margin: "0 0 14px",
        whiteSpace: "pre-line",
        overflowWrap: "anywhere"
    });

    const actions = document.createElement("div");
    Object.assign(actions.style, {
        display: "flex",
        flexWrap: "wrap",
        gap: "8px",
        justifyContent: "flex-end"
    });

    const stay = document.createElement("button");
    stay.type = "button";
    stay.textContent = hardBlock ? "Close warning" : "Stay on this page";
    Object.assign(stay.style, {
        border: "1px solid #475569",
        borderRadius: "8px",
        padding: "9px 12px",
        background: "#1f2937",
        color: "#f9fafb",
        cursor: "pointer",
        fontWeight: "600"
    });
    stay.addEventListener("click", closeNavigationPrompt);
    actions.appendChild(stay);

    if (!hardBlock && typeof onContinue === "function") {
        const proceed = document.createElement("button");
        proceed.type = "button";
        proceed.textContent = "Continue anyway";
        Object.assign(proceed.style, {
            border: "1px solid #b45309",
            borderRadius: "8px",
            padding: "9px 12px",
            background: "#78350f",
            color: "#fff7ed",
            cursor: "pointer",
            fontWeight: "700"
        });
        proceed.addEventListener("click", () => {
            closeNavigationPrompt();
            onContinue();
        });
        actions.appendChild(proceed);
    }

    panel.append(heading, description, actions);
    getUIRoot().appendChild(panel);
    navigationPrompt = panel;
    stay.focus();
}

function getAnchorFromEvent(event) {
    const path = typeof event.composedPath === "function"
        ? event.composedPath()
        : [event.target];

    for (const item of path) {
        if (!(item instanceof Element)) continue;
        if (item.matches("a[href], area[href]")) return item;
        const anchor = item.closest("a[href], area[href]");
        if (anchor) return anchor;
    }
    return null;
}

function handleProtectedLinkClick(event) {
    if (!navigationProtectionEnabled || !browserGuard || event.defaultPrevented ||
        event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
    }

    const anchor = getAnchorFromEvent(event);
    if (!anchor || isInsidePanel(anchor)) return;

    const rawHref = anchor.getAttribute("href") || "";
    const rawTarget = anchor.getAttribute("target") || "";
    const approved = approvedAnchors.get(anchor);
    if (approved) {
        approvedAnchors.delete(anchor);
        if (
            approved.expiresAt >= Date.now() &&
            approved.href === rawHref &&
            approved.target === rawTarget
        ) return;
    }

    const result = browserGuard.inspectLinkTarget(rawHref, window.location.href);
    if (!result.shouldWarn) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const details = [
        result.targetHost ? "Destination: " + result.targetHost : "",
        "Local risk score: " + (result.riskScore ?? "not scored"),
        ...(result.signals || []).map(signal => "• " + signal.title)
    ].filter(Boolean).join("\n");

    showNavigationPrompt({
        title: result.hardBlock ? "NeoX blocked an unsafe link" : "Check this link before continuing",
        message: details + (result.hardBlock
            ? "\nThis link uses a dangerous URL scheme and cannot be opened."
            : "\nThis is a local heuristic, not a live reputation check. Continue only if you independently trust the destination."),
        hardBlock: result.hardBlock,
        onContinue: result.hardBlock ? null : () => {
            if (
                !anchor.isConnected ||
                anchor.getAttribute("href") !== rawHref ||
                (anchor.getAttribute("target") || "") !== rawTarget
            ) {
                showNavigationPrompt({
                    title: "Link changed while the warning was open",
                    message: "The destination or target changed after NeoX inspected it. Click the link again to run a new check.",
                    hardBlock: true
                });
                return;
            }
            approvedAnchors.set(anchor, {
                href: rawHref,
                target: rawTarget,
                expiresAt: Date.now() + 1500
            });
            anchor.click();
            queueMicrotask(() => {
                const current = approvedAnchors.get(anchor);
                if (current?.href === rawHref) approvedAnchors.delete(anchor);
            });
        }
    });
}

function handleProtectedFormSubmit(event) {
    if (!navigationProtectionEnabled || !browserGuard || event.defaultPrevented) return;
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || isInsidePanel(form)) return;

    const submitter = event.submitter instanceof HTMLElement ? event.submitter : null;
    const hasPassword = Boolean(form.querySelector('input[type="password"]'));
    const actionUrl = submitter?.formAction || form.action || window.location.href;
    const method = (submitter?.formMethod || form.method || "get").toLowerCase();

    const approved = approvedForms.get(form);
    if (approved) {
        approvedForms.delete(form);
        if (
            approved.expiresAt >= Date.now() &&
            approved.actionUrl === actionUrl &&
            approved.method === method &&
            approved.hasPassword === hasPassword
        ) {
            return;
        }
    }

    const result = browserGuard.inspectFormSubmission({
        pageUrl: window.location.href,
        actionUrl,
        method,
        hasPassword
    });
    if (!result.shouldWarn) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    showNavigationPrompt({
        title: result.hardBlock
            ? "NeoX stopped an unsafe password submission"
            : "Review this password submission",
        message: result.message + (result.hardBlock
            ? "\nThis submission is blocked because it could expose account credentials."
            : "\nSome identity providers legitimately receive credentials from another origin. Verify the destination before continuing."),
        hardBlock: result.hardBlock,
        onContinue: result.hardBlock ? null : () => {
            const currentActionUrl = submitter?.formAction || form.action || window.location.href;
            const currentMethod = (submitter?.formMethod || form.method || "get").toLowerCase();
            const currentHasPassword = Boolean(form.querySelector('input[type="password"]'));
            if (
                !form.isConnected ||
                currentActionUrl !== actionUrl ||
                currentMethod !== method ||
                currentHasPassword !== hasPassword
            ) {
                showNavigationPrompt({
                    title: "Form changed while the warning was open",
                    message: "NeoX detected a change to the form destination, method or password fields. Submit again to run a fresh check.",
                    hardBlock: true
                });
                return;
            }
            approvedForms.set(form, {
                actionUrl,
                method,
                hasPassword,
                expiresAt: Date.now() + 1500
            });
            try {
                if (typeof form.requestSubmit !== "function") {
                    approvedForms.delete(form);
                    showNavigationPrompt({
                        title: "Submission could not be resumed safely",
                        message: "Your browser does not support safe resubmission through NeoX. Verify the destination before submitting manually.",
                        hardBlock: true
                    });
                    return;
                }
                if (submitter) form.requestSubmit(submitter);
                else form.requestSubmit();
                queueMicrotask(() => approvedForms.delete(form));
            } catch {
                approvedForms.delete(form);
                showNavigationPrompt({
                    title: "Submission could not be resumed safely",
                    message: "NeoX could not resume this form. Verify the destination before submitting manually.",
                    hardBlock: true
                });
            }
        }
    });
}

document.addEventListener("click", handleProtectedLinkClick, true);
document.addEventListener("submit", handleProtectedFormSubmit, true);

setTimeout(runScanner, 1000);

const observer = new MutationObserver(mutations => {
    const mutationLimit = Math.min(mutations.length, MAX_OBSERVER_MUTATIONS);
    let shouldScan = mutations.length > MAX_OBSERVER_MUTATIONS;

    for (let mutationIndex = 0; mutationIndex < mutationLimit && !shouldScan; mutationIndex += 1) {
        const mutation = mutations[mutationIndex];
        if (isInsidePanel(mutation.target)) continue;
        if (mutation.type === "attributes" || mutation.type === "characterData") {
            shouldScan = true;
            break;
        }

        const changedNodes = mutation.addedNodes;
        const removedNodes = mutation.removedNodes;
        if (changedNodes.length + removedNodes.length > MAX_MUTATION_NODES) {
            shouldScan = true;
            break;
        }

        for (const nodes of [changedNodes, removedNodes]) {
            for (let nodeIndex = 0; nodeIndex < nodes.length; nodeIndex += 1) {
                if (!isInsidePanel(nodes[nodeIndex])) {
                    shouldScan = true;
                    break;
                }
            }
            if (shouldScan) break;
        }
    }

    if (shouldScan) scheduleScan();
});

observer.observe(document.body || document.documentElement, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["class", "style", "hidden"]
});

// Reattach the closed UI host if a page removes it. The page cannot reach the
// closed shadow tree, but it can still remove the host element itself.
const uiHostGuard = new MutationObserver(() => {
    if (uiHost && !uiHost.isConnected) {
        enforceUIHostStyles(uiHost);
        (document.documentElement || document.body).appendChild(uiHost);
    }
});
uiHostGuard.observe(document.documentElement, { childList: true, subtree: true });


/**
 * Extension-page bridge for the existing local AI Sentinel scanner.
 * The result stays in the extension messaging channel; it is not persisted.
 */
function isTrustedNeoXExtensionPage(sender) {
    return Boolean(
        globalThis.NeoXTrustUtils?.isTrustedExtensionPage(
            sender,
            chrome.runtime.id,
            ["/popup.html", "/options.html"]
        )
    );
}

if (typeof chrome !== "undefined" && chrome.runtime?.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
        if (
            !isTrustedNeoXExtensionPage(sender) ||
            message?.type !== "NEOX_SCAN_PAGE"
        ) {
            return false;
        }

        chrome.storage.local.get(["neoXSettings"], (stored) => {
            if (chrome.runtime.lastError) {
                sendResponse({ ok: false, error: "NeoX could not read its local scan settings." });
                return;
            }

            if (stored.neoXSettings?.pageScanEnabled === false) {
                sendResponse({ ok: false, error: "Manual AI Sentinel scans are disabled in NeoX Settings." });
                return;
            }

            try {
                const hiddenFindings = scanForHiddenText().slice(0, 20).map((finding) => ({
                    tag: finding.tag,
                    hiddenRisk: finding.hiddenRisk,
                    instructionRisk: finding.instructionRisk,
                    unicodeRisk: finding.unicodeRisk,
                    overallRisk: finding.overallRisk,
                    reasons: Array.isArray(finding.reasons) ? finding.reasons.slice(0, 5) : [],
                    category: "ai-sentinel"
                }));
                const scamFindings = scanForScamSignals().slice(0, 10).map((finding) => ({
                    id: finding.id,
                    title: finding.title,
                    detail: finding.detail,
                    severity: finding.severity,
                    source: finding.source,
                    category: "scamshield"
                }));

                sendResponse({ ok: true, findings: [...hiddenFindings, ...scamFindings].slice(0, 25) });
            } catch (error) {
                console.error("NeoX AI Sentinel page scan failed:", error);
                sendResponse({ ok: false, error: "The local page scan could not complete." });
            }
        });

        return true;
    });
}
