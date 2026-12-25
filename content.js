(function () {
  "use strict";
  if (window.__NEOX_BOOTSTRAPPED__) return;
  window.__NEOX_BOOTSTRAPPED__ = true;

  const CORE = window.NeoXCore;
  const MAX_ELEMENTS = 5000;
  const MAX_FINDINGS = 40;
  const MAX_LINKS = 600;
  const UI_HOST_ID = "neox-security-surface";
  let scanTimer = null;
  let lastSignature = "";
  let latestFindings = [];
  let isPanelOpen = false;

  function addFinding(list, finding) {
    if (!finding || list.length >= MAX_FINDINGS) return;
    const key = [finding.category, finding.title, finding.evidence].join("|");
    if (list.some(item => [item.category, item.title, item.evidence].join("|") === key)) return;
    list.push(finding);
  }

  function getVisibilityEvidence(element) {
    let node = element;
    while (node && node !== document.documentElement) {
      if (node.id === UI_HOST_ID || (node.closest && node.closest("#" + UI_HOST_ID))) return null;
      let style;
      try { style = window.getComputedStyle(node); } catch (_) { break; }
      const rect = node.getBoundingClientRect();
      if (style.display === "none") return "CSS display:none";
      if (style.visibility === "hidden" || style.visibility === "collapse") return "CSS visibility:" + style.visibility;
      if (Number.parseFloat(style.opacity) < 0.05) return "near-zero opacity";
      if (Number.parseFloat(style.fontSize) < 2) return "microscopic font size";
      if (style.position === "absolute" || style.position === "fixed") {
        const outside = rect.right < -100 || rect.bottom < -100 || rect.left > window.innerWidth + 100 || rect.top > window.innerHeight + 100;
        if (outside) return "positioned outside the visible viewport";
      }
      node = node.parentElement;
    }
    return null;
  }

  function directText(element) {
    let result = "";
    for (const child of element.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) result += " " + (child.nodeValue || "");
    }
    return result.trim().slice(0, 5000);
  }

  function analyzeForms(findings) {
    const forms = document.forms;
    for (let index = 0; index < forms.length && index < 150; index += 1) {
      const form = forms[index];
      const passwordField = form.querySelector('input[type="password"]');
      if (!passwordField) continue;

      let destination;
      try {
        destination = new URL(form.getAttribute("action") || location.href, location.href);
      } catch (_) {
        continue;
      }

      if (location.protocol === "http:" && location.hostname !== "localhost" && location.hostname !== "127.0.0.1") {
        addFinding(findings, CORE.makeFinding(
          "credential-security", "Password form on an unencrypted page", "high", 88, 0.94,
          "A password field is present on an HTTP page. NeoX did not read the field value.",
          "Do not enter credentials. Use the organization's official HTTPS website."
        ));
      } else if (destination.origin !== location.origin) {
        addFinding(findings, CORE.makeFinding(
          "credential-security", "Password form submits to another origin", "medium", 69, 0.68,
          "The form action points to " + destination.origin + ". Federated login can be legitimate, so this is a caution signal rather than proof of fraud.",
          "Verify that this cross-origin sign-in is expected before entering credentials."
        ));
      }
    }
  }

  function analyzeLinks(findings) {
    const links = document.links;
    const limit = Math.min(links.length, MAX_LINKS);
    const domainPattern = /(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}/i;
    for (let index = 0; index < limit && findings.length < MAX_FINDINGS; index += 1) {
      const anchor = links[index];
      const label = (anchor.innerText || anchor.textContent || "").trim().slice(0, 180);
      if (!label || !anchor.href) continue;
      const match = label.match(domainPattern);
      if (!match) continue;
      const displayed = match[0].replace(/^https?:\/\//i, "").replace(/\/$/, "").toLowerCase();
      let target;
      try { target = new URL(anchor.href).hostname.toLowerCase(); } catch (_) { continue; }
      const normalizedDisplayed = displayed.replace(/^www\\./, "");
      const normalizedTarget = target.replace(/^www\\./, "");
      const sameVisibleSite = normalizedDisplayed === normalizedTarget ||
        normalizedTarget.endsWith("." + normalizedDisplayed) ||
        normalizedDisplayed.endsWith("." + normalizedTarget);
      if (!sameVisibleSite) {
        addFinding(findings, CORE.makeFinding(
          "link-mismatch", "Displayed link differs from destination", "medium", 66, 0.71,
          "The visible text suggests " + displayed + " but the link destination is " + target + ".",
          "Inspect the real destination before opening the link."
        ));
      }
    }
  }

  function scanDocument() {
    const findings = [];
    for (const item of CORE.analyzeUrl(location.href)) addFinding(findings, item);

    if (document.body) {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT);
      let current;
      let scanned = 0;
      while ((current = walker.nextNode()) && scanned < MAX_ELEMENTS && findings.length < MAX_FINDINGS) {
        scanned += 1;
        if (["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "PATH"].includes(current.tagName)) continue;
        if (current.id === UI_HOST_ID || (current.closest && current.closest("#" + UI_HOST_ID))) continue;
        const text = directText(current);
        if (!text) continue;
        const hidden = getVisibilityEvidence(current);
        const textFindings = CORE.analyzeText(text, hidden);
        for (const finding of textFindings) addFinding(findings, finding);
      }
      analyzeForms(findings);
      analyzeLinks(findings);
      const visibleText = (document.body.innerText || "").slice(0, 12000);
      for (const finding of CORE.analyzeScamText(visibleText)) addFinding(findings, finding);
    }

    latestFindings = findings.slice(0, MAX_FINDINGS);
    renderSecuritySurface(latestFindings);
    const signature = JSON.stringify(latestFindings);
    if (signature !== lastSignature) {
      lastSignature = signature;
      chrome.runtime.sendMessage({
        type: "NEOX_REPORT",
        url: location.href,
        title: document.title,
        findings: latestFindings
      }).catch(() => {});
    }
    return {
      origin: location.origin,
      scannedAt: new Date().toISOString(),
      findings: latestFindings,
      summary: CORE.summarize(latestFindings)
    };
  }

  function renderSecuritySurface(findings) {
    let host = document.getElementById(UI_HOST_ID);
    if (!findings.length) {
      if (host) host.remove();
      return;
    }
    if (!host) {
      host = document.createElement("div");
      host.id = UI_HOST_ID;
      host.style.cssText = "all:initial;position:fixed;z-index:2147483647;right:18px;bottom:18px;";
      document.documentElement.appendChild(host);
      host.attachShadow({ mode: "open" });
    }

    const shadow = host.shadowRoot;
    shadow.replaceChildren();
    const style = document.createElement("style");
    style.textContent = ":host{all:initial}*{box-sizing:border-box;font-family:Arial,sans-serif}button{font:inherit;cursor:pointer}.pill{border:1px solid #7f1d1d;background:#180d12;color:#fff;padding:10px 13px;border-radius:999px;box-shadow:0 8px 30px #0007;display:flex;gap:9px;align-items:center;font-size:12px;font-weight:700}.dot{width:9px;height:9px;border-radius:50%;background:#fb7185}.panel{width:320px;max-width:calc(100vw - 32px);margin-bottom:9px;border:1px solid #334155;background:#0b1220;color:#e2e8f0;border-radius:12px;box-shadow:0 12px 42px #0009;overflow:hidden}.head{padding:12px 14px;background:#111c2d;display:flex;justify-content:space-between;align-items:center;font-weight:700;font-size:13px}.body{padding:12px;max-height:260px;overflow:auto}.item{padding:10px;border:1px solid #334155;border-radius:8px;margin-bottom:8px}.item strong{font-size:12px;display:block;margin-bottom:5px}.item p{font-size:11px;line-height:1.45;color:#cbd5e1;margin:0}.actions{display:flex;gap:8px;padding:10px 12px;border-top:1px solid #334155}.actions button,.close{border:1px solid #475569;background:#1e293b;color:#e2e8f0;border-radius:6px;padding:7px 9px;font-size:11px}.close{padding:3px 8px}.sev{color:#fda4af;font-size:10px;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px}";
    shadow.appendChild(style);

    const wrapper = document.createElement("div");
    if (isPanelOpen) {
      const panel = document.createElement("section");
      panel.className = "panel";
      const head = document.createElement("div");
      head.className = "head";
      const title = document.createElement("span");
      title.textContent = "NeoX security findings";
      const close = document.createElement("button");
      close.className = "close";
      close.textContent = "Close";
      close.addEventListener("click", () => { isPanelOpen = false; renderSecuritySurface(latestFindings); });
      head.append(title, close);
      const body = document.createElement("div");
      body.className = "body";
      findings.slice(0, 5).forEach(finding => {
        const card = document.createElement("div");
        card.className = "item";
        const severity = document.createElement("div");
        severity.className = "sev";
        severity.textContent = finding.severity;
        const label = document.createElement("strong");
        label.textContent = finding.title;
        const detail = document.createElement("p");
        detail.textContent = finding.evidence;
        card.append(severity, label, detail);
        body.appendChild(card);
      });
      const actions = document.createElement("div");
      actions.className = "actions";
      const dashboard = document.createElement("button");
      dashboard.textContent = "Open full dashboard";
      dashboard.addEventListener("click", () => chrome.runtime.sendMessage({ type: "NEOX_OPEN_DASHBOARD" }));
      actions.appendChild(dashboard);
      panel.append(head, body, actions);
      wrapper.appendChild(panel);
    }

    const pill = document.createElement("button");
    pill.className = "pill";
    const dot = document.createElement("span");
    dot.className = "dot";
    const label = document.createElement("span");
    label.textContent = "NeoX found " + findings.length + " signal" + (findings.length === 1 ? "" : "s");
    pill.append(dot, label);
    pill.addEventListener("click", () => { isPanelOpen = !isPanelOpen; renderSecuritySurface(latestFindings); });
    wrapper.appendChild(pill);
    shadow.appendChild(wrapper);
  }

  function scheduleScan() {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      try { scanDocument(); } catch (error) { console.warn("NeoX page scan failed:", error); }
    }, 450);
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || message.type !== "NEOX_GET_STATUS") return;
    try {
      sendResponse({ ok: true, data: scanDocument() });
    } catch (error) {
      sendResponse({ ok: false, error: "Page scan unavailable." });
    }
    return false;
  });

  try {
    scanDocument();
    const observer = new MutationObserver(mutations => {
      const relevant = mutations.some(mutation => {
        const target = mutation.target && (mutation.target.nodeType === Node.ELEMENT_NODE ? mutation.target : mutation.target.parentElement);
        return !target || !(target.id === UI_HOST_ID || (target.closest && target.closest("#" + UI_HOST_ID)));
      });
      if (relevant) scheduleScan();
    });
    if (document.documentElement) {
      observer.observe(document.documentElement, {
        subtree: true,
        childList: true,
        characterData: true,
        attributes: true,
        attributeFilter: ["class", "style", "hidden", "href", "action"]
      });
    }
  } catch (error) {
    console.warn("NeoX initialization failed:", error);
  }
})();