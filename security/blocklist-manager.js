import {
  normalizeDomain,
  chooseRuleId,
  isNeoXRuleId,
  buildBlockRule,
  MAX_BLOCKED_DOMAINS
} from "./domain-blocklist.js";

/**
 * Creates a testable domain blocklist manager around injected storage/DNR APIs.
 * Operations are serialized so concurrent popup requests cannot race each other.
 */
export function createBlocklistManager({ storage, dnr, now = () => new Date().toISOString() }) {
  if (!storage || typeof storage.get !== "function" || typeof storage.set !== "function") {
    throw new TypeError("A compatible storage adapter is required.");
  }
  if (!dnr || typeof dnr.getDynamicRules !== "function" || typeof dnr.updateDynamicRules !== "function") {
    throw new TypeError("A compatible Declarative Net Request adapter is required.");
  }

  let queue = Promise.resolve();

  function serialize(operation) {
    const next = queue.then(operation);
    queue = next.catch(() => {});
    return next;
  }

  async function readEntries() {
    const stored = await storage.get(["blockedDomains"]);
    return Array.isArray(stored.blockedDomains) ? stored.blockedDomains : [];
  }

  async function reconcile() {
    const rawEntries = await readEntries();
    const existingRules = await dnr.getDynamicRules();
    const rulesById = new Map(existingRules.map((rule) => [rule.id, rule]));
    const usedIds = new Set(existingRules.map((rule) => rule.id));

    const normalizedEntries = [];
    const seenDomains = new Set();

    for (const entry of rawEntries.slice(0, MAX_BLOCKED_DOMAINS)) {
      try {
        const domain = normalizeDomain(entry?.domain);
        if (seenDomains.has(domain)) continue;
        seenDomains.add(domain);

        const priorRule = Number.isInteger(entry?.ruleId) ? rulesById.get(entry.ruleId) : null;
        const priorMatches = Boolean(
          priorRule &&
          priorRule.action?.type === "block" &&
          priorRule.condition?.urlFilter === "||" + domain + "^"
        );

        const ruleId = priorMatches
          ? entry.ruleId
          : chooseRuleId(domain, usedIds);

        usedIds.add(ruleId);
        normalizedEntries.push({
          domain,
          ruleId,
          addedAt: typeof entry?.addedAt === "string" ? entry.addedAt : now()
        });
      } catch {
        // Invalid legacy entries are intentionally omitted during reconciliation.
      }
    }

    const desiredRuleIds = new Set(normalizedEntries.map((entry) => entry.ruleId));
    const managedRules = existingRules.filter((rule) => isNeoXRuleId(rule.id));
    const removeRuleIds = managedRules
      .filter((rule) => !desiredRuleIds.has(rule.id))
      .map((rule) => rule.id);

    const addRules = normalizedEntries
      .filter((entry) => {
        const rule = rulesById.get(entry.ruleId);
        return !rule ||
          rule.action?.type !== "block" ||
          rule.condition?.urlFilter !== "||" + entry.domain + "^";
      })
      .map((entry) => buildBlockRule(entry.domain, entry.ruleId));

    const removedManagedRules = managedRules.filter((rule) => removeRuleIds.includes(rule.id));
    const rulesChanged = removeRuleIds.length > 0 || addRules.length > 0;

    if (rulesChanged) {
      await dnr.updateDynamicRules({ removeRuleIds, addRules });
    }

    try {
      if (JSON.stringify(rawEntries) !== JSON.stringify(normalizedEntries)) {
        await storage.set({ blockedDomains: normalizedEntries });
      }
    } catch (error) {
      if (rulesChanged) {
        try {
          await dnr.updateDynamicRules({
            removeRuleIds: addRules.map((rule) => rule.id),
            addRules: removedManagedRules
          });
        } catch {
          // Caller receives the original storage error; manual reconciliation can repair state.
        }
      }
      throw error;
    }

    return normalizedEntries;
  }

  async function add(input) {
    return serialize(async () => {
      const domain = normalizeDomain(input);
      const blockedDomains = await readEntries();

      if (blockedDomains.some((entry) => {
        try { return normalizeDomain(entry.domain) === domain; } catch { return false; }
      })) {
        return { changed: false, message: domain + " is already blocked.", blockedDomains };
      }

      if (blockedDomains.length >= MAX_BLOCKED_DOMAINS) {
        throw new Error("NeoX has reached its blocklist limit of " + MAX_BLOCKED_DOMAINS + " domains.");
      }

      const existingRules = await dnr.getDynamicRules();
      const ruleId = chooseRuleId(domain, new Set(existingRules.map((rule) => rule.id)));
      const rule = buildBlockRule(domain, ruleId);
      await dnr.updateDynamicRules({ addRules: [rule] });

      const updated = [...blockedDomains, { domain, ruleId, addedAt: now() }];
      try {
        await storage.set({ blockedDomains: updated });
      } catch (error) {
        try {
          await dnr.updateDynamicRules({ removeRuleIds: [ruleId] });
        } catch {
          // Reconciliation will remove an orphaned managed rule if storage is still authoritative.
        }
        throw error;
      }

      return { changed: true, message: domain + " is now blocked by NeoX.", blockedDomains: updated };
    });
  }

  async function remove(input) {
    return serialize(async () => {
      const domain = normalizeDomain(input);
      const blockedDomains = await readEntries();
      const entry = blockedDomains.find((item) => {
        try { return normalizeDomain(item.domain) === domain; } catch { return false; }
      });

      if (!entry) {
        return { changed: false, message: domain + " was not in the NeoX blocklist.", blockedDomains };
      }

      const existingRules = await dnr.getDynamicRules();
      const previousRule = existingRules.find((rule) => rule.id === entry.ruleId);
      if (previousRule) {
        await dnr.updateDynamicRules({ removeRuleIds: [entry.ruleId] });
      }

      const updated = blockedDomains.filter((item) => {
        try { return normalizeDomain(item.domain) !== domain; } catch { return false; }
      });

      try {
        await storage.set({ blockedDomains: updated });
      } catch (error) {
        if (previousRule) {
          try {
            await dnr.updateDynamicRules({ addRules: [previousRule] });
          } catch {
            // Reconciliation can repair the discrepancy once storage is writable.
          }
        }
        throw error;
      }

      return { changed: true, message: domain + " was removed from the NeoX blocklist.", blockedDomains: updated };
    });
  }

  return Object.freeze({
    reconcile: () => serialize(reconcile),
    add,
    remove,
    get: () => serialize(readEntries)
  });
}
