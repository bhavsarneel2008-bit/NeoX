import {
  normalizeDomain,
  chooseRuleId,
  isNeoXRuleId,
  buildBlockRule,
  MAX_BLOCKED_DOMAINS
} from "./domain-blocklist.js";

function isNeoXBlockRule(rule, expectedDomain = null) {
  if (
    !rule ||
    !isNeoXRuleId(rule.id) ||
    rule.action?.type !== "block" ||
    rule.priority !== 1 ||
    typeof rule.condition?.urlFilter !== "string"
  ) {
    return false;
  }

  const match = /^\|\|([a-z0-9.-]+)\^$/.exec(rule.condition.urlFilter);
  if (!match) return false;

  try {
    const domain = normalizeDomain(match[1]);
    return domain === match[1] && (expectedDomain === null || domain === expectedDomain);
  } catch {
    return false;
  }
}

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

        const priorRule = Number.isInteger(entry?.ruleId) && isNeoXRuleId(entry.ruleId)
          ? rulesById.get(entry.ruleId)
          : null;
        const priorMatches = isNeoXBlockRule(priorRule, domain);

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

    const desiredEntriesById = new Map(normalizedEntries.map((entry) => [entry.ruleId, entry]));
    // Only delete rules that match NeoX's exact reserved-ID block-rule schema.
    // Never remove a rule merely because a corrupted storage entry points at its ID.
    const managedRules = existingRules.filter((rule) => isNeoXBlockRule(rule));
    const removeRuleIds = managedRules
      .filter((rule) => {
        const entry = desiredEntriesById.get(rule.id);
        return !entry ||
          rule.action?.type !== "block" ||
          rule.condition?.urlFilter !== "||" + entry.domain + "^";
      })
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
      await reconcile();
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
      await reconcile();
      const blockedDomains = await readEntries();
      const entry = blockedDomains.find((item) => {
        try { return normalizeDomain(item.domain) === domain; } catch { return false; }
      });

      if (!entry) {
        return { changed: false, message: domain + " was not in the NeoX blocklist.", blockedDomains };
      }

      const existingRules = await dnr.getDynamicRules();
      const previousRule = existingRules.find((rule) =>
        rule.id === entry.ruleId && isNeoXBlockRule(rule, domain)
      );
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
