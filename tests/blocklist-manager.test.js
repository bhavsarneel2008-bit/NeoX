import test from "node:test";
import assert from "node:assert/strict";
import { createBlocklistManager } from "../security/blocklist-manager.js";
import { buildBlockRule, hashDomain } from "../security/domain-blocklist.js";

function createHarness({ initialDomains = [], initialRules = [], failStorageWrites = false } = {}) {
  const state = { blockedDomains: initialDomains };
  let rules = structuredClone(initialRules);
  let shouldFailStorageWrites = failStorageWrites;

  const storage = {
    async get(keys) {
      return Object.fromEntries(keys.map((key) => [key, state[key]]));
    },
    async set(values) {
      if (shouldFailStorageWrites) throw new Error("simulated storage failure");
      Object.assign(state, structuredClone(values));
    }
  };

  const dnr = {
    async getDynamicRules() {
      return structuredClone(rules);
    },
    async updateDynamicRules({ addRules = [], removeRuleIds = [] }) {
      const remove = new Set(removeRuleIds);
      const remaining = rules.filter((rule) => !remove.has(rule.id));
      const ids = new Set(remaining.map((rule) => rule.id));
      for (const rule of addRules) {
        if (ids.has(rule.id)) throw new Error("duplicate rule ID");
        ids.add(rule.id);
      }
      rules = [...remaining, ...structuredClone(addRules)];
    }
  };

  return {
    state,
    storage,
    dnr,
    manager: createBlocklistManager({
      storage,
      dnr,
      now: () => "2026-12-26T00:00:00.000Z"
    }),
    setStorageFailure(value) { shouldFailStorageWrites = value; },
    getRules() { return structuredClone(rules); }
  };
}

test("add creates a matching persistent DNR rule and stores the domain", async () => {
  const h = createHarness();
  const result = await h.manager.add("https://example.com/");
  assert.equal(result.changed, true);
  assert.equal(result.blockedDomains[0].domain, "example.com");
  assert.deepEqual(h.getRules(), [buildBlockRule("example.com", result.blockedDomains[0].ruleId)]);
});

test("duplicate add is idempotent", async () => {
  const h = createHarness();
  await h.manager.add("example.com");
  const result = await h.manager.add("EXAMPLE.COM");
  assert.equal(result.changed, false);
  assert.equal(result.blockedDomains.length, 1);
  assert.equal(h.getRules().length, 1);
});

test("remove deletes both stored entry and matching rule", async () => {
  const h = createHarness();
  await h.manager.add("example.com");
  const result = await h.manager.remove("example.com");
  assert.equal(result.changed, true);
  assert.deepEqual(result.blockedDomains, []);
  assert.deepEqual(h.getRules(), []);
});

test("add rolls back its DNR rule if storage write fails", async () => {
  const h = createHarness({ failStorageWrites: true });
  await assert.rejects(h.manager.add("example.com"), /simulated storage failure/);
  assert.deepEqual(h.getRules(), []);
  assert.deepEqual(h.state.blockedDomains, []);
});

test("remove restores its DNR rule if storage write fails", async () => {
  const initialRule = buildBlockRule("example.com", hashDomain("example.com"));
  const h = createHarness({
    initialDomains: [{ domain: "example.com", ruleId: initialRule.id, addedAt: "2026-01-01" }],
    initialRules: [initialRule],
    failStorageWrites: true
  });
  await assert.rejects(h.manager.remove("example.com"), /simulated storage failure/);
  assert.deepEqual(h.getRules(), [initialRule]);
  assert.equal(h.state.blockedDomains.length, 1);
});

test("reconcile restores a missing saved rule", async () => {
  const id = hashDomain("example.com");
  const h = createHarness({
    initialDomains: [{ domain: "example.com", ruleId: id, addedAt: "2026-01-01" }]
  });
  const result = await h.manager.reconcile();
  assert.equal(result.length, 1);
  assert.deepEqual(h.getRules(), [buildBlockRule("example.com", id)]);
});

test("reconcile removes orphaned NeoX rules but preserves unrelated IDs", async () => {
  const orphan = buildBlockRule("orphan.example", 50002);
  const unrelated = buildBlockRule("other.example", 12);
  const h = createHarness({ initialRules: [orphan, unrelated] });
  await h.manager.reconcile();
  assert.deepEqual(h.getRules(), [unrelated]);
});

test("reconcile removes duplicates and invalid legacy entries", async () => {
  const h = createHarness({
    initialDomains: [
      { domain: "Example.com", ruleId: hashDomain("example.com") },
      { domain: "example.com", ruleId: hashDomain("example.com") },
      { domain: "*.bad.example", ruleId: 50003 }
    ]
  });
  const result = await h.manager.reconcile();
  assert.equal(result.length, 1);
  assert.equal(result[0].domain, "example.com");
});

test("concurrent adds are serialized and do not lose updates", async () => {
  const h = createHarness();
  const results = await Promise.all([
    h.manager.add("one.example"),
    h.manager.add("two.example"),
    h.manager.add("three.example")
  ]);
  assert.equal(results.every((item) => item.changed), true);
  assert.equal(h.state.blockedDomains.length, 3);
  assert.equal(h.getRules().length, 3);
});

test("reconcile never removes an unrelated rule referenced by a corrupted stored ID", async () => {
  const unrelatedRule = {
    id: 12,
    priority: 5,
    action: { type: "allow" },
    condition: { urlFilter: "||other.example^" }
  };
  const h = createHarness({
    initialDomains: [{ domain: "example.com", ruleId: 12, addedAt: "2026-01-01" }],
    initialRules: [unrelatedRule]
  });

  const result = await h.manager.reconcile();
  assert.equal(result.length, 1);
  assert.equal(result[0].domain, "example.com");
  assert.notEqual(result[0].ruleId, 12);
  assert.ok(h.getRules().some((rule) => rule.id === 12));
  assert.ok(h.getRules().some((rule) => rule.condition?.urlFilter === "||example.com^"));
});

test("reconcile preserves a non-block rule even when its ID is in NeoX's reserved range", async () => {
  const unrelatedRule = {
    id: 50001,
    priority: 9,
    action: { type: "allow" },
    condition: { urlFilter: "||allow.example^" }
  };
  const h = createHarness({
    initialDomains: [{ domain: "example.com", ruleId: 50001, addedAt: "2026-01-01" }],
    initialRules: [unrelatedRule]
  });

  const result = await h.manager.reconcile();
  assert.notEqual(result[0].ruleId, unrelatedRule.id);
  assert.ok(h.getRules().some((rule) =>
    rule.id === unrelatedRule.id && rule.action.type === "allow"
  ));
  assert.ok(h.getRules().some((rule) => rule.condition?.urlFilter === "||example.com^"));
});

test("remove never deletes an unrelated rule on a corrupted stored identifier", async () => {
  const unrelatedRule = {
    id: 12,
    priority: 5,
    action: { type: "allow" },
    condition: { urlFilter: "||other.example^" }
  };
  const h = createHarness({
    initialDomains: [{ domain: "example.com", ruleId: 12, addedAt: "2026-01-01" }],
    initialRules: [unrelatedRule]
  });

  const result = await h.manager.remove("example.com");
  assert.equal(result.changed, true);
  assert.deepEqual(result.blockedDomains, []);
  assert.deepEqual(h.getRules(), [unrelatedRule]);
});

test("reconcile caps the stored blocklist and installs only capped valid rules", async () => {
  const entries = Array.from({ length: 1005 }, (_, index) => ({
    domain: "site" + index + ".example",
    ruleId: 600000 + index,
    addedAt: "2026-01-01"
  }));
  const h = createHarness({ initialDomains: entries });
  const result = await h.manager.reconcile();
  assert.equal(result.length, 1000);
  assert.equal(h.state.blockedDomains.length, 1000);
  assert.equal(h.getRules().length, 1000);
});
