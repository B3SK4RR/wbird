// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { groupSteps, techniquesOf, contextPhrase } from "../ui/js/fold.js";

const observed = (from, to, ability, fromLabel, toLabel) => ({
  ability, risk_source: "generic", from_label: fromLabel, to_label: toLabel, backend_name: null,
});
const technique = (ability) => ({ ability, risk_source: "backend", from_label: "a", to_label: "b", backend_name: "X" });

test("observed-fact steps fold into the next technique as its context", () => {
  const steps = [
    observed("target:h", "service:h:1:tcp", "has_service", "127.0.0.1", "unknown 43505/tcp"),
    technique("metasploit_exploit"),
    observed("service:h:1:tcp", "x", "service_access", "unknown 43505/tcp", "root"),
    technique("shellforge_mutate"),
  ];
  const { groups, trailing } = groupSteps(steps);
  assert.equal(groups.length, 2, "one card per real technique, not per graph edge");
  assert.equal(groups[0].technique.ability, "metasploit_exploit");
  assert.deepEqual(groups[0].context.map((s) => s.ability), ["has_service"]);
  assert.equal(groups[1].technique.ability, "shellforge_mutate");
  assert.deepEqual(groups[1].context.map((s) => s.ability), ["service_access"]);
  assert.deepEqual(trailing, []);
});

test("the observed phrase carries the from and to labels the user sees", () => {
  const s = observed("target:h", "service:h:1:tcp", "has_service", "127.0.0.1", "service 44583/tcp");
  assert.equal(contextPhrase(s), "has_service (127.0.0.1 → service 44583/tcp)");
});

test("observed steps after the last technique are kept as trailing, never dropped", () => {
  const tail = observed("service:h:1:tcp", "y", "has_access", "a", "b");
  const { groups, trailing } = groupSteps([technique("nuclei_scan"), tail]);
  assert.equal(groups.length, 1);
  assert.deepEqual(trailing, [tail]);
});

test("a chain made only of observed facts has no technique cards and keeps everything as trailing", () => {
  const a = observed("t", "s", "has_service", "a", "b");
  const { groups, trailing } = groupSteps([a]);
  assert.equal(groups.length, 0);
  assert.deepEqual(trailing, [a]);
});

test("the headline lists only real technique names", () => {
  const steps = [observed("t", "s", "has_service", "a", "b"), technique("metasploit_exploit"), technique("shellforge_mutate")];
  assert.deepEqual(techniquesOf(steps), ["metasploit_exploit", "shellforge_mutate"]);
});
