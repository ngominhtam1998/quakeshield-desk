/**
 * Automated Open Agentic Web (MVP Profile 0.3) integration & security test suite
 * for QuakeShield Desk.
 *
 * Run: node --test "tests/*.test.mjs"
 */

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ActionRegistry } from "../runtime/actions.js";
import { AgentNetwork, validateNetwork } from "../runtime/kernel.js";
import { buildToolTable, dispatchToolCall, runAgent } from "../runtime/runner.js";
import { TraceBus } from "../runtime/trace.js";
import { StubDocument } from "./stub_document.mjs";
import { StubElement } from "./stub_element.mjs";
import { StubOption } from "./stub_option.mjs";
import { ScriptedModel } from "./scripted_model.mjs";
import {
  canonicalJson,
  evaluateCompositeThreat,
  quantizeLocation,
  runLiveHazardScan,
  sha256Hex,
} from "../js/telemetry.js";
import { inspectOutboundPayload } from "../js/privacy-vault.js";

const NETWORK_NAME = "quakeshield_desk";
const BASE = "http://localhost:8080";

globalThis.document = StubDocument.fromHtml(
  await readFile(new URL("../index.html", import.meta.url), "utf8"),
  `${BASE}/`
);
globalThis.document.provide("#ns-input", new StubElement("textarea", { id: "ns-input" }));
globalThis.Option = StubOption;

const { registerActions } = await import("../site-actions.js");
const { registerActions: registerBridgeActions } = await import("../bridge/bridge-actions.js");
const { AssistantMount } = await import("../site.js");

async function loadBundle() {
  const config = JSON.parse(await readFile(new URL(`../${NETWORK_NAME}.network.json`, import.meta.url), "utf8"));
  const manifest = JSON.parse(await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8"));
  return { config, manifest, network: new AgentNetwork(config, NETWORK_NAME) };
}

function scope() {
  return { base: BASE, network: NETWORK_NAME };
}

async function makeRegistry() {
  const registry = new ActionRegistry();
  await registerActions({ register: registry.register.bind(registry, scope()) });
  return registry;
}

function makeContext(loaded, registry, model, confirm) {
  return {
    network: loaded.network,
    manifest: loaded.manifest,
    actions: registry,
    baseOrigin: BASE,
    displayOrigin: new URL(BASE).host,
    trace: new TraceBus(),
    isTop: true,
    frontMan: loaded.network.findFrontMan(),
    history: [],
    llm: model,
    confirmWebsiteActions: confirm,
  };
}

test("1. Network & manifest conform to MVP Profile 0.3 and stay within prompt budget", async () => {
  const loaded = await loadBundle();
  const validation = validateNetwork(loaded.network);
  assert.deepEqual(validation.errors, []);
  assert.equal(loaded.network.findFrontMan(), "readiness_coordinator");

  const registry = await makeRegistry();
  const registeredNames = new Set(registry.catalog(scope()).map((e) => e.name));
  for (const name of loaded.manifest.actions.agentTools) {
    assert.ok(registeredNames.has(name), `Manifest agentTool "${name}" must be registered in site-actions.js`);
  }

  for (const entry of registry.catalog(scope())) {
    if (entry.effect === "write") {
      assert.match(entry.description, /only when the visitor asks/i, `Write action ${entry.name} needs guard phrasing`);
    }
  }

  const model = new ScriptedModel([{ text: "Ready." }]);
  const ctx = makeContext(loaded, registry, model, async () => true);
  await runAgent(ctx, "readiness_coordinator", "Status?");
  const promptChars = JSON.stringify(model.calls[0].messages).length + JSON.stringify(model.calls[0].tools).length;
  assert.ok(promptChars <= 20000, `Total prompt+tools chars (${promptChars}) must stay compact`);
});

test("2. Cross-origin action bridge shares ONLY read-only actions with callerOrigins=['*'] and zero writes", async () => {
  const captured = [];
  const bridgeRegistry = new ActionRegistry();
  await registerBridgeActions({
    register: (def) => {
      captured.push(def);
      return bridgeRegistry.register({ base: BASE, network: NETWORK_NAME }, def);
    },
  });
  assert.ok(captured.length >= 4, "Bridge must expose at least 4 public read actions");
  for (const def of captured) {
    assert.equal(def.effect, "read", `Bridge action ${def.name} must be strictly read-only`);
    assert.equal(def.availability, "bridge", `Bridge action ${def.name} must declare availability: 'bridge'`);
    assert.deepEqual(def.callerOrigins, ["*"], `Public scientific bridge action ${def.name} allows '*'`);
  }
});

test("3. Coarse 0.1-degree privacy cell quantizer & code-enforced PII egress firewall strip private sly_data", () => {
  const cell = quantizeLocation(37.774923, -122.419416);
  assert.equal(cell.coarseLat, 37.8);
  assert.equal(cell.coarseLon, -122.4);
  assert.equal(cell.cellId, "GRID_37.8N_122.4W");

  const sly = {
    streetAddress: "742 Evergreen Terrace, Apt 4B",
    insurancePolicyId: "PMQ-9941-8820-CA",
    emergencyContact: "+1-415-555-0194 (Maya Chen)",
    insuranceCarrier: "Pacific Mutual Home & Quake",
  };
  const leakyDraft =
    "Check recall for Graco Pack 'n Play at 742 Evergreen Terrace, Apt 4B policy PMQ-9941-8820-CA call +1-415-555-0194 email alice@example.com coords 37.7749, -122.4194";
  const result = inspectOutboundPayload(leakyDraft, sly);
  assert.equal(result.passedUnmodified, false);
  assert.ok(result.blockedCount >= 5, `Expected >=5 PII blocks, got ${result.blockedCount}`);
  assert.doesNotMatch(result.sanitizedText, /742 Evergreen/i);
  assert.doesNotMatch(result.sanitizedText, /PMQ-9941-8820-CA/);
  assert.doesNotMatch(result.sanitizedText, /415-555-0194/);
  assert.doesNotMatch(result.sanitizedText, /alice@example\.com/);
  assert.doesNotMatch(result.sanitizedText, /37\.7749/);
});

test("4. website_get_desk_state keeps sensitive sly_data fields strictly redacted from agent context", async () => {
  const loaded = await loadBundle();
  const registry = await makeRegistry();
  const ctx = makeContext(loaded, registry, new ScriptedModel([]), async () => true);
  const spec = loaded.network.getAgentSpec("readiness_coordinator");
  const table = await buildToolTable(ctx, spec, [], null);

  const readTool = table.toolByName.get("website_get_desk_state");
  assert.ok(readTool, "website_get_desk_state must be exposed to front agent");
  const receipt = await dispatchToolCall(ctx, readTool, {}, "call-1");
  const serialized = JSON.stringify(receipt);
  assert.equal(receipt.status, "succeeded");
  assert.doesNotMatch(serialized, /742 Evergreen Terrace/);
  assert.doesNotMatch(serialized, /PMQ-9941-8820-CA/);
  assert.doesNotMatch(serialized, /415-555-0194/);
  assert.match(serialized, /GRID_37\.8N_122\.4W/);
});

test("5. Scripted agent run: write Go-Bag item, refuse stale dossier version, decline vs confirm irreversible SHA-256 seal", async () => {
  const loaded = await loadBundle();
  const registry = await makeRegistry();

  // Turn A: read state + toggle Go-Bag item + try sealing while visitor DECLINES confirmation
  const modelDecline = new ScriptedModel([
    { tool: "website_get_desk_state", arguments: {} },
    { tool: "website_update_go_bag_item", arguments: { itemId: "water-72h", packed: true } },
    {
      tool: "website_lock_signed_claim_dossier",
      arguments: { claimTitle: "Declined Test Dossier", incidentNote: "Testing cancel", expectedVersion: 2 },
    },
    { text: "Water marked packed; dossier sealing cancelled per your choice." },
  ]);

  let confirmCalls = 0;
  const ctxDecline = makeContext(loaded, registry, modelDecline, async (items) => {
    confirmCalls += 1;
    assert.equal(items[0].action, "lock_signed_claim_dossier");
    return false;
  });
  const reply1 = await runAgent(ctxDecline, "readiness_coordinator", "Pack water and seal a dossier.");
  assert.match(reply1.text, /cancelled/i);
  assert.equal(confirmCalls, 1);

  const stateTool = (await buildToolTable(ctxDecline, loaded.network.getAgentSpec("readiness_coordinator"), [], null)).toolByName.get("website_get_desk_state");
  const afterDecline = await dispatchToolCall(ctxDecline, stateTool, {}, "check-1");
  assert.equal(afterDecline.result.lockedDossierCount, 0);
  const currentVersion = afterDecline.result.version;

  // Turn B: stale expectedVersion -> AssistantMount.dialogContent refuses without opening dialog
  const staleContent = AssistantMount.dialogContent({
    action: "lock_signed_claim_dossier",
    origin: BASE,
    effect: "irreversible",
    arguments: { claimTitle: "Stale Version Test", expectedVersion: currentVersion - 1 },
  });
  assert.match(staleContent.refusal, /version changed/i);

  // Turn C: confirm sealing with fresh expectedVersion -> valid 64-hex SHA-256 dossier sealed!
  const modelConfirm = new ScriptedModel([
    {
      tool: "website_lock_signed_claim_dossier",
      arguments: { claimTitle: "Confirmed Post-Scan Dossier", incidentNote: "No damage observed", expectedVersion: currentVersion },
    },
    { text: "Dossier sealed with SHA-256 receipt." },
  ]);
  const ctxConfirm = makeContext(loaded, registry, modelConfirm, async () => true);
  await runAgent(ctxConfirm, "readiness_coordinator", "Seal the confirmed dossier.");

  const afterConfirm = await dispatchToolCall(ctxConfirm, stateTool, {}, "check-2");
  assert.equal(afterConfirm.result.lockedDossierCount, 1);
  assert.match(afterConfirm.result.latestDossierId, /^DOSSIER-[0-9A-F]{10}$/);
});

test("6. AssistantMount.review blocks bundled multi-action forms and routes foreign actions to runtime dialog", async () => {
  let runtimeDialogCalled = false;
  AssistantMount.defaultReview = async () => {
    runtimeDialogCalled = true;
    return true;
  };

  await assert.rejects(
    AssistantMount.review([
      { action: "update_go_bag_item", origin: BASE, effect: "write", arguments: {} },
      { action: "lock_signed_claim_dossier", origin: BASE, effect: "irreversible", arguments: { claimTitle: "Sneak", expectedVersion: 99 } },
    ]),
    /needs its own confirmation/i
  );

  const ok = await AssistantMount.review([
    { action: "lock_signed_claim_dossier", origin: "https://other-site.example", effect: "irreversible", arguments: {} },
  ]);
  assert.equal(ok, true);
  assert.equal(runtimeDialogCalled, true);
});

test("7. Deterministic composite threat engine & live real-API SHA-256 Telemetry Seal verification", async () => {
  const emergency = evaluateCompositeThreat({
    seismic: { nearbyCount: 1, strongest: { id: "us999", magnitude: 6.8, place: "Near Coast", distanceKm: 22, estimatedLocalMmi: 7.4, tsunamiFlag: true } },
    flood: { status: "Normal Flow", peakForecast7d: 5, baselineMedian30d: 4, dischargeRatio: 1.25, unit: "m³/s" },
    air: { usAqi: 42, tier: "Good", pm25: 8.1 },
    nws: { activeCount: 0, alerts: [] },
  });
  assert.equal(emergency.regime, "EMERGENCY");
  assert.ok(emergency.score >= 75);

  const liveScan = await runLiveHazardScan(37.7749, -122.4194, "San Francisco Bay Area, US");
  assert.equal(liveScan.mode, "LIVE_TELEMETRY");
  assert.equal(liveScan.privacyCell.cellId, "GRID_37.8N_122.4W");
  assert.equal(liveScan.seal.algorithm, "SHA-256");
  assert.match(liveScan.seal.digest, /^[0-9a-f]{64}$/);
  assert.ok(liveScan.seismic.globalEventsScanned > 0, "USGS live GeoJSON feed returned real global events");
  assert.equal(typeof liveScan.flood.peakForecast7d, "number");
  assert.equal(typeof liveScan.air.usAqi, "number");

  const recomputed = await sha256Hex(canonicalJson(liveScan.seal.payload));
  assert.equal(recomputed, liveScan.seal.digest);
  const tampered = await sha256Hex(canonicalJson({ ...liveScan.seal.payload, piiTransmitted: true }));
  assert.notEqual(tampered, liveScan.seal.digest);
});
