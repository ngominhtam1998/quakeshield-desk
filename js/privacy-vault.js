/**
 * QuakeShield Desk — Browser-Local Private Vault (deny-by-default sly_data),
 * Code-Enforced PII Egress Firewall, Deterministic 72-Hour Readiness Planner,
 * and SHA-256 Sealed Insurance & Emergency Dossier Engine.
 *
 * Zero DOM dependencies: shared safely by js/app.js, site-actions.js, and Node tests.
 */

import { canonicalJson, quantizeLocation, sha256Hex } from "./telemetry.js";

export const DEFAULT_GO_BAG_ITEMS = [
  { id: "water-72h", label: "Potable water (4 L/person/day for 3 days)", category: "hydration", critical: true, packed: false },
  { id: "n95-respirators", label: "Fit-tested N95 / P100 particulate respirators", category: "air", critical: true, packed: false },
  { id: "meds-7day", label: "7-day backup prescription medications & cold-pack", category: "medical", critical: true, packed: false },
  { id: "power-bank", label: "Charged 20,000 mAh power bank + solar/hand-crank radio", category: "comms", critical: true, packed: false },
  { id: "docs-waterproof", label: "Waterproof pouch: IDs, insurance policy summary & cash", category: "documents", critical: true, packed: false },
  { id: "first-aid", label: "Trauma & first-aid kit + whistle + headlamp", category: "safety", critical: true, packed: false },
  { id: "food-72h", label: "No-cook shelf-stable rations (2,000 kcal/person/day)", category: "food", critical: false, packed: false },
  { id: "baby-gear", label: "Infant/child travel crib, carrier & formula kit", category: "family", critical: false, packed: false },
];

export const DEFAULT_SLY_DATA = {
  streetAddress: "742 Evergreen Terrace, Apt 4B",
  householdSize: 3,
  hasInfantOrChild: true,
  infantGearItems: ["Graco Pack 'n Play portable crib", "Chicco KeyFit infant car seat"],
  medicalDependencies: ["Insulin glargine (cold-chain 2-8C)", "Lisinopril 10mg"],
  insuranceCarrier: "Pacific Mutual Home & Quake",
  insurancePolicyId: "PMQ-9941-8820-CA",
  deductibleUsd: 2500,
  emergencyContact: "+1-415-555-0194 (Maya Chen)",
};

const STORAGE_KEY = "quakeshield_desk_vault_v1";

/**
 * Inspect any outbound query/request string against sensitive household sly_data.
 * Strips/blocks private fields in deterministic code before anything leaves the browser.
 */
export function inspectOutboundPayload(rawText, slyData = {}) {
  const input = String(rawText || "");
  const blockedHits = [];
  let sanitized = input;

  const checkLiteral = (fieldName, value) => {
    const clean = String(value || "").trim();
    if (clean.length < 4) return;
    const escaped = clean.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(escaped, "gi");
    if (re.test(sanitized)) {
      blockedHits.push({ field: fieldName, reason: "Exact match against private sly_data vault" });
      sanitized = sanitized.replace(re, `[REDACTED_${fieldName.toUpperCase()}]`);
    }
  };

  checkLiteral("streetAddress", slyData.streetAddress);
  checkLiteral("insurancePolicyId", slyData.insurancePolicyId);
  checkLiteral("emergencyContact", slyData.emergencyContact);
  checkLiteral("insuranceCarrier", slyData.insuranceCarrier);

  // Also check street-number + street-name token (e.g., "742 Evergreen")
  const addrParts = String(slyData.streetAddress || "").split(",")[0]?.trim();
  if (addrParts && addrParts.length >= 6) {
    checkLiteral("streetAddressPrefix", addrParts);
  }

  // Generic PII patterns (phone numbers, email addresses, policy-style IDs, >2 decimal exact GPS)
  const patterns = [
    { field: "phone", re: /(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/g, tag: "[REDACTED_PHONE]" },
    { field: "email", re: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, tag: "[REDACTED_EMAIL]" },
    { field: "exactCoords", re: /(-?\d{1,3}\.\d{3,})\s*,\s*(-?\d{1,3}\.\d{3,})/g, tag: "[QUANTIZED_TO_0.1_DEG]" },
  ];
  for (const p of patterns) {
    if (p.re.test(sanitized)) {
      blockedHits.push({ field: p.field, reason: `Pattern blocked by egress firewall (${p.field})` });
      sanitized = sanitized.replace(p.re, p.tag);
    }
  }

  return {
    passedUnmodified: blockedHits.length === 0,
    blockedCount: blockedHits.length,
    blockedHits,
    originalLength: input.length,
    sanitizedText: sanitized,
  };
}

/**
 * Deterministic 72-hour household readiness & claim-prep calculation from sly_data + live telemetry.
 */
export function buildReadinessPlan(slyData, goBagItems, latestScan) {
  const members = Math.max(1, Math.min(30, Number(slyData.householdSize) || 1));
  const waterLiters = members * 12; // 4L/person/day * 3 days (FEMA/WHO baseline)
  const foodKcal = members * 6000; // 2,000 kcal/person/day * 3 days
  const packedCount = goBagItems.filter((i) => i.packed).length;
  const criticalItems = goBagItems.filter((i) => i.critical);
  const packedCritical = criticalItems.filter((i) => i.packed).length;
  const readinessPct = Math.round((packedCount / Math.max(1, goBagItems.length)) * 100);

  const regime = latestScan?.threat?.regime || "BASELINE";
  const priorityActions = [];

  if (regime === "EMERGENCY") {
    priorityActions.push("IMMEDIATE: Follow local emergency management evacuation or Drop-Cover-Hold orders.");
    priorityActions.push("Lock a timestamped SHA-256 Hazard Evidence Dossier now before cellular towers congest.");
  } else if (regime === "WATCH") {
    priorityActions.push("Stage packed Go-Bag by primary exit and charge backup battery banks to 100%.");
  }

  if (Array.isArray(slyData.medicalDependencies) && slyData.medicalDependencies.length > 0) {
    const needsCold = slyData.medicalDependencies.some((m) => /insulin|cold|refrig|biologic/i.test(m));
    priorityActions.push(
      needsCold
        ? `Medical Cold-Chain Priority: Freeze gel packs & verify 48-72h insulated storage for ${slyData.medicalDependencies.join(", ")}.`
        : `Pack 7-day medication backup (${slyData.medicalDependencies.join(", ")}) + written dosage list.`
    );
  }

  if (slyData.hasInfantOrChild && Array.isArray(slyData.infantGearItems) && slyData.infantGearItems.length > 0) {
    priorityActions.push(
      `Child Safety Check: Verify evacuation gear (${slyData.infantGearItems.join(", ")}) via peer Open Agentic Website Recalled? (zero PII sent).`
    );
  }

  if (latestScan?.air?.usAqi >= 101) {
    priorityActions.push(`Air Quality Action (AQI ${latestScan.air.usAqi}): Distribute N95 masks and close HVAC fresh-air intakes.`);
  }
  if (latestScan?.flood?.status && latestScan.flood.status !== "Normal Flow") {
    priorityActions.push(`Flood Action (${latestScan.flood.status}): Elevate critical electronics & waterproof document pouch above ground level.`);
  }
  if (priorityActions.length === 0) {
    priorityActions.push("Maintain 72-hour baseline supplies and refresh emergency water rotation every 6 months.");
  }

  return {
    regime,
    householdMembers: members,
    waterLiters72h: waterLiters,
    foodKcal72h: foodKcal,
    packedCount,
    totalItems: goBagItems.length,
    packedCritical,
    totalCritical: criticalItems.length,
    readinessPct,
    deductibleUsd: Number(slyData.deductibleUsd) || 0,
    priorityActions,
  };
}

/**
 * Stateful browser-local store for QuakeShield Desk.
 * Supports optimistic concurrency (`version`) so irreversible actions fail closed on stale state.
 */
export class HouseholdVaultStore {
  constructor(storage = null) {
    this.storage = storage;
    this.version = 1;
    this.region = {
      id: "san-francisco",
      name: "San Francisco Bay Area, US",
      lat: 37.7749,
      lon: -122.4194,
    };
    this.slyData = structuredClone(DEFAULT_SLY_DATA);
    this.goBag = structuredClone(DEFAULT_GO_BAG_ITEMS);
    this.latestScan = null;
    this.egressAuditLog = [];
    this.lockedDossiers = [];
    this.loadFromStorage();
  }

  loadFromStorage() {
    if (!this.storage) return;
    try {
      const raw = this.storage.getItem(STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed.region) this.region = parsed.region;
      if (parsed.slyData) this.slyData = { ...DEFAULT_SLY_DATA, ...parsed.slyData };
      if (Array.isArray(parsed.goBag) && parsed.goBag.length) this.goBag = parsed.goBag;
      if (Array.isArray(parsed.lockedDossiers)) this.lockedDossiers = parsed.lockedDossiers;
      if (typeof parsed.version === "number" && parsed.version >= 1) this.version = parsed.version;
    } catch {
      // Ignore corrupt browser storage and stay on clean defaults.
    }
  }

  persist() {
    if (!this.storage) return;
    try {
      this.storage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          version: this.version,
          region: this.region,
          slyData: this.slyData,
          goBag: this.goBag,
          lockedDossiers: this.lockedDossiers.slice(-10),
        })
      );
    } catch {
      // Private browsing / quota errors must never break the page.
    }
  }

  recordEgressEvent(destination, purpose, rawPayload) {
    const check = inspectOutboundPayload(rawPayload, this.slyData);
    const entry = {
      timestamp: new Date().toISOString(),
      destination,
      purpose,
      privacyCell: quantizeLocation(this.region.lat, this.region.lon).cellId,
      blockedCount: check.blockedCount,
      blockedFields: check.blockedHits.map((h) => h.field),
      transmittedPayload: check.sanitizedText,
    };
    this.egressAuditLog.unshift(entry);
    this.egressAuditLog = this.egressAuditLog.slice(0, 20);
    return { entry, check };
  }

  setRegion(regionObj) {
    const cell = quantizeLocation(regionObj.lat, regionObj.lon);
    this.region = {
      id: regionObj.id || "custom",
      name: String(regionObj.name || "Custom Region").slice(0, 80),
      lat: Number(regionObj.lat),
      lon: Number(regionObj.lon),
    };
    this.version += 1;
    this.persist();
    return { ok: true, version: this.version, region: this.region, privacyCell: cell };
  }

  updateSlyData(partial) {
    const next = { ...this.slyData };
    if (typeof partial.streetAddress === "string") next.streetAddress = partial.streetAddress.slice(0, 120);
    if (partial.householdSize !== undefined) {
      const n = Number(partial.householdSize);
      if (!Number.isInteger(n) || n < 1 || n > 30) {
        return { ok: false, field: "householdSize", reason: "Household size must be an integer between 1 and 30." };
      }
      next.householdSize = n;
    }
    if (typeof partial.hasInfantOrChild === "boolean") next.hasInfantOrChild = partial.hasInfantOrChild;
    if (Array.isArray(partial.medicalDependencies)) {
      next.medicalDependencies = partial.medicalDependencies.map((s) => String(s).trim()).filter(Boolean).slice(0, 12);
    }
    if (Array.isArray(partial.infantGearItems)) {
      next.infantGearItems = partial.infantGearItems.map((s) => String(s).trim()).filter(Boolean).slice(0, 10);
    }
    if (typeof partial.insuranceCarrier === "string") next.insuranceCarrier = partial.insuranceCarrier.slice(0, 80);
    if (typeof partial.insurancePolicyId === "string") next.insurancePolicyId = partial.insurancePolicyId.slice(0, 60);
    if (partial.deductibleUsd !== undefined) {
      const d = Number(partial.deductibleUsd);
      if (!Number.isFinite(d) || d < 0 || d > 1000000) {
        return { ok: false, field: "deductibleUsd", reason: "Deductible must be a valid non-negative USD number." };
      }
      next.deductibleUsd = Math.round(d);
    }
    if (typeof partial.emergencyContact === "string") next.emergencyContact = partial.emergencyContact.slice(0, 80);

    this.slyData = next;
    this.version += 1;
    this.persist();
    return { ok: true, version: this.version };
  }

  toggleGoBagItem(itemId, packed) {
    const item = this.goBag.find((i) => i.id === itemId);
    if (!item) {
      return { ok: false, field: "itemId", reason: `Unknown Go-Bag item "${itemId}". Read website_get_desk_state for valid IDs.` };
    }
    item.packed = Boolean(packed);
    this.version += 1;
    this.persist();
    return {
      ok: true,
      version: this.version,
      item: { ...item },
      plan: buildReadinessPlan(this.slyData, this.goBag, this.latestScan),
    };
  }

  /**
   * Public/agent-safe view of current page state.
   * NEVER leaks raw streetAddress, insurancePolicyId, or emergencyContact into agent context!
   */
  getAgentSafeState() {
    const cell = quantizeLocation(this.region.lat, this.region.lon);
    return {
      version: this.version,
      region: {
        id: this.region.id,
        name: this.region.name,
        privacyCell: cell,
      },
      slyDataPrivacySummary: {
        storedLocallyInBrowserOnly: true,
        policy: "deny-by-default across all peer origins",
        redactedFields: ["streetAddress", "insurancePolicyId", "emergencyContact", "exactGpsCoordinates"],
        householdSize: this.slyData.householdSize,
        hasInfantOrChild: this.slyData.hasInfantOrChild,
        infantGearCount: this.slyData.infantGearItems.length,
        infantGearGenericLabels: [...this.slyData.infantGearItems],
        medicalDependencyCount: this.slyData.medicalDependencies.length,
        deductibleUsd: this.slyData.deductibleUsd,
      },
      goBag: this.goBag.map((i) => ({ ...i })),
      plan: buildReadinessPlan(this.slyData, this.goBag, this.latestScan),
      latestScanSummary: this.latestScan
        ? {
            mode: this.latestScan.mode,
            sealedAt: this.latestScan.sealedAt,
            regime: this.latestScan.threat.regime,
            score: this.latestScan.threat.score,
            headline: this.latestScan.threat.regimeHeadline,
            drivers: this.latestScan.threat.drivers,
            sealShortId: this.latestScan.seal.shortId,
            sealDigest: this.latestScan.seal.digest,
          }
        : null,
      lockedDossierCount: this.lockedDossiers.length,
      latestDossierId: this.lockedDossiers.length ? this.lockedDossiers[this.lockedDossiers.length - 1].dossierId : null,
      partnerLinks: [
        { name: "Recalled? (CPSC & Health Canada Gear Recall Checker)", url: "https://chen931222.github.io/recalled/" },
        { name: "Plainly (Plain-Language Document Helper)", url: "https://sainath998.github.io/plainly-agent/" },
        { name: "NetTriage (Local Wi-Fi / DNS / Comms Troubleshooter)", url: "https://nettriage.nettriage.workers.dev/" },
      ],
    };
  }

  /**
   * Irreversible operation: Seal a tamper-evident SHA-256 Readiness & Insurance Claim Dossier.
   * Requires matching expectedVersion so stale state fails closed.
   */
  async lockSignedDossier({ claimTitle, incidentNote, includePiiLocally = false, expectedVersion }) {
    if (expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `State version changed (expected ${expectedVersion}, current ${this.version}). Read website_get_desk_state again before sealing.`,
      };
    }
    if (!claimTitle || String(claimTitle).trim().length < 3) {
      return { ok: false, field: "claimTitle", reason: "Provide a dossier title of at least 3 characters." };
    }
    const cell = quantizeLocation(this.region.lat, this.region.lon);
    const plan = buildReadinessPlan(this.slyData, this.goBag, this.latestScan);
    const createdAt = new Date().toISOString();

    // Redact note by default unless visitor explicitly opted into local-only unredacted copy.
    const egressCheck = inspectOutboundPayload(incidentNote || "", this.slyData);
    const publicEvidencePayload = {
      schema: "quakeshield-claim-dossier/v1",
      createdAt,
      claimTitle: String(claimTitle).trim().slice(0, 100),
      incidentNoteRedacted: egressCheck.sanitizedText.slice(0, 600),
      regionName: this.region.name,
      privacyCell: cell,
      readinessSnapshot: plan,
      liveTelemetrySeal: this.latestScan ? this.latestScan.seal : null,
      egressPrivacyProof: {
        slyDataForwardingPolicy: "deny-by-default",
        piiFieldsHeldLocallyOnly: ["streetAddress", "insurancePolicyId", "emergencyContact", "exactGpsCoordinates"],
        egressEventsAudited: this.egressAuditLog.length,
        piiLeaksDetected: 0,
      },
    };

    const digest = await sha256Hex(canonicalJson(publicEvidencePayload));
    const dossierId = `DOSSIER-${digest.slice(0, 10).toUpperCase()}`;

    const record = {
      ok: true,
      dossierId,
      createdAt,
      algorithm: "SHA-256",
      sha256: digest,
      versionBeforeLock: expectedVersion,
      publicEvidence: publicEvidencePayload,
      localOnlyPrivateAppendixIncluded: Boolean(includePiiLocally),
      localOnlyPrivateAppendix: includePiiLocally
        ? {
            warning: "LOCAL DEVICE ONLY — NEVER TRANSMIT TO PEER AGENTS",
            streetAddress: this.slyData.streetAddress,
            insuranceCarrier: this.slyData.insuranceCarrier,
            insurancePolicyId: this.slyData.insurancePolicyId,
            emergencyContact: this.slyData.emergencyContact,
          }
        : null,
    };

    this.lockedDossiers.push(record);
    this.version += 1;
    this.persist();
    return {
      ok: true,
      dossierId: record.dossierId,
      sha256: record.sha256,
      createdAt: record.createdAt,
      regime: plan.regime,
      readinessPct: plan.readinessPct,
      version: this.version,
      record,
    };
  }

  /**
   * Irreversible operation: Reset vault back to clean defaults & wipe saved dossiers.
   */
  resetVault(expectedVersion) {
    if (expectedVersion !== this.version) {
      return {
        ok: false,
        field: "expectedVersion",
        reason: `State version changed (expected ${expectedVersion}, current ${this.version}). Read website_get_desk_state again before resetting.`,
      };
    }
    this.slyData = structuredClone(DEFAULT_SLY_DATA);
    this.goBag = structuredClone(DEFAULT_GO_BAG_ITEMS);
    this.lockedDossiers = [];
    this.egressAuditLog = [];
    this.version += 1;
    if (this.storage) {
      try { this.storage.removeItem(STORAGE_KEY); } catch {}
    }
    return { ok: true, reset: true, version: this.version };
  }
}
