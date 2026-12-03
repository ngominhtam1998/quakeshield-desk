/**
 * QuakeShield Desk — Page Controller & Adaptive Threat-Driven UI Engine.
 *
 * Exports `App` with singleton `App.page` so both index.html and site-actions.js / site.js
 * share one state instance (identical to Cognizant's official agentify-website pattern).
 * Safe to import in Node with StubDocument for automated testing.
 */

import {
  PRESET_REGIONS,
  fetchAirWildfireAqi,
  fetchLiveEarthquakes,
  fetchOfficialNwsAlerts,
  fetchRiverFloodRisk,
  quantizeLocation,
  runLiveHazardScan,
} from "./telemetry.js";
import {
  HouseholdVaultStore,
  buildReadinessPlan,
  inspectOutboundPayload,
} from "./privacy-vault.js";

function getBrowserStorage() {
  try {
    return typeof globalThis.localStorage !== "undefined" ? globalThis.localStorage : null;
  } catch {
    return null;
  }
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export class QuakeShieldPage {
  constructor() {
    this.store = new HouseholdVaultStore(getBrowserStorage());
    this.previewRegimeOverride = null; // Optional UI layout preview; NEVER alters real telemetry seals
    this.isScanning = false;
    this.domBound = false;
  }

  regionIds() {
    return PRESET_REGIONS.map((r) => r.id);
  }

  goBagItemIds() {
    return this.store.goBag.map((i) => i.id);
  }

  getState() {
    return this.store.getAgentSafeState();
  }

  selectRegion(regionId) {
    const preset = PRESET_REGIONS.find((r) => r.id === regionId);
    if (!preset) {
      return {
        ok: false,
        field: "regionId",
        reason: `Unknown regionId "${regionId}". Choose one of: ${this.regionIds().join(", ")}.`,
      };
    }
    this.previewRegimeOverride = null;
    const res = this.store.setRegion(preset);
    this.render();
    return res;
  }

  setCustomCoordinates(lat, lon, label = "Custom Coordinates") {
    try {
      this.previewRegimeOverride = null;
      const res = this.store.setRegion({ id: "custom", name: label, lat, lon });
      this.render();
      return res;
    } catch (err) {
      return { ok: false, field: "coordinates", reason: err.message };
    }
  }

  async runLiveScan(options = {}) {
    if (this.isScanning) {
      return { ok: false, reason: "A live telemetry scan is already running." };
    }
    this.isScanning = true;
    this.setStatus("Scanning live USGS seismic, GloFAS river flood, Open-Meteo AQI, and NOAA/NWS feeds (coarse 0.1° privacy cell only)...");
    this.render();
    try {
      const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
      this.store.recordEgressEvent(
        "earthquake.usgs.gov + flood-api/air-quality.open-meteo.com + api.weather.gov",
        "Live multi-hazard scientific telemetry scan",
        `lat=${cell.coarseLat}, lon=${cell.coarseLon}, cell=${cell.cellId}`
      );
      const scan = await runLiveHazardScan(
        this.store.region.lat,
        this.store.region.lon,
        this.store.region.name,
        options
      );
      this.store.latestScan = scan;
      this.previewRegimeOverride = null;
      this.setStatus(
        `Live scan verified at ${new Date(scan.sealedAt).toLocaleTimeString()} — Regime: ${scan.threat.regime} (${scan.threat.score}/100) · Seal ${scan.seal.shortId}`
      );
      this.render();
      return {
        ok: true,
        regionName: scan.regionLabel,
        privacyCell: scan.privacyCell,
        sealedAt: scan.sealedAt,
        threat: scan.threat,
        seismicSummary: {
          nearbyCount: scan.seismic.nearbyCount,
          strongest: scan.seismic.strongest,
          sourceUrl: scan.seismic.sourceUrl,
        },
        floodSummary: {
          status: scan.flood.status,
          baselineMedian30d: scan.flood.baselineMedian30d,
          peakForecast7d: scan.flood.peakForecast7d,
          dischargeRatio: scan.flood.dischargeRatio,
          unit: scan.flood.unit,
        },
        airSummary: {
          usAqi: scan.air.usAqi,
          tier: scan.air.tier,
          pm25: scan.air.pm25,
          guidance: scan.air.guidance,
        },
        nwsSummary: {
          coverage: scan.nws.coverage,
          activeCount: scan.nws.activeCount,
          alerts: scan.nws.alerts,
          note: scan.nws.note || null,
        },
        seal: {
          algorithm: scan.seal.algorithm,
          shortId: scan.seal.shortId,
          digest: scan.seal.digest,
        },
      };
    } catch (err) {
      this.setStatus(`Live telemetry scan failed: ${err.message}. Check internet connectivity and retry.`);
      return { ok: false, reason: `Live telemetry fetch failed: ${err.message}` };
    } finally {
      this.isScanning = false;
      this.render();
    }
  }

  async checkEarthquakesOnly(radiusKm = 350, minMag = 2.5, fetchImpl) {
    const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
    this.store.recordEgressEvent("earthquake.usgs.gov", "Live USGS seismic query", `lat=${cell.coarseLat}, lon=${cell.coarseLon}, radius=${radiusKm}km`);
    const result = await fetchLiveEarthquakes(cell.coarseLat, cell.coarseLon, { radiusKm, minMag, fetchImpl });
    this.render();
    return result;
  }

  async checkFloodOnly(fetchImpl) {
    const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
    this.store.recordEgressEvent("flood-api.open-meteo.com", "Live GloFAS river discharge query", `lat=${cell.coarseLat}, lon=${cell.coarseLon}`);
    const result = await fetchRiverFloodRisk(cell.coarseLat, cell.coarseLon, { fetchImpl });
    this.render();
    return result;
  }

  async checkAirOnly(fetchImpl) {
    const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
    this.store.recordEgressEvent("air-quality-api.open-meteo.com", "Live Open-Meteo AQI query", `lat=${cell.coarseLat}, lon=${cell.coarseLon}`);
    const result = await fetchAirWildfireAqi(cell.coarseLat, cell.coarseLon, { fetchImpl });
    this.render();
    return result;
  }

  async checkNwsOnly(fetchImpl) {
    const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
    this.store.recordEgressEvent("api.weather.gov", "Live NOAA/NWS CAP alerts query", `lat=${cell.coarseLat}, lon=${cell.coarseLon}`);
    const result = await fetchOfficialNwsAlerts(cell.coarseLat, cell.coarseLon, { fetchImpl });
    this.render();
    return result;
  }

  updateGoBagItem(itemId, packed) {
    const res = this.store.toggleGoBagItem(itemId, packed);
    this.render();
    return res;
  }

  inspectEgressDraft(destination, draftText) {
    const { entry, check } = this.store.recordEgressEvent(destination, "Manual egress firewall check", draftText);
    this.render();
    return { ok: true, ...check, loggedAt: entry.timestamp };
  }

  async lockSignedDossier(args) {
    const res = await this.store.lockSignedDossier(args);
    if (res.ok) {
      this.setStatus(`Sealed tamper-evident dossier ${res.dossierId} (SHA-256 ${res.sha256.slice(0, 16)}...)`);
    }
    this.render();
    return res;
  }

  resetVault(expectedVersion) {
    const res = this.store.resetVault(expectedVersion);
    if (res.ok) {
      this.previewRegimeOverride = null;
      this.setStatus("Household vault reset to clean defaults.");
    }
    this.render();
    return res;
  }

  activeUiRegime() {
    if (this.previewRegimeOverride) return this.previewRegimeOverride;
    return this.store.latestScan?.threat?.regime || "BASELINE";
  }

  setStatus(text) {
    const el = document.querySelector("#live-status");
    if (el) el.textContent = text;
  }

  /**
   * Bind real browser DOM listeners cleanly (skipped gracefully under minimal StubDocument).
   */
  bindDom() {
    if (this.domBound || typeof document === "undefined") return;
    const regionSelect = document.querySelector("#region-select");
    if (!regionSelect || typeof regionSelect.addEventListener !== "function") return;
    this.domBound = true;

    // Populate region selector
    if (typeof Option !== "undefined") {
      regionSelect.innerHTML = "";
      for (const r of PRESET_REGIONS) {
        const opt = new Option(`${r.name} — ${r.zone}`, r.id);
        regionSelect.append(opt);
      }
      regionSelect.value = this.store.region.id;
    }

    regionSelect.addEventListener("change", () => {
      this.selectRegion(regionSelect.value);
      this.runLiveScan();
    });

    const scanBtn = document.querySelector("#btn-live-scan");
    if (scanBtn) {
      scanBtn.addEventListener("click", () => this.runLiveScan());
    }

    const customForm = document.querySelector("#custom-coords-form");
    if (customForm) {
      customForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const lat = Number(document.querySelector("#custom-lat")?.value);
        const lon = Number(document.querySelector("#custom-lon")?.value);
        const label = document.querySelector("#custom-label")?.value || "Custom Location";
        const res = this.setCustomCoordinates(lat, lon, label);
        if (!res.ok) {
          this.setStatus(res.reason);
          return;
        }
        this.runLiveScan();
      });
    }

    // Adaptive UI Regime preview pills (strictly layout demo, clearly badged!)
    const regimeButtons = document.querySelectorAll?.("[data-preview-regime]") || [];
    for (const btn of regimeButtons) {
      btn.addEventListener("click", () => {
        const val = btn.getAttribute("data-preview-regime");
        this.previewRegimeOverride = val === "LIVE" ? null : val;
        this.render();
      });
    }

    // Household private sly_data form
    const vaultForm = document.querySelector("#vault-form");
    if (vaultForm) {
      vaultForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const streetAddress = document.querySelector("#sly-address")?.value || "";
        const householdSize = Number(document.querySelector("#sly-members")?.value || 1);
        const medicalRaw = document.querySelector("#sly-meds")?.value || "";
        const infantRaw = document.querySelector("#sly-infant")?.value || "";
        const insuranceCarrier = document.querySelector("#sly-carrier")?.value || "";
        const insurancePolicyId = document.querySelector("#sly-policy")?.value || "";
        const deductibleUsd = Number(document.querySelector("#sly-deductible")?.value || 0);
        const emergencyContact = document.querySelector("#sly-contact")?.value || "";

        const res = this.store.updateSlyData({
          streetAddress,
          householdSize,
          hasInfantOrChild: infantRaw.trim().length > 0,
          medicalDependencies: medicalRaw.split(",").map((s) => s.trim()).filter(Boolean),
          infantGearItems: infantRaw.split(",").map((s) => s.trim()).filter(Boolean),
          insuranceCarrier,
          insurancePolicyId,
          deductibleUsd,
          emergencyContact,
        });
        this.setStatus(
          res.ok
            ? `Saved privately in browser sly_data (v${res.version}). Never transmitted to peers.`
            : res.reason
        );
        this.render();
      });
    }

    // Egress Firewall live tester
    const egressForm = document.querySelector("#egress-test-form");
    if (egressForm) {
      egressForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const draft = document.querySelector("#egress-draft")?.value || "";
        const res = this.inspectEgressDraft("peer://recalled-or-plainly", draft);
        const out = document.querySelector("#egress-test-result");
        if (out) {
          out.innerHTML = res.passedUnmodified
            ? `<span class="badge ok">CLEAN — 0 PII LEAKS</span> <code>${escapeHtml(res.sanitizedText)}</code>`
            : `<span class="badge warn">FIREWALL REDACTED ${res.blockedCount} PRIVATE FIELD(S)</span><br><strong>Allowed outbound text:</strong> <code>${escapeHtml(res.sanitizedText)}</code>`;
        }
      });
    }

    // Manual irreversible dossier seal form
    const dossierForm = document.querySelector("#dossier-form");
    if (dossierForm) {
      dossierForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const title = document.querySelector("#dossier-title")?.value || "";
        const note = document.querySelector("#dossier-note")?.value || "";
        const includeLocal = Boolean(document.querySelector("#dossier-include-local")?.checked);
        const ok = typeof globalThis.confirm === "function"
          ? globalThis.confirm(
              `Seal tamper-evident SHA-256 Dossier "${title}"?\n\nThis records a cryptographic hash bound to the live hazard telemetry seal (${this.store.latestScan?.seal?.shortId || "unscanned"}).`
            )
          : true;
        if (!ok) return;
        const res = await this.lockSignedDossier({
          claimTitle: title,
          incidentNote: note,
          includePiiLocally: includeLocal,
          expectedVersion: this.store.version,
        });
        if (!res.ok) this.setStatus(res.reason);
      });
    }

    // Initial render + automatic live scan on real browser load
    this.syncVaultInputs();
    this.render();
    if (typeof globalThis.window !== "undefined" && typeof globalThis.fetch === "function") {
      this.runLiveScan();
    }
  }

  syncVaultInputs() {
    const setVal = (sel, v) => {
      const el = document.querySelector(sel);
      if (el) el.value = v;
    };
    const s = this.store.slyData;
    setVal("#sly-address", s.streetAddress);
    setVal("#sly-members", String(s.householdSize));
    setVal("#sly-meds", s.medicalDependencies.join(", "));
    setVal("#sly-infant", s.infantGearItems.join(", "));
    setVal("#sly-carrier", s.insuranceCarrier);
    setVal("#sly-policy", s.insurancePolicyId);
    setVal("#sly-deductible", String(s.deductibleUsd));
    setVal("#sly-contact", s.emergencyContact);
  }

  render() {
    if (typeof document === "undefined") return;
    const regime = this.activeUiRegime();
    const body = document.body;
    if (body && typeof body.setAttribute === "function") {
      body.setAttribute("data-regime", regime);
    }

    const cell = quantizeLocation(this.store.region.lat, this.store.region.lon);
    const plan = buildReadinessPlan(this.store.slyData, this.store.goBag, this.store.latestScan);
    const scan = this.store.latestScan;

    // 1. Regime banner
    const regimeBanner = document.querySelector("#regime-banner");
    if (regimeBanner) {
      const isPreview = Boolean(this.previewRegimeOverride);
      const scoreText = scan ? `${scan.threat.score}/100` : "Awaiting live scan";
      const headline = isPreview
        ? `Adaptive UI Preview: ${regime} Mode (Real live score remains ${scoreText})`
        : (scan ? scan.threat.regimeHeadline : "Baseline Readiness — Click 'Scan Live Telemetry'");
      regimeBanner.innerHTML = `
        <div class="regime-pill">${escapeHtml(regime)}${isPreview ? " · LAYOUT PREVIEW" : " · LIVE"}</div>
        <div class="regime-copy">
          <strong>${escapeHtml(headline)}</strong>
          <span>Active Region: ${escapeHtml(this.store.region.name)} · Coarse Privacy Cell: <code>${escapeHtml(cell.cellId)}</code> (~11 km grid; exact address never sent)</span>
        </div>
        <div class="regime-score">${escapeHtml(scoreText)}</div>
      `;
    }

    // 2. Live 4-feed telemetry cards
    const grid = document.querySelector("#telemetry-cards");
    if (grid) {
      if (!scan) {
        grid.innerHTML = `<div class="card muted">Click <strong>Scan Live Telemetry</strong> to fetch real-time USGS earthquakes, GloFAS river flood forecasts, Open-Meteo wildfire smoke AQI, and NOAA/NWS official CAP alerts.</div>`;
      } else {
        const eq = scan.seismic.strongest;
        const eqHtml = eq
          ? `<strong>M${eq.magnitude.toFixed(1)}</strong> · ${escapeHtml(eq.place)}<br>
             <span class="meta">${eq.distanceKm} km away · depth ${eq.depthKm} km · est. MMI ${eq.estimatedLocalMmi} (${escapeHtml(eq.shakingLabel)})${eq.tsunamiFlag ? " · <strong>TSUNAMI FLAG</strong>" : ""}</span><br>
             <a href="${escapeHtml(eq.usgsUrl)}" target="_blank" rel="noopener">Official USGS Event ${escapeHtml(eq.id)} ↗</a>`
          : `<strong>0 nearby M${scan.seismic.minMag}+ quakes</strong><br><span class="meta">Scanned ${scan.seismic.globalEventsScanned} live global USGS events within ${scan.seismic.radiusKm} km.</span>`;

        const fl = scan.flood;
        const flHtml = `<strong>${escapeHtml(fl.status)}</strong> · Ratio ${fl.dischargeRatio}×<br>
          <span class="meta">7d peak: ${fl.peakForecast7d} ${escapeHtml(fl.unit)} (${escapeHtml(fl.peakDate || "n/a")}) vs 30d median: ${fl.baselineMedian30d} ${escapeHtml(fl.unit)}</span>`;

        const air = scan.air;
        const airHtml = `<strong>US AQI ${air.usAqi ?? "n/a"}</strong> (${escapeHtml(air.tier)})<br>
          <span class="meta">PM2.5: ${air.pm25 ?? "n/a"} µg/m³ · PM10: ${air.pm10 ?? "n/a"} µg/m³ · CO: ${air.carbonMonoxide ?? "n/a"} µg/m³</span><br>
          <span class="meta">${escapeHtml(air.guidance)}</span>`;

        const nws = scan.nws;
        const nwsHtml = nws.activeCount > 0
          ? `<strong>${nws.activeCount} Active CAP Alert(s)</strong><br><span class="meta">${nws.alerts.map((a) => `${escapeHtml(a.event)} (${escapeHtml(a.severity)})`).join(" · ")}</span>`
          : `<strong>${nws.coverage === "US_COVERED" ? "0 Active Advisories" : "Non-US Region"}</strong><br><span class="meta">${escapeHtml(nws.note || "NOAA/NWS reports no active severe weather advisories for this grid cell.")}</span>`;

        grid.innerHTML = `
          <article class="card"><h3>1. USGS Seismic</h3><p>${eqHtml}</p></article>
          <article class="card"><h3>2. GloFAS River Flood</h3><p>${flHtml}</p></article>
          <article class="card"><h3>3. Open-Meteo Smoke &amp; AQI</h3><p>${airHtml}</p></article>
          <article class="card"><h3>4. NOAA / NWS CAP Alerts</h3><p>${nwsHtml}</p></article>
        `;
      }
    }

    // 3. Telemetry Seal readout
    const sealEl = document.querySelector("#telemetry-seal-box");
    if (sealEl) {
      if (scan) {
        sealEl.innerHTML = `
          <div><strong>Live Web Crypto SHA-256 Telemetry Seal:</strong> <code>${escapeHtml(scan.seal.shortId)}</code></div>
          <div class="mono-small">SHA-256: ${escapeHtml(scan.seal.digest)} · Sealed ${escapeHtml(scan.sealedAt)} · PII transmitted: <strong>false</strong></div>
        `;
      } else {
        sealEl.textContent = "No live telemetry seal yet.";
      }
    }

    // 4. Readiness metrics & priority actions + interactive Go-Bag checklist
    const planEl = document.querySelector("#readiness-summary");
    if (planEl) {
      planEl.innerHTML = `
        <div class="stat-row">
          <div class="stat"><span>72h Water</span><strong>${plan.waterLiters72h} L</strong></div>
          <div class="stat"><span>72h Rations</span><strong>${plan.foodKcal72h.toLocaleString()} kcal</strong></div>
          <div class="stat"><span>Go-Bag Packed</span><strong>${plan.packedCount}/${plan.totalItems} (${plan.readinessPct}%)</strong></div>
          <div class="stat"><span>Policy Deductible</span><strong>$${plan.deductibleUsd.toLocaleString()}</strong></div>
        </div>
        <ul class="priority-list">${plan.priorityActions.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}</ul>
      `;
    }

    const bagEl = document.querySelector("#gobag-list");
    if (bagEl && typeof document.createElement === "function") {
      bagEl.innerHTML = "";
      for (const item of this.store.goBag) {
        const li = document.createElement("li");
        li.className = item.packed ? "bag-item packed" : "bag-item";
        li.innerHTML = `
          <label>
            <input type="checkbox" data-bag-id="${escapeHtml(item.id)}" ${item.packed ? "checked" : ""}>
            <span>${escapeHtml(item.label)}</span>
            ${item.critical ? '<em class="tag-crit">Critical</em>' : ""}
          </label>
        `;
        const cb = li.querySelector?.("input");
        if (cb && typeof cb.addEventListener === "function") {
          cb.addEventListener("change", () => this.updateGoBagItem(item.id, cb.checked));
        }
        bagEl.append(li);
      }
    }

    // 5. Side-by-side Privacy Firewall Inspector (sly_data vs outbound egress log)
    const privEl = document.querySelector("#privacy-diff-box");
    if (privEl) {
      const s = this.store.slyData;
      const latestLog = this.store.egressAuditLog[0];
      privEl.innerHTML = `
        <div class="diff-col private">
          <h4>Kept Strictly Local (deny-by-default sly_data)</h4>
          <ul>
            <li><strong>Address:</strong> ${escapeHtml(s.streetAddress)}</li>
            <li><strong>Exact GPS:</strong> ${this.store.region.lat.toFixed(4)}, ${this.store.region.lon.toFixed(4)}</li>
            <li><strong>Policy ID:</strong> ${escapeHtml(s.insurancePolicyId)} (${escapeHtml(s.insuranceCarrier)})</li>
            <li><strong>Emergency Contact:</strong> ${escapeHtml(s.emergencyContact)}</li>
            <li><strong>Medical Needs:</strong> ${escapeHtml(s.medicalDependencies.join(", ") || "None")}</li>
          </ul>
        </div>
        <div class="diff-col outbound">
          <h4>Allowed Outbound Bytes (Coarse &amp; Redacted Only)</h4>
          <ul>
            <li><strong>Coarse Cell:</strong> <code>${escapeHtml(cell.cellId)}</code> (${cell.coarseLat}, ${cell.coarseLon} ±11 km)</li>
            <li><strong>PII Forwarded to Peers:</strong> <strong>0 fields</strong> (blocked in deterministic code)</li>
            <li><strong>Last Audited Egress:</strong> ${latestLog ? `<code>${escapeHtml(latestLog.transmittedPayload)}</code> -> ${escapeHtml(latestLog.destination)} (${latestLog.blockedCount} blocked)` : "None yet"}</li>
          </ul>
        </div>
      `;
    }

    // 6. Locked Dossiers list with download links
    const dosEl = document.querySelector("#locked-dossiers-list");
    if (dosEl) {
      if (!this.store.lockedDossiers.length) {
        dosEl.innerHTML = `<p class="meta">No dossiers sealed yet. Lock one above or ask the AI assistant to seal a tamper-evident SHA-256 claim dossier.</p>`;
      } else {
        dosEl.innerHTML = this.store.lockedDossiers
          .slice()
          .reverse()
          .map(
            (d) => `
            <div class="dossier-card">
              <div><strong>${escapeHtml(d.dossierId)}</strong> — ${escapeHtml(d.publicEvidence.claimTitle)}</div>
              <div class="mono-small">SHA-256: ${escapeHtml(d.sha256)} · ${escapeHtml(d.createdAt)}</div>
              <button type="button" class="btn-secondary btn-download-dossier" data-dossier-id="${escapeHtml(d.dossierId)}">Download JSON Receipt</button>
            </div>`
          )
          .join("");
        const btns = dosEl.querySelectorAll?.(".btn-download-dossier") || [];
        for (const b of btns) {
          b.addEventListener("click", () => {
            const id = b.getAttribute("data-dossier-id");
            const rec = this.store.lockedDossiers.find((x) => x.dossierId === id);
            if (rec && typeof Blob !== "undefined" && typeof URL !== "undefined") {
              const blob = new Blob([JSON.stringify(rec, null, 2)], { type: "application/json" });
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = `${rec.dossierId}.json`;
              a.click();
            }
          });
        }
      }
    }
  }
}

export class App {
  static page = new QuakeShieldPage();
}

// Auto-bind only in a real browser environment
if (typeof document !== "undefined" && typeof globalThis.window !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => App.page.bindDom());
  } else {
    App.page.bindDom();
  }
}
