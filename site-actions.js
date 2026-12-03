/**
 * Registers QuakeShield Desk's page operations with the Open Agentic Web runtime.
 * Only names listed in agent-manifest.json under actions.agentTools become website_* tools.
 */

import { App } from "./js/app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getDeskStateAction());
    actions.register(SiteActions.runLiveHazardScanAction());
    actions.register(SiteActions.getLiveEarthquakesAction());
    actions.register(SiteActions.getRiverFloodRiskAction());
    actions.register(SiteActions.getAirWildfireAqiAction());
    actions.register(SiteActions.getOfficialAlertsAction());
    actions.register(SiteActions.inspectEgressPayloadAction());
    actions.register(SiteActions.setMonitoringRegionAction());
    actions.register(SiteActions.updateGoBagItemAction());
    actions.register(SiteActions.lockSignedClaimDossierAction());
    actions.register(SiteActions.resetHouseholdVaultAction());
  }

  static getDeskStateAction() {
    return {
      name: "get_desk_state",
      description: "Read the current monitoring region, coarse 0.1-degree privacy cell, current state version, Go-Bag item IDs and packed status, 72-hour readiness plan, latest telemetry seal summary, and verified partner links. Private sly_data fields remain redacted. Call it before answering about current desk state or before any irreversible action.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.getState(),
    };
  }

  static runLiveHazardScanAction() {
    return {
      name: "run_live_hazard_scan",
      description: "Fetch live USGS earthquakes, Open-Meteo GloFAS river flood discharge, Open-Meteo wildfire smoke AQI, and NOAA/NWS alerts for the active monitoring region using only its coarse 0.1-degree privacy cell, update the adaptive threat UI, and sign a Web Crypto SHA-256 Telemetry Seal. Changes no private vault data.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          radiusKm: {
            type: "number",
            minimum: 25,
            maximum: 1500,
            description: "Optional seismic scan radius in km (default 350).",
          },
          minMag: {
            type: "number",
            minimum: 1.0,
            maximum: 8.0,
            description: "Optional minimum earthquake magnitude (default 2.5).",
          },
        },
        additionalProperties: false,
      },
      execute: (args) => App.page.runLiveScan(args || {}),
    };
  }

  static getLiveEarthquakesAction() {
    return {
      name: "get_live_earthquakes",
      description: "Query live USGS Earthquake Hazards GeoJSON near the active coarse privacy cell (or optional coarse lat/lon). Returns real event IDs, magnitudes, distances, estimated MMI, tsunami flags, and official USGS links.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          radiusKm: { type: "number", minimum: 25, maximum: 1500, description: "Search radius in km (default 350)." },
          minMag: { type: "number", minimum: 1.0, maximum: 8.0, description: "Minimum magnitude (default 2.5)." },
        },
        additionalProperties: false,
      },
      execute: (args) => App.page.checkEarthquakesOnly(args?.radiusKm ?? 350, args?.minMag ?? 2.5),
    };
  }

  static getRiverFloodRiskAction() {
    return {
      name: "get_river_flood_risk",
      description: "Query live Open-Meteo GloFAS global river discharge forecast (7-day peak vs 30-day median baseline) for the active coarse privacy cell.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.checkFloodOnly(),
    };
  }

  static getAirWildfireAqiAction() {
    return {
      name: "get_air_wildfire_aqi",
      description: "Query live Open-Meteo Air Quality & Wildfire Smoke telemetry (US AQI, PM2.5, PM10, CO) and N95/filtration guidance for the active coarse privacy cell.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.checkAirOnly(),
    };
  }

  static getOfficialAlertsAction() {
    return {
      name: "get_official_alerts",
      description: "Query live NOAA / National Weather Service active CAP severe alerts for the active coarse privacy cell (US coverage; reports non-US coverage clearly).",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => App.page.checkNwsOnly(),
    };
  }

  static inspectEgressPayloadAction() {
    return {
      name: "inspect_egress_payload",
      description: "Run the deterministic code-enforced PII egress firewall on a draft outbound request before contacting any external peer site. Returns sanitized text and exact count of blocked sly_data matches.",
      effect: "read",
      inputSchema: {
        type: "object",
        required: ["destination", "draftText"],
        additionalProperties: false,
        properties: {
          destination: { type: "string", minLength: 2, maxLength: 120, description: "Target peer or service name." },
          draftText: { type: "string", minLength: 1, maxLength: 600, description: "Proposed outbound text to audit." },
        },
      },
      execute: (args) => App.page.inspectEgressDraft(args.destination, args.draftText),
    };
  }

  static setMonitoringRegionAction() {
    return {
      name: "set_monitoring_region",
      description: "Call it only when the visitor asks to switch the monitored city or region. Updates the active monitoring preset on the page and returns the new coarse 0.1-degree privacy cell and state version.",
      effect: "write",
      inputSchema: {
        type: "object",
        required: ["regionId"],
        additionalProperties: false,
        properties: {
          regionId: {
            type: "string",
            enum: App.page.regionIds(),
            description: "Preset region ID (e.g. san-francisco, tokyo, manila, hanoi, seattle, anchorage).",
          },
        },
      },
      execute: (args) => App.page.selectRegion(args.regionId),
    };
  }

  static updateGoBagItemAction() {
    return {
      name: "update_go_bag_item",
      description: "Call it only when the visitor asks to mark a Go-Bag supply item packed or unpacked, using an itemId from website_get_desk_state. Returns updated readiness percentage and new state version.",
      effect: "write",
      inputSchema: {
        type: "object",
        required: ["itemId", "packed"],
        additionalProperties: false,
        properties: {
          itemId: {
            type: "string",
            enum: App.page.goBagItemIds(),
            description: "Go-Bag item ID from website_get_desk_state.",
          },
          packed: {
            type: "boolean",
            description: "True to mark packed, false to mark unpacked.",
          },
        },
      },
      execute: (args) => App.page.updateGoBagItem(args.itemId, args.packed),
    };
  }

  static lockSignedClaimDossierAction() {
    return {
      name: "lock_signed_claim_dossier",
      description: "Seal a permanent tamper-evident SHA-256 Readiness & Insurance Claim Evidence Dossier bound to the latest live telemetry seal and egress privacy proof. In the turn you call it, first call website_get_desk_state and wait for its result to obtain the current expectedVersion. The browser asks the visitor to confirm. Refuses a stale expectedVersion.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        required: ["claimTitle", "expectedVersion"],
        additionalProperties: false,
        properties: {
          claimTitle: { type: "string", minLength: 3, maxLength: 100, description: "Short descriptive dossier title." },
          incidentNote: { type: "string", maxLength: 600, description: "Optional non-PII incident observation note." },
          includePiiLocally: { type: "boolean", description: "Whether to include local-only unredacted insurance appendix in the downloaded file (default false)." },
          expectedVersion: { type: "integer", minimum: 1, description: "Latest version from website_get_desk_state in this turn." },
        },
      },
      execute: (args) => App.page.lockSignedDossier(args),
    };
  }

  static resetHouseholdVaultAction() {
    return {
      name: "reset_household_vault",
      description: "Permanently wipe saved dossiers, egress logs, and custom household vault entries back to clean defaults. In the turn you call it, first call website_get_desk_state to get the current expectedVersion. The browser asks the visitor to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        required: ["expectedVersion"],
        additionalProperties: false,
        properties: {
          expectedVersion: { type: "integer", minimum: 1, description: "Latest version from website_get_desk_state in this turn." },
        },
      },
      execute: (args) => App.page.resetVault(args.expectedVersion),
    };
  }
}

export const registerActions = SiteActions.registerActions;
