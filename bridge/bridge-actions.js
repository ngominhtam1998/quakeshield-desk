/**
 * Public read-only multi-hazard scientific telemetry actions shared by QuakeShield Desk
 * with ANY Open Agentic Website on the web via the nsdeploy-actions-v1 hidden iframe bridge.
 *
 * Security & privacy invariants:
 *  - Strictly effect: "read" and availability: "bridge" (no writes shared with "*").
 *  - Zero DOM access and zero access to any visitor's private household sly_data vault.
 *  - All coordinates are quantized to a coarse 0.1-degree (~11 km) privacy cell before fetching.
 */

import {
  fetchAirWildfireAqi,
  fetchLiveEarthquakes,
  fetchOfficialNwsAlerts,
  fetchRiverFloodRisk,
  runLiveHazardScan,
} from "../js/telemetry.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "run_live_hazard_scan",
      description: "Run a complete 4-feed live scientific hazard scan (USGS earthquakes, Open-Meteo GloFAS river flood, Open-Meteo wildfire smoke AQI, NOAA/NWS CAP alerts) on coarse 0.1-degree coordinates and return a Web Crypto SHA-256 Telemetry Seal. Read-only, zero PII stored.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["lat", "lon"],
        additionalProperties: false,
        properties: {
          lat: { type: "number", minimum: -90, maximum: 90, description: "Approximate latitude (quantized to 0.1 deg)." },
          lon: { type: "number", minimum: -180, maximum: 180, description: "Approximate longitude (quantized to 0.1 deg)." },
          regionLabel: { type: "string", maxLength: 80, description: "Optional coarse city/region label." },
          radiusKm: { type: "number", minimum: 25, maximum: 1500, description: "Optional seismic scan radius in km." },
        },
      },
      execute: (args) =>
        runLiveHazardScan(args.lat, args.lon, args.regionLabel || "Caller Query Region", {
          radiusKm: args.radiusKm ?? 350,
        }),
    });

    actions.register({
      name: "get_live_earthquakes",
      description: "Query live USGS Earthquake Hazards GeoJSON near coarse coordinates. Read-only public scientific data.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["lat", "lon"],
        additionalProperties: false,
        properties: {
          lat: { type: "number", minimum: -90, maximum: 90 },
          lon: { type: "number", minimum: -180, maximum: 180 },
          radiusKm: { type: "number", minimum: 25, maximum: 1500 },
          minMag: { type: "number", minimum: 1.0, maximum: 8.0 },
        },
      },
      execute: (args) =>
        fetchLiveEarthquakes(args.lat, args.lon, {
          radiusKm: args.radiusKm ?? 350,
          minMag: args.minMag ?? 2.5,
        }),
    });

    actions.register({
      name: "get_river_flood_risk",
      description: "Query live Open-Meteo GloFAS global 7-day river discharge forecast vs 30-day median baseline near coarse coordinates.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["lat", "lon"],
        additionalProperties: false,
        properties: {
          lat: { type: "number", minimum: -90, maximum: 90 },
          lon: { type: "number", minimum: -180, maximum: 180 },
        },
      },
      execute: (args) => fetchRiverFloodRisk(args.lat, args.lon),
    });

    actions.register({
      name: "get_air_wildfire_aqi",
      description: "Query live Open-Meteo Air Quality & Wildfire Smoke telemetry (US AQI, PM2.5, PM10, CO) near coarse coordinates.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["lat", "lon"],
        additionalProperties: false,
        properties: {
          lat: { type: "number", minimum: -90, maximum: 90 },
          lon: { type: "number", minimum: -180, maximum: 180 },
        },
      },
      execute: (args) => fetchAirWildfireAqi(args.lat, args.lon),
    });

    actions.register({
      name: "get_official_alerts",
      description: "Query live NOAA / National Weather Service CAP active severe alerts near coarse coordinates (US territories).",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["lat", "lon"],
        additionalProperties: false,
        properties: {
          lat: { type: "number", minimum: -90, maximum: 90 },
          lon: { type: "number", minimum: -180, maximum: 180 },
        },
      },
      execute: (args) => fetchOfficialNwsAlerts(args.lat, args.lon),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
