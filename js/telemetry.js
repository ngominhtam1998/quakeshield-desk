/**
 * QuakeShield Desk — Live Multi-Hazard Telemetry & Cryptographic Seal Engine.
 *
 * Pure ES module (browser + Node 22+, zero DOM access) so both the main page
 * and the hidden cross-origin action bridge (bridge/bridge-actions.js) share
 * identical deterministic calculations.
 *
 * Live public CORS-enabled scientific data sources (zero API keys):
 *  1. USGS Earthquake Hazards GeoJSON Feeds (earthquake.usgs.gov)
 *  2. Open-Meteo GloFAS River Flood Discharge API (flood-api.open-meteo.com)
 *  3. Open-Meteo Air Quality & Wildfire Smoke API (air-quality-api.open-meteo.com)
 *  4. NOAA / National Weather Service CAP Active Alerts (api.weather.gov)
 */

export const PRESET_REGIONS = [
  { id: "san-francisco", name: "San Francisco Bay Area, US", lat: 37.7749, lon: -122.4194, country: "US", zone: "San Andreas / Hayward Fault & Wildfire Corridor" },
  { id: "los-angeles", name: "Los Angeles Basin, US", lat: 34.0522, lon: -118.2437, country: "US", zone: "Southern California Seismic & Santa Ana Fire Belt" },
  { id: "anchorage", name: "Anchorage, Alaska, US", lat: 61.2181, lon: -149.9003, country: "US", zone: "Aleutian Megathrust Subduction Zone" },
  { id: "seattle", name: "Seattle / Puget Sound, US", lat: 47.6062, lon: -122.3321, country: "US", zone: "Cascadia Subduction & River Floodplain" },
  { id: "tokyo", name: "Tokyo / Kanto Plain, JP", lat: 35.6762, lon: 139.6503, country: "JP", zone: "Nankai / Sagami Trough & Typhoon Basin" },
  { id: "manila", name: "Metro Manila, PH", lat: 14.5995, lon: 120.9842, country: "PH", zone: "West Valley Fault & Pasig River Floodplain" },
  { id: "hanoi", name: "Hanoi / Red River Delta, VN", lat: 21.0285, lon: 105.8542, country: "VN", zone: "Red River Basin Flood & Urban AQI Zone" },
  { id: "jakarta", name: "Jakarta / West Java, ID", lat: -6.2088, lon: 106.8456, country: "ID", zone: "Sunda Megathrust & Ciliwung Flood Basin" },
  { id: "istanbul", name: "Istanbul / Marmara, TR", lat: 41.0082, lon: 28.9784, country: "TR", zone: "North Anatolian Fault Zone" },
  { id: "taipei", name: "Taipei Basin, TW", lat: 25.0330, lon: 121.5654, country: "TW", zone: "Ryukyu / Manila Trench Seismic & Typhoon Belt" },
];

export const DATA_SOURCES = {
  usgsDay: "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/2.5_day.geojson",
  usgsWeek: "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_week.geojson",
  openMeteoFlood: "https://flood-api.open-meteo.com/v1/flood",
  openMeteoAir: "https://air-quality-api.open-meteo.com/v1/air-quality",
  nwsAlerts: "https://api.weather.gov/alerts/active",
};

/**
 * Quantize exact user coordinates to a 0.1-degree (~11 km) coarse privacy cell
 * so exact residential street locations never leave the browser.
 */
export function quantizeLocation(lat, lon) {
  const numLat = Number(lat);
  const numLon = Number(lon);
  if (!Number.isFinite(numLat) || numLat < -90 || numLat > 90) {
    throw new Error("Latitude must be a finite number between -90 and 90.");
  }
  if (!Number.isFinite(numLon) || numLon < -180 || numLon > 180) {
    throw new Error("Longitude must be a finite number between -180 and 180.");
  }
  const coarseLat = Math.round(numLat * 10) / 10;
  const coarseLon = Math.round(numLon * 10) / 10;
  const ns = coarseLat >= 0 ? `${Math.abs(coarseLat).toFixed(1)}N` : `${Math.abs(coarseLat).toFixed(1)}S`;
  const ew = coarseLon >= 0 ? `${Math.abs(coarseLon).toFixed(1)}E` : `${Math.abs(coarseLon).toFixed(1)}W`;
  return {
    coarseLat,
    coarseLon,
    cellId: `GRID_${ns}_${ew}`,
    precisionKm: 11.1,
  };
}

/**
 * Great-circle Haversine distance in kilometers.
 */
export function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (deg) => (deg * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.min(1, Math.sqrt(a))) * 10) / 10;
}

/**
 * First-order attenuation estimate for Modified Mercalli Intensity (MMI) at distance.
 * Returns a grounded engineering screening tier (not an official USGS ShakeMap).
 */
export function estimateLocalMmi(magnitude, distanceKm, depthKm = 10) {
  const hypocentral = Math.sqrt(distanceKm ** 2 + Math.max(5, depthKm) ** 2);
  const raw = 1.5 * magnitude - 2.6 * Math.log10(Math.max(10, hypocentral)) + 2.8;
  const clamped = Math.max(1, Math.min(10, Math.round(raw * 10) / 10));
  let label = "Not felt";
  if (clamped >= 7.0) label = "Very strong / damaging";
  else if (clamped >= 5.5) label = "Strong shaking";
  else if (clamped >= 4.0) label = "Light to moderate shaking";
  else if (clamped >= 2.5) label = "Weak shaking";
  return { mmi: clamped, label };
}

export function median(values) {
  const nums = values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
  if (!nums.length) return 0;
  const mid = Math.floor(nums.length / 2);
  return nums.length % 2 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
}

export function classifyUsAqi(aqi) {
  if (aqi === null || aqi === undefined || !Number.isFinite(aqi)) {
    return { tier: "Unavailable", level: 0, guidance: "No real-time AQI sensor reading returned." };
  }
  if (aqi >= 301) return { tier: "Hazardous", level: 4, guidance: "Stay indoors with sealed windows and HEPA filtration; avoid all outdoor exertion." };
  if (aqi >= 201) return { tier: "Very Unhealthy", level: 3, guidance: "Wear fit-tested N95/P100 outdoors; run indoor air filtration continuously." };
  if (aqi >= 151) return { tier: "Unhealthy", level: 2, guidance: "Limit outdoor activity; prepare N95 masks and asthma/cardiac inhalers." };
  if (aqi >= 101) return { tier: "Unhealthy for Sensitive Groups", level: 1, guidance: "Sensitive household members should reduce outdoor exposure and close vents." };
  if (aqi >= 51) return { tier: "Moderate", level: 0, guidance: "Acceptable air quality; monitor smoke plumes if wildfires are nearby." };
  return { tier: "Good", level: 0, guidance: "Clean air conditions; standard ventilation safe." };
}

/**
 * Deterministic canonical JSON stringification for reproducible Web Crypto SHA-256 digests.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

/**
 * Compute real Web Crypto SHA-256 hex digest (works identically in modern browsers and Node 22+).
 */
export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchJsonWithTimeout(url, fetchImpl = globalThis.fetch, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      signal: controller.signal,
      headers: { Accept: "application/json, application/geo+json" },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${new URL(url).host}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch live USGS Earthquake Hazards GeoJSON and filter within radiusKm of coarse cell.
 */
export async function fetchLiveEarthquakes(lat, lon, options = {}) {
  const { radiusKm = 350, minMag = 2.5, fetchImpl = globalThis.fetch } = options;
  const cell = quantizeLocation(lat, lon);
  const fetchedAt = new Date().toISOString();

  const dayFeed = await fetchJsonWithTimeout(DATA_SOURCES.usgsDay, fetchImpl);
  let feedUsed = DATA_SOURCES.usgsDay;
  let feedTitle = dayFeed.metadata?.title || "USGS M2.5+ Earthquakes (Past Day)";
  let features = Array.isArray(dayFeed.features) ? dayFeed.features : [];

  const filterFeatures = (list) =>
    list
      .map((f) => {
        const coords = f.geometry?.coordinates || [];
        const props = f.properties || {};
        const eqLon = Number(coords[0]);
        const eqLat = Number(coords[1]);
        const depthKm = Number(coords[2] ?? 10);
        const mag = Number(props.mag ?? 0);
        if (!Number.isFinite(eqLat) || !Number.isFinite(eqLon) || mag < minMag) return null;
        const distanceKm = haversineKm(cell.coarseLat, cell.coarseLon, eqLat, eqLon);
        if (distanceKm > radiusKm) return null;
        const est = estimateLocalMmi(mag, distanceKm, depthKm);
        return {
          id: f.id,
          magnitude: mag,
          place: props.place || "Unspecified seismic zone",
          timeIso: props.time ? new Date(props.time).toISOString() : null,
          depthKm: Math.round(depthKm * 10) / 10,
          distanceKm,
          estimatedLocalMmi: est.mmi,
          shakingLabel: est.label,
          tsunamiFlag: Boolean(props.tsunami),
          usgsUrl: props.url || `https://earthquake.usgs.gov/earthquakes/eventpage/${f.id}/executive`,
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.estimatedLocalMmi - a.estimatedLocalMmi || b.magnitude - a.magnitude);

  let nearby = filterFeatures(features);
  // If quiet in the past 24h, also inspect USGS 7-day M4.5+ feed so regional seismicity is grounded.
  if (nearby.length === 0) {
    try {
      const weekFeed = await fetchJsonWithTimeout(DATA_SOURCES.usgsWeek, fetchImpl);
      const weekNearby = filterFeatures(Array.isArray(weekFeed.features) ? weekFeed.features : []);
      if (weekNearby.length > 0) {
        nearby = weekNearby;
        feedUsed = DATA_SOURCES.usgsWeek;
        feedTitle = weekFeed.metadata?.title || "USGS M4.5+ Earthquakes (Past 7 Days)";
      }
    } catch {
      // Keep clean 24h empty result rather than failing the whole query.
    }
  }

  const strongest = nearby[0] || null;
  return {
    source: "USGS Earthquake Hazards Program",
    sourceUrl: feedUsed,
    feedTitle,
    fetchedAt,
    privacyCell: cell,
    radiusKm,
    minMag,
    globalEventsScanned: features.length,
    nearbyCount: nearby.length,
    strongest,
    events: nearby.slice(0, 8),
  };
}

/**
 * Fetch live Open-Meteo GloFAS river discharge forecast vs 30-day median baseline.
 */
export async function fetchRiverFloodRisk(lat, lon, options = {}) {
  const { fetchImpl = globalThis.fetch } = options;
  const cell = quantizeLocation(lat, lon);
  const fetchedAt = new Date().toISOString();
  const url = `${DATA_SOURCES.openMeteoFlood}?latitude=${cell.coarseLat}&longitude=${cell.coarseLon}&daily=river_discharge,river_discharge_mean,river_discharge_max&past_days=30&forecast_days=7`;
  const data = await fetchJsonWithTimeout(url, fetchImpl);

  const times = data.daily?.time || [];
  const series = data.daily?.river_discharge || [];
  const splitIdx = Math.max(0, times.length - 7);
  const pastVals = series.slice(0, splitIdx).filter((v) => typeof v === "number" && Number.isFinite(v));
  const forecastVals = series.slice(splitIdx).filter((v) => typeof v === "number" && Number.isFinite(v));
  const forecastTimes = times.slice(splitIdx);

  const baselineMedian = Math.round(median(pastVals) * 100) / 100;
  let peakForecast = 0;
  let peakDate = forecastTimes[0] || null;
  for (let i = 0; i < forecastVals.length; i++) {
    if (forecastVals[i] > peakForecast) {
      peakForecast = forecastVals[i];
      peakDate = forecastTimes[i] || peakDate;
    }
  }
  peakForecast = Math.round(peakForecast * 100) / 100;
  const ratio = baselineMedian > 0.5 ? Math.round((peakForecast / baselineMedian) * 100) / 100 : (peakForecast > 50 ? 2.0 : 1.0);

  let status = "Normal Flow";
  if (ratio >= 2.5 && peakForecast >= 25) status = "Flood Warning";
  else if (ratio >= 1.75 && peakForecast >= 15) status = "Flood Watch";
  else if (ratio >= 1.35 && peakForecast >= 10) status = "Elevated Discharge";

  return {
    source: "Open-Meteo GloFAS Global Flood API",
    sourceUrl: url,
    fetchedAt,
    privacyCell: cell,
    unit: data.daily_units?.river_discharge || "m³/s",
    baselineMedian30d: baselineMedian,
    peakForecast7d: peakForecast,
    peakDate,
    dischargeRatio: ratio,
    status,
    dailySeries: forecastTimes.map((date, idx) => ({
      date,
      discharge: typeof forecastVals[idx] === "number" ? Math.round(forecastVals[idx] * 100) / 100 : null,
    })),
  };
}

/**
 * Fetch live Open-Meteo Air Quality & Wildfire Smoke telemetry.
 */
export async function fetchAirWildfireAqi(lat, lon, options = {}) {
  const { fetchImpl = globalThis.fetch } = options;
  const cell = quantizeLocation(lat, lon);
  const fetchedAt = new Date().toISOString();
  const url = `${DATA_SOURCES.openMeteoAir}?latitude=${cell.coarseLat}&longitude=${cell.coarseLon}&current=us_aqi,pm2_5,pm10,carbon_monoxide`;
  const data = await fetchJsonWithTimeout(url, fetchImpl);
  const cur = data.current || {};
  const usAqi = typeof cur.us_aqi === "number" ? Math.round(cur.us_aqi) : null;
  const cls = classifyUsAqi(usAqi);

  return {
    source: "Open-Meteo Air Quality API",
    sourceUrl: url,
    fetchedAt,
    privacyCell: cell,
    observedAt: cur.time || fetchedAt,
    usAqi,
    pm25: typeof cur.pm2_5 === "number" ? Math.round(cur.pm2_5 * 10) / 10 : null,
    pm10: typeof cur.pm10 === "number" ? Math.round(cur.pm10 * 10) / 10 : null,
    carbonMonoxide: typeof cur.carbon_monoxide === "number" ? Math.round(cur.carbon_monoxide) : null,
    tier: cls.tier,
    guidance: cls.guidance,
  };
}

/**
 * Fetch live NOAA / National Weather Service official CAP active alerts (US coverage).
 */
export async function fetchOfficialNwsAlerts(lat, lon, options = {}) {
  const { fetchImpl = globalThis.fetch } = options;
  const cell = quantizeLocation(lat, lon);
  const fetchedAt = new Date().toISOString();
  const url = `${DATA_SOURCES.nwsAlerts}?point=${cell.coarseLat},${cell.coarseLon}`;

  try {
    const data = await fetchJsonWithTimeout(url, fetchImpl, 10000);
    const features = Array.isArray(data.features) ? data.features : [];
    const alerts = features.slice(0, 6).map((f) => {
      const p = f.properties || {};
      return {
        id: p.id || f.id,
        event: p.event || "Weather Advisory",
        severity: p.severity || "Unknown",
        urgency: p.urgency || "Unknown",
        headline: p.headline || p.event || "Official NWS Alert",
        expires: p.expires || null,
        senderName: p.senderName || "NOAA National Weather Service",
      };
    });
    return {
      source: "NOAA National Weather Service CAP API",
      sourceUrl: url,
      fetchedAt,
      privacyCell: cell,
      coverage: "US_COVERED",
      activeCount: alerts.length,
      alerts,
    };
  } catch (err) {
    // NOAA NWS returns HTTP 400/404 outside US territories; report clearly rather than inventing data.
    return {
      source: "NOAA National Weather Service CAP API",
      sourceUrl: url,
      fetchedAt,
      privacyCell: cell,
      coverage: "OUTSIDE_US_OR_UNAVAILABLE",
      activeCount: 0,
      alerts: [],
      note: `NOAA/NWS CAP alerts cover United States territories only (${err.message}). Global USGS seismic, GloFAS river flood, and Open-Meteo AQI feeds remain active.`,
    };
  }
}

/**
 * Deterministic multi-hazard composite risk scoring (0-100) and UI Threat Regime.
 */
export function evaluateCompositeThreat({ seismic, flood, air, nws }) {
  let score = 0;
  const drivers = [];

  if (seismic?.strongest) {
    const eq = seismic.strongest;
    let eqPts = 0;
    if (eq.tsunamiFlag || eq.estimatedLocalMmi >= 6.5 || eq.magnitude >= 6.5) eqPts = 75;
    else if (eq.estimatedLocalMmi >= 5.0 || (eq.magnitude >= 5.0 && eq.distanceKm <= 150)) eqPts = 55;
    else if (eq.estimatedLocalMmi >= 3.5 || (eq.magnitude >= 4.0 && eq.distanceKm <= 250)) eqPts = 32;
    else if (seismic.nearbyCount > 0) eqPts = 14;
    score = Math.max(score, eqPts);
    drivers.push(
      `USGS Seismic: M${eq.magnitude.toFixed(1)} (${eq.place}, ${eq.distanceKm} km away, est. MMI ${eq.estimatedLocalMmi}${eq.tsunamiFlag ? ", TSUNAMI FLAG" : ""}) [${eq.id}]`
    );
  } else {
    drivers.push("USGS Seismic: 0 nearby M2.5+ events inside scan radius.");
  }

  if (flood) {
    let floodPts = 0;
    if (flood.status === "Flood Warning") floodPts = 72;
    else if (flood.status === "Flood Watch") floodPts = 48;
    else if (flood.status === "Elevated Discharge") floodPts = 26;
    score = Math.max(score, floodPts);
    if (floodPts >= 26) score = Math.min(100, score + 6);
    drivers.push(
      `GloFAS River Flood: ${flood.status} (7d peak ${flood.peakForecast7d} ${flood.unit} vs 30d median ${flood.baselineMedian30d} ${flood.unit}, ratio ${flood.dischargeRatio}x)`
    );
  }

  if (air && air.usAqi !== null) {
    let aqiPts = 0;
    if (air.usAqi >= 201) aqiPts = 76;
    else if (air.usAqi >= 151) aqiPts = 52;
    else if (air.usAqi >= 101) aqiPts = 30;
    else if (air.usAqi >= 51) aqiPts = 10;
    score = Math.max(score, aqiPts);
    drivers.push(`Open-Meteo Air/Smoke: US AQI ${air.usAqi} (${air.tier}), PM2.5 ${air.pm25 ?? "n/a"} µg/m³`);
  }

  if (nws?.alerts?.length) {
    const severe = nws.alerts.some((a) => /Extreme|Severe/i.test(a.severity));
    const nwsPts = severe ? 68 : 34;
    score = Math.max(score, nwsPts);
    drivers.push(`NOAA/NWS CAP: ${nws.activeCount} active alert(s) — top: ${nws.alerts[0].event} (${nws.alerts[0].severity})`);
  }

  let regime = "BASELINE";
  let regimeHeadline = "Baseline Readiness — Calm Local Conditions";
  if (score >= 75) {
    regime = "EMERGENCY";
    regimeHeadline = "Emergency Action Mode — Active Severe Hazard Detected";
  } else if (score >= 50) {
    regime = "WATCH";
    regimeHeadline = "Active Hazard Watch — Prepare Go-Bag & Medical Cold-Chain";
  } else if (score >= 25) {
    regime = "ADVISORY";
    regimeHeadline = "Advisory Monitoring — Elevated Regional Telemetry";
  }

  return { score, regime, regimeHeadline, drivers };
}

/**
 * Run all 4 live scientific feeds on a coarse 0.1-degree privacy cell and
 * bind the grounded telemetry to a verifiable Web Crypto SHA-256 Attestation Seal.
 */
export async function runLiveHazardScan(lat, lon, regionLabel = "Custom Coordinates", options = {}) {
  const cell = quantizeLocation(lat, lon);
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  const [seismic, flood, air, nws] = await Promise.all([
    fetchLiveEarthquakes(cell.coarseLat, cell.coarseLon, { radiusKm: options.radiusKm || 350, minMag: options.minMag || 2.5, fetchImpl }),
    fetchRiverFloodRisk(cell.coarseLat, cell.coarseLon, { fetchImpl }),
    fetchAirWildfireAqi(cell.coarseLat, cell.coarseLon, { fetchImpl }),
    fetchOfficialNwsAlerts(cell.coarseLat, cell.coarseLon, { fetchImpl }),
  ]);

  const threat = evaluateCompositeThreat({ seismic, flood, air, nws });
  const sealedAt = new Date().toISOString();
  const attestationBody = {
    schema: "quakeshield-hazard-seal/v1",
    regionLabel,
    privacyCell: cell,
    piiTransmitted: false,
    sealedAt,
    threat,
    evidence: {
      usgsTopEventId: seismic.strongest?.id || null,
      usgsTopMagnitude: seismic.strongest?.magnitude ?? null,
      usgsTopDistanceKm: seismic.strongest?.distanceKm ?? null,
      glofasStatus: flood.status,
      glofasPeakDischarge: flood.peakForecast7d,
      glofasDischargeRatio: flood.dischargeRatio,
      usAqi: air.usAqi,
      pm25: air.pm25,
      nwsActiveCount: nws.activeCount,
      nwsTopAlertId: nws.alerts[0]?.id || null,
    },
  };
  const sha256 = await sha256Hex(canonicalJson(attestationBody));

  return {
    mode: "LIVE_TELEMETRY",
    regionLabel,
    privacyCell: cell,
    sealedAt,
    threat,
    seismic,
    flood,
    air,
    nws,
    seal: {
      algorithm: "SHA-256",
      digest: sha256,
      shortId: `QS-${sha256.slice(0, 12).toUpperCase()}`,
      payload: attestationBody,
    },
  };
}
