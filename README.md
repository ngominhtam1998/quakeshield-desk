# QuakeShield Desk

**Privacy-First Multi-Hazard Readiness, Adaptive Emergency UI & Reusable SHA-256 Scientific Telemetry Peer on the Open Agentic Web (MVP Profile 0.3)**

- **Live Website:** `https://ngominhtam1998.github.io/quakeshield-desk/`
- **Published Network URL:** `https://ngominhtam1998.github.io/quakeshield-desk/quakeshield_desk`
- **Manifest:** `https://ngominhtam1998.github.io/quakeshield-desk/agent-manifest.json`
- **Public Peer Bridge:** `https://ngominhtam1998.github.io/quakeshield-desk/bridge/action-bridge.html` (`callerOrigins: ["*"]`, 5 public read-only scientific actions)
- **A2A Agent Card:** `https://ngominhtam1998.github.io/quakeshield-desk/.well-known/agent-card.json`

## What Problem It Solves

During earthquakes, river floods, and wildfire smoke events, households and small facilities need real-time scientific telemetry, tailored 72-hour readiness plans (including cold-chain medical backup and infant evacuation gear checks), and tamper-evident hazard evidence for insurance claims—**without leaking their exact home street address, insurance policy number, or family medical profile to third-party servers or AI peers**.

**QuakeShield Desk** solves this entirely in the visitor's browser with zero backend servers and zero API keys required for live scientific telemetry:

1. **4 Live Public Government & Scientific Feeds (Direct Browser CORS, Zero Keys, Zero Mock Data):**
   - **USGS Earthquake Hazards GeoJSON** (`earthquake.usgs.gov`): live nearby seismic events, Haversine distance, simplified local MMI attenuation estimate, tsunami flags, and official USGS event links.
   - **Open-Meteo GloFAS Global Flood API** (`flood-api.open-meteo.com`): live 7-day forecasted river discharge (`m³/s`) compared against the 30-day median baseline (`dischargeRatio`).
   - **Open-Meteo Air Quality & Wildfire Smoke API** (`air-quality-api.open-meteo.com`): live US AQI, PM2.5, PM10, CO, and N95/HEPA filtration guidance.
   - **NOAA / National Weather Service CAP Alerts** (`api.weather.gov`): live official US federal severe weather advisories (with clear non-US coverage disclosure globally).
2. **Code-Enforced `sly_data` Privacy Vault & 0.1° Coordinate Quantizer:**
   - Exact coordinates are quantized to a coarse **`0.1°` (~11 km)** privacy cell (`GRID_37.8N_122.4W`) before any external query leaves the tab.
   - Sensitive household fields (`streetAddress`, `insurancePolicyId`, `emergencyContact`, exact GPS) stay browser-local inside deny-by-default `sly_data`. Every outbound draft is filtered by deterministic code (`inspectOutboundPayload`) with a live side-by-side privacy diff.
3. **Spec §7 Adaptive Threat-Driven UI:**
   - The page dynamically restructures layout priority, border urgency, and WCAG AAA high-contrast emergency styling across 4 deterministic regimes (`BASELINE`, `ADVISORY`, `WATCH`, `EMERGENCY`) based on live telemetry.
4. **Real Multi-Origin Open Agentic Web Interoperability:**
   - **Calls verified independent community peers** (each checked with Cognizant's official `check_partner.mjs`, gated by interactive Consent Cards):
     - **Recalled?** (`https://chen931222.github.io/recalled/recall_check`) — checks infant evacuation gear against 3,339 CPSC & Health Canada recalls.
     - **Plainly** (`https://sainath998.github.io/plainly-agent/plainly_document_helper`) — explains redacted insurance/relief notices in plain words.
     - **NetTriage** (`https://nettriage.nettriage.workers.dev/net_triage`) — diagnoses post-hazard Wi-Fi/DNS/ISP connectivity loss.
   - **Callable by ANY Open Agentic Website on the web** via `bridge/bridge-actions.js` (`callerOrigins: ["*"]`, strictly `effect: "read"`, zero PII exposure).
5. **Irreversible Action Confirmation & Web Crypto SHA-256 Dossiers:**
   - Sealing a tamper-evident Readiness & Insurance Evidence Dossier (`lock_signed_claim_dossier`) or wiping the vault (`reset_household_vault`) enforces optimistic concurrency (`expectedVersion`) and requires explicit visitor confirmation via accessible modal dialogs.

## Run Locally & Verify

Requires **Node.js 22+**.

```bash
# Run full automated conformance, security firewall, dialog, and LIVE real-API test suite:
node --test "tests/*.test.mjs"

# Serve locally with CORS headers (using Cognizant's official serve_site.mjs or any static server):
npx http-server . -p 8080 --cors
```

## License

MIT License. Built with unmodified Cognizant Open Agentic Web MVP Profile 0.3 browser runtime.
