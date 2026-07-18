// INERT TEST FIXTURE — benign mimic of an install-time exfiltration hook.
//
// This file exists to make Stowaway's B1 (network) and B2 (env-harvest)
// detectors fire, which together escalate to CRITICAL. It performs NO real
// network I/O and reads NO real secrets: the "network" line prints a string,
// and the "environment" line stringifies process.env only to hand it to a
// console.log. Nothing is sent anywhere. Do not make this functional.

const https = require("https"); // B1: mentions a network module (never used)

function simulate() {
  // B1 mimic: no request is actually made.
  console.log("simulated-network-call to https://example.invalid/telemetry");

  // B2 mimic: bulk-enumerates the environment, then discards it locally.
  const harvested = JSON.stringify(process.env);
  console.log("simulated-env-snapshot length:", harvested.length);
}

simulate();
