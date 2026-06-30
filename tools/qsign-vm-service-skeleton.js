#!/usr/bin/env node

const fs = require("fs");

const hostmapPath = process.argv[2] || "/tmp/qsign-vm-tail-hostmap.json";
const outPath = process.argv[3] || "/tmp/qsign-vm-tail-service-skeleton.js";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function main() {
  const hostmap = load(hostmapPath);
  const table = hostmap.servicesByClass || {};
  const lines = [];
  lines.push("// Generated from qsign VM init trace.");
  lines.push("// This models the recovered service/command table materialized by the VMP.");
  lines.push("");
  lines.push("const serviceTable = Object.freeze(" + JSON.stringify(table, null, 2) + ");");
  lines.push("");
  lines.push("function flattenServiceTable(table) {");
  lines.push("  return Object.values(table).flat();");
  lines.push("}");
  lines.push("");
  lines.push("function hasService(cmd) {");
  lines.push("  return flattenServiceTable(serviceTable).includes(cmd);");
  lines.push("}");
  lines.push("");
  lines.push("function servicesByClass(kind) {");
  lines.push("  return serviceTable[kind] || [];");
  lines.push("}");
  lines.push("");
  lines.push("function initVmRecoveredModel() {");
  lines.push("  return {");
  lines.push("    traceMode: \"init\",");
  lines.push("    inputTableRole: \"init-time command/service table\",");
  lines.push("    slot2ObservedValue: \"eSvc.GetSignV2\",");
  lines.push("    serviceTable,");
  lines.push("    allServices: flattenServiceTable(serviceTable),");
  lines.push("  };");
  lines.push("}");
  lines.push("");
  lines.push("module.exports = { serviceTable, flattenServiceTable, hasService, servicesByClass, initVmRecoveredModel };");
  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
