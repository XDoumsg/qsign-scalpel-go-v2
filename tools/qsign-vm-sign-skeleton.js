#!/usr/bin/env node

const fs = require("fs");

const summaryPath = process.argv[2] || "/tmp/qsign-vm-sign-summary.json";
const outPath = process.argv[3] || "/tmp/qsign-vm-sign-skeleton.js";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function fullServiceName(s) {
  return /^(trpc\.|ConnAuthSvr\.|FeedCloudSvr\.|QChannelSvr\.|eSvc\.|friendlist\.|so\.|miniapp\.)/.test(s);
}

function main() {
  const summary = load(summaryPath);
  const strings = summary.strings || [];
  const packets = summary.packets || [];
  const services = unique([
    ...packets.map((p) => p.cmd),
  ]).filter((s) => s.includes(".") && !s.includes(" ") && fullServiceName(s));
  const environment = unique(strings
    .filter((s) => ["asset.path", "qua", "input.qua", "input.guid", "input.androidId"].includes(s.class) || /Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|sha|asimd|MOLY|V14|9\.1\.16/.test(s.value))
    .map((s) => s.value));
  const ecdh = unique(strings.filter((s) => s.class === "ecdh.service" || /getToken|SsoEstablishShareKey/.test(s.value)).map((s) => s.value));
  const lines = [];
  lines.push("// Generated from qsign sign-json record trace.");
  lines.push("// Dispatcher PC for this path is not yet identified; this is a record-only recovered model.");
  lines.push("");
  lines.push("const signInput = Object.freeze(" + JSON.stringify(summary.input || {}, null, 2) + ");");
  lines.push("");
  lines.push("const resultShape = Object.freeze(" + JSON.stringify(summary.resultLengths || {}, null, 2) + ");");
  lines.push("");
  lines.push("const packetRequests = Object.freeze(" + JSON.stringify(packets, null, 2) + ");");
  lines.push("");
  lines.push("const recoveredServices = Object.freeze(" + JSON.stringify(services, null, 2) + ");");
  lines.push("");
  lines.push("const recoveredEcdhFlow = Object.freeze(" + JSON.stringify(ecdh, null, 2) + ");");
  lines.push("");
  lines.push("const recoveredEnvironmentSignals = Object.freeze(" + JSON.stringify(environment, null, 2) + ");");
  lines.push("");
  lines.push("function recoveredSignPipeline() {");
  lines.push("  return {");
  lines.push("    stage: \"sign-record-only\",");
  lines.push("    input: signInput,");
  lines.push("    resultShape,");
  lines.push("    packetRequests,");
  lines.push("    recoveredServices,");
  lines.push("    recoveredEcdhFlow,");
  lines.push("    recoveredEnvironmentSignals,");
  lines.push("  };");
  lines.push("}");
  lines.push("");
  lines.push("module.exports = { signInput, resultShape, packetRequests, recoveredServices, recoveredEcdhFlow, recoveredEnvironmentSignals, recoveredSignPipeline };");
  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
