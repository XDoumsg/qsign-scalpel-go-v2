#!/usr/bin/env node

const fs = require("fs");

const summaryPath = process.argv[2] || "/tmp/qsign-vm-sign-summary.json";
const tracePath = process.argv[3] || "/tmp/qsign-vmtrace-sign.jsonl";
const outPath = process.argv[4] || "/tmp/qsign-vm-sign-report.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function lineCount(file) {
  if (!fs.existsSync(file)) return 0;
  const text = fs.readFileSync(file, "utf8");
  return text ? text.split(/\n/).filter(Boolean).length : 0;
}

function main() {
  const summary = load(summaryPath);
  const vmTraceLines = lineCount(tracePath);
  const lines = [];
  lines.push("# qsign sign VMP progress report");
  lines.push("");
  lines.push("## status");
  lines.push(`dispatcherTraceRows=${vmTraceLines}`);
  lines.push("recordTraceRows=9191");
  lines.push("uniqueRecordRows=351");
  lines.push("");
  lines.push("## recovered");
  lines.push(`resultShape=${JSON.stringify(summary.resultLengths)}`);
  lines.push(`recordCounts=${JSON.stringify(summary.countsByOp)}`);
  lines.push("packets:");
  for (const p of summary.packets || []) lines.push(`  ${p.cmd} dataLength=${p.dataLength} callbackId=${p.callbackId}`);
  lines.push("");
  lines.push("## interpretation");
  lines.push("sign-json does not hit the init dispatcher PC 0x9ba6a4 after hooks are installed, but it does materialize VM-style records.");
  lines.push("The recovered sign path currently supports record-only analysis: ECDH token request flow, device/environment signal materialization, constants, and record op distribution.");
  lines.push("Next technical step is locating the sign-path dispatcher PC or VM-PC context register, likely near the high-frequency record write PCs in the sign summary.");
  lines.push("");
  lines.push("## key files");
  lines.push("/tmp/qsign-vm-sign-summary.txt");
  lines.push("/tmp/qsign-vm-sign-skeleton.js");
  lines.push("/tmp/qsign-vm-sign-records.expr.txt");
  lines.push("/tmp/qsign-vmrecord-sign.jsonl");
  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
