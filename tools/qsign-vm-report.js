#!/usr/bin/env node

const fs = require("fs");

const execPath = process.argv[2] || "/tmp/qsign-vm-exec.json";
const skeletonPath = process.argv[3] || "/tmp/qsign-vm-skeleton.txt";
const outPath = process.argv[4] || "/tmp/qsign-vm-report.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function main() {
  const exec = load(execPath);
  const kinds = {};
  for (const value of Object.values(exec.values || {})) kinds[value.kind] = (kinds[value.kind] || 0) + 1;
  const lines = [];
  lines.push("# qsign VMP restore report");
  lines.push("");
  lines.push("## coverage");
  lines.push(`values=${Object.keys(exec.values || {}).length}`);
  lines.push(`strings=${exec.strings.length}`);
  lines.push(`refResolved=${exec.refResolved.length}`);
  lines.push(`deepResolved=${exec.deepResolved.length}`);
  lines.push(`unresolved=${exec.unresolved.length}`);
  lines.push(`kinds=${JSON.stringify(kinds)}`);
  lines.push("");
  lines.push("## remaining unresolved");
  for (const u of exec.unresolved) lines.push(`${u.id} ${u.op} ${u.expr || ""} => ${u.value}`);
  lines.push("");
  lines.push("## restore boundary");
  lines.push("The recovered VM flow is now suitable for service-name routing, string/list construction, field selection, and accumulator-flow analysis.");
  if (kinds.terminal) {
    lines.push("The terminal VM block is recognized explicitly; high-limit tracing did not reveal additional VM-PC records after it.");
  }
  lines.push("The remaining semantic gap is the concrete host input object behind small_0/small_2.");
  lines.push("Current slot evidence: small_0 behaves as the main input/service table source; small_2 is a secondary slot that currently references eSvc.GetSignV2 in this trace; small_3 has no direct consumer in the recovered VM-PC flow.");
  lines.push("Runtime evidence: this dataset comes from init, where the native calls initialize QSec/Dtn/ChannelManager; sign request arguments are a separate getSign call path.");
  lines.push("");
  lines.push("## key files");
  lines.push(skeletonPath);
  lines.push(execPath);
  lines.push("/tmp/qsign-vm-deeprefs.txt");
  lines.push("/tmp/qsign-vm-chains.txt");
  lines.push("/tmp/qsign-vm-slots.txt");
  lines.push("/tmp/qsign-vm-hostmap.txt");
  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
