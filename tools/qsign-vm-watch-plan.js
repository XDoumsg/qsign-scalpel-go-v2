#!/usr/bin/env node

const fs = require("fs");

const candidatePath = process.argv[2];
const outPrefix = process.argv[3] || "/tmp/qsign-vm-watch-plan";

if (!candidatePath) {
  console.error("usage: node tools/qsign-vm-watch-plan.js <candidate-algorithm.json> [out-prefix]");
  process.exit(2);
}

const data = JSON.parse(fs.readFileSync(candidatePath, "utf8"));
const candidates = data.candidates || [];

function add(map, key, item) {
  if (!key) return;
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(item);
}

const watched = new Map();
for (const ev of candidates) {
  for (const [name, field] of Object.entries(ev.fields || {})) {
    if (field.pointerKind === "vm_heap" || field.pointerKind === "stack" || /^0x20a/.test(field.value) || /^0x208/.test(field.value)) {
      add(watched, field.value, { seq: ev.seq, base: ev.base, op: ev.op, field: name, kind: field.pointerKind || "heap-ish", expression: ev.expression });
    }
    if (field.deref && field.deref.ptr) {
      add(watched, field.deref.ptr, { seq: ev.seq, base: ev.base, op: ev.op, field: name, kind: "deref", expression: ev.expression });
    }
  }
}

const rows = [...watched.entries()].sort((a, b) => a[0].localeCompare(b[0]));
const lines = [];
lines.push("# qsign sign candidate buffer watch plan");
lines.push("");
lines.push("## watch addresses");
for (const [addr, uses] of rows) {
  lines.push(`${addr} uses=${uses.length}`);
  for (const use of uses.slice(0, 8)) lines.push(`  seq=${use.seq} ${use.base} ${use.op} field=${use.field} kind=${use.kind} ${use.expression}`);
}
lines.push("");
lines.push("## next trace idea");
lines.push("Add a focused mem read/write tracer for these addresses with +/-0x100 ranges, then correlate later reads/writes with sign/extra/token return construction.");

const json = { watches: Object.fromEntries(rows), watchRanges: rows.map(([addr]) => ({ start: addr, endHint: `addr+0x100` })) };
fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
fs.writeFileSync(`${outPrefix}.json`, JSON.stringify(json, null, 2));
console.log(`${outPrefix}.txt`);
console.log(`${outPrefix}.json`);
