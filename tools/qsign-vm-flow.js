#!/usr/bin/env node

const fs = require("fs");

const execPath = process.argv[2] || "/tmp/qsign-vm-exec.json";
const irPath = process.argv[3] || "/tmp/qsign-vm-ir.json";
const outPath = process.argv[4] || "/tmp/qsign-vm-flow.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function idxPattern(sideEffects = []) {
  const vals = [];
  for (const e of sideEffects) {
    const m = e.match(/^idx (0x[0-9a-f]+) -> (0x[0-9a-f]+)$/);
    if (m) vals.push(m[2]);
  }
  return vals.join(",");
}

function accPattern(sideEffects = []) {
  const vals = [];
  for (const e of sideEffects) {
    const m = e.match(/^acc (0x[0-9a-f]+) -> (0x[0-9a-f]+)$/);
    if (m) vals.push(`${m[1]}->${m[2]}`);
  }
  return vals.join(",");
}

function main() {
  const exec = load(execPath);
  const ir = load(irPath);
  const byId = new Map(ir.map((x) => [x.id, x]));
  const unresolved = exec.unresolved.map((u) => ({ ...u, ir: byId.get(u.id) }));
  const groups = new Map();
  for (const u of unresolved) {
    const key = `${u.op}|idx:${idxPattern(u.ir && u.ir.sideEffects)}|acc:${accPattern(u.ir && u.ir.sideEffects)}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(u);
  }

  const lines = [];
  lines.push(`# qsign VM unresolved flow`);
  lines.push(`# exec=${execPath}`);
  lines.push(`# unresolved=${unresolved.length}`);
  for (const [key, items] of [...groups.entries()].sort((a, b) => b[1].length - a[1].length)) {
    lines.push("");
    lines.push(`## ${key} count=${items.length}`);
    for (const u of items) {
      const i = u.ir || {};
      lines.push(`${u.id} @${u.pc} expr=${u.expr || ""} next=${i.next || ""}`);
    }
  }
  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
