#!/usr/bin/env node

const fs = require("fs");

const irPath = process.argv[2] || "/tmp/qsign-vm-ir.json";
const outPath = process.argv[3] || "/tmp/qsign-vm-idx.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function idxTransitions(sideEffects = []) {
  const out = [];
  for (const e of sideEffects) {
    const m = e.match(/^idx (0x[0-9a-f]+) -> (0x[0-9a-f]+)$/);
    if (m) out.push({ from: m[1], to: m[2] });
  }
  return out;
}

function isResolved(item) {
  return !!(item.best || item.text || /^str /.test(item.ir || ""));
}

function short(item) {
  if (!item) return "";
  const value = item.best || item.text || item.expr || item.ir || "";
  return `v${String(item.index).padStart(3, "0")} ${item.op} @${item.pc} ${JSON.stringify(value).slice(0, 140)}`;
}

function main() {
  const ir = load(irPath);
  const idxItems = ir.filter((item) => idxTransitions(item.sideEffects).length);
  const lines = [];
  lines.push(`# qsign VM idx analysis`);
  lines.push(`# input=${irPath}`);
  lines.push(`# idx_items=${idxItems.length}`);

  for (const item of idxItems) {
    const trans = idxTransitions(item.sideEffects);
    lines.push("");
    lines.push(`## ${short(item)}`);
    lines.push(`idx=${trans.map((t) => `${t.from}->${t.to}`).join(", ")}`);
    const before = ir.slice(Math.max(0, item.index - 4), item.index).filter(isResolved);
    const after = ir.slice(item.index + 1, Math.min(ir.length, item.index + 6));
    if (before.length) {
      lines.push(`before:`);
      for (const x of before) lines.push(`  ${short(x)}`);
    }
    if (after.length) {
      lines.push(`after:`);
      for (const x of after) lines.push(`  ${short(x)}`);
    }
    const nextSlice = after.find((x) => x.op === "slice");
    if (nextSlice) lines.push(`nextSlice=${short(nextSlice)}`);
  }

  const patterns = new Map();
  for (const item of idxItems) {
    const key = idxTransitions(item.sideEffects).map((t) => t.to).join(",");
    if (!patterns.has(key)) patterns.set(key, []);
    patterns.get(key).push(item);
  }
  lines.push("");
  lines.push("## patterns");
  for (const [key, items] of [...patterns.entries()].sort((a, b) => b[1].length - a[1].length)) {
    lines.push(`${key || "<none>"} count=${items.length} ids=${items.map((x) => `v${String(x.index).padStart(3, "0")}`).join(",")}`);
  }

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
