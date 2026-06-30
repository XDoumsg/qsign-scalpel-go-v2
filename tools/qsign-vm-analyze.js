#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2] || "/tmp/qsign-vmmerged-full.vminsns.jsonl";
const outPrefix = process.argv[3] || "/tmp/qsign-vm-analysis";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function add(map, key, n = 1) {
  map.set(key, (map.get(key) || 0) + n);
}

function top(map, limit = 20) {
  return [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, limit);
}

function fieldShape(expr) {
  if (!expr) return "";
  return expr.replace(/0x[0-9a-f]+/g, "0x?").replace(/"[^"]*"/g, '"str"');
}

function main() {
  const rows = readJSONL(input);
  const byOp = new Map();
  const handlers = new Map();
  const best = [];
  const unresolved = [];

  for (const row of rows) {
    if (!byOp.has(row.op)) {
      byOp.set(row.op, {
        count: 0,
        handlers: new Map(),
        effects: new Map(),
        shapes: new Map(),
        examples: [],
      });
    }
    const item = byOp.get(row.op);
    item.count++;
    if (row.handler) {
      add(item.handlers, row.handler);
      add(handlers, `${row.op} ${row.handler}`);
    }
    for (const effect of row.effects || []) add(item.effects, effect.replace(/0x[0-9a-f]+/g, "0x?"));
    add(item.shapes, fieldShape(row.expr || ""));
    if (item.examples.length < 8) {
      item.examples.push({
        index: row.index,
        pc: row.vmPc,
        expr: row.expr,
        best: row.best,
        text: row.text,
        effects: row.effects,
      });
    }
    if (row.best) best.push(row);
    if (!row.best && (!row.expr || row.expr === "cat()" || /record\(small_0\)/.test(row.expr))) {
      unresolved.push(row);
    }
  }

  const lines = [];
  lines.push(`# qsign VM analysis from ${input}`);
  lines.push(`# instructions=${rows.length}`);
  lines.push("");
  lines.push("## op summary");
  for (const [op, item] of [...byOp.entries()].sort((a, b) => b[1].count - a[1].count)) {
    lines.push(`op=${op} count=${item.count}`);
    lines.push(`  handlers=${top(item.handlers, 8).map(([k, v]) => `${k}(${v})`).join(" ")}`);
    lines.push(`  shapes=${top(item.shapes, 8).map(([k, v]) => `${JSON.stringify(k)}(${v})`).join(" ")}`);
    lines.push(`  effects=${top(item.effects, 8).map(([k, v]) => `${JSON.stringify(k)}(${v})`).join(" ")}`);
    for (const ex of item.examples) {
      lines.push(`  ex#${ex.index} pc=${ex.pc} expr=${ex.expr || ""}${ex.best ? ` best=${JSON.stringify(ex.best)}` : ""}`);
    }
  }

  lines.push("");
  lines.push("## resolved best strings");
  for (const row of best) {
    lines.push(`${String(row.index).padStart(3)} pc=${row.vmPc} op=${row.op} best=${JSON.stringify(row.best)} expr=${row.expr || ""}`);
  }

  lines.push("");
  lines.push("## unresolved candidates");
  for (const row of unresolved) {
    lines.push(`${String(row.index).padStart(3)} pc=${row.vmPc} op=${row.op} expr=${row.expr || ""} next=${row.nextVmPc || "?"}`);
  }

  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify({
    input,
    count: rows.length,
    ops: Object.fromEntries([...byOp.entries()].map(([op, item]) => [op, {
      count: item.count,
      handlers: Object.fromEntries(item.handlers),
      shapes: Object.fromEntries(item.shapes),
      effects: Object.fromEntries(item.effects),
      examples: item.examples,
    }])),
    resolvedBest: best.map((r) => ({ index: r.index, pc: r.vmPc, op: r.op, best: r.best, expr: r.expr })),
    unresolved: unresolved.map((r) => ({ index: r.index, pc: r.vmPc, op: r.op, expr: r.expr, next: r.nextVmPc })),
  }, null, 2));

  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
}

main();
