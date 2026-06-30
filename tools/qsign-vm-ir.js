#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2] || "/tmp/qsign-vmmerged-full.vminsns.jsonl";
const outPrefix = process.argv[3] || "/tmp/qsign-vm-ir";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function quote(s) {
  return JSON.stringify(s);
}

function irExpr(row) {
  if (row.best) return `str ${quote(row.best)}`;
  if (row.text) return `text ${quote(row.text)}`;
  const idxValues = (row.effects || [])
    .map((e) => e.match(/^idx 0x[0-9a-f]+ -> (0x[0-9a-f]+)$/))
    .filter(Boolean)
    .map((m) => Number.parseInt(m[1], 16));
  if (row.op === "cat" && row.expr === "cat()" && idxValues.length) {
    const count = Math.max(...idxValues) + 1;
    return `list_build? count=${count} idx=[${idxValues.join(",")}]`;
  }
  if (row.op === "slice" && /record\(small_0\)|const\(/.test(row.expr || "")) {
    return `list_get? ${row.expr}`;
  }
  if (row.op === "const") {
    const m = (row.expr || "").match(/const\((0x[0-9a-f]+)\)/);
    return `const ${m ? m[1] : "?"}`;
  }
  if (row.op === "small_0" || row.op === "small_2" || row.op === "small_3") return row.op;
  if (row.expr) return `${row.op} ${row.expr}`;
  return row.op || "unknown";
}

function main() {
  const rows = readJSONL(input);
  const lines = [];
  const json = [];
  lines.push(`# qsign VM IR from ${input}`);
  lines.push(`# count=${rows.length}`);
  for (const row of rows) {
    const id = `v${String(row.index).padStart(3, "0")}`;
    const expr = irExpr(row);
    const deps = [];
    for (const other of rows) {
      if (other.index >= row.index) break;
      if ((row.expr || "").includes(other.vmPc)) deps.push(`v${String(other.index).padStart(3, "0")}`);
    }
    const side = [];
    for (const e of row.effects || []) {
      if (e.startsWith("idx ")) side.push(e);
      if (e.startsWith("acc ")) side.push(e);
    }
    const line = [
      `${id} @${row.vmPc}`,
      `= ${expr}`,
      `; op=${row.op}`,
      `next=${row.nextVmPc || "?"}`,
      deps.length ? `deps=[${deps.join(",")}]` : "",
      side.length ? `side=${JSON.stringify(side)}` : "",
    ].filter(Boolean).join(" ");
    lines.push(line);
    json.push({
      id,
      index: row.index,
      pc: row.vmPc,
      next: row.nextVmPc,
      op: row.op,
      expr: row.expr,
      text: row.text,
      best: row.best,
      ir: expr,
      deps,
      sideEffects: side,
      recordSeq: row.recordSeq,
      handler: row.handler,
    });
  }
  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify(json, null, 2));
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
}

main();
