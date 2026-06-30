#!/usr/bin/env node

const fs = require("fs");

const irPath = process.argv[2] || "/tmp/qsign-vm-ir.json";
const outPath = process.argv[3] || "/tmp/qsign-vm-listflow.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function isBuild(x) {
  return /^list_build\?/.test(x.ir || "");
}

function isGet(x) {
  return /^list_get\?/.test(x.ir || "") || (x.op === "slice" && /^slice /.test(x.ir || ""));
}

function value(x) {
  return x.best || x.text || x.expr || x.ir || "";
}

function short(x) {
  return `${x.id} @${x.pc} ${x.op} ${JSON.stringify(value(x)).slice(0, 120)}`;
}

function main() {
  const ir = load(irPath);
  const lines = [];
  const edges = [];
  lines.push(`# qsign VM list flow`);
  lines.push(`# input=${irPath}`);

  for (const build of ir.filter(isBuild)) {
    const after = ir.slice(build.index + 1, Math.min(ir.length, build.index + 10));
    const gets = after.filter(isGet);
    const elems = after.filter((x) => x.best || x.text).slice(0, 8);
    const firstGet = gets[0] || null;
    lines.push("");
    lines.push(`## build ${short(build)}`);
    lines.push(`candidateElems=${elems.map(short).join(" | ") || "<none>"}`);
    if (firstGet) {
      lines.push(`firstGet=${short(firstGet)}`);
      edges.push({ from: build.id, to: firstGet.id, build: short(build), get: short(firstGet), elements: elems.map((x) => ({ id: x.id, value: value(x), op: x.op, pc: x.pc })) });
    }
    if (gets.length > 1) lines.push(`otherGets=${gets.slice(1).map(short).join(" | ")}`);
  }

  lines.push("");
  lines.push("## edges");
  for (const e of edges) {
    lines.push(`${e.from} -> ${e.to} elems=[${e.elements.map((x) => `${x.id}:${JSON.stringify(x.value)}`).join(", ")}]`);
  }

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(edges, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
