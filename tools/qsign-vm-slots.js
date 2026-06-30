#!/usr/bin/env node

const fs = require("fs");

const irPath = process.argv[2] || "/tmp/qsign-vm-tail-ir.json";
const execPath = process.argv[3] || "/tmp/qsign-vm-tail-exec.json";
const deepRefsPath = process.argv[4] || "/tmp/qsign-vm-tail-deeprefs.json";
const outPath = process.argv[5] || "/tmp/qsign-vm-tail-slots.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function valueLabel(id, values) {
  const v = values[id];
  if (!v) return id;
  switch (v.kind) {
    case "str":
    case "ref_str":
      return `${id}="${v.value}"`;
    case "const":
      return `${id}=${v.value}`;
    case "input_slot":
      return `${id}=${v.slot}`;
    case "ref_expr":
      return `${id}=${v.op}_refs(${(v.refs || []).join(",")})`;
    case "deep_expr":
      return `${id}=${v.expr}`;
    case "accumulate":
      return `${id}=${v.op}_accumulate`;
    case "terminal":
      return `${id}=${v.expr}`;
    default:
      return `${id}=${v.value || v.kind}`;
  }
}

function exprText(item, values) {
  const v = values[item.id];
  if (!v) return item.best || item.text || item.expr || item.ir || "";
  if (v.kind === "str" || v.kind === "ref_str") return JSON.stringify(v.value);
  if (v.kind === "ref_expr") return `${v.op}_refs(${(v.refs || []).map((id) => valueLabel(id, values)).join(", ")})`;
  if (v.kind === "deep_expr") return v.expr;
  if (v.kind === "input_slot") return `${v.slot}(${v.expr})`;
  if (v.kind === "accumulate") return `${v.op}_accumulate`;
  if (v.kind === "terminal") return v.expr;
  return item.best || item.text || item.expr || item.ir || JSON.stringify(v);
}

function main() {
  const ir = load(irPath);
  const exec = load(execPath);
  const deep = load(deepRefsPath);
  const values = exec.values || {};
  const lines = [];
  const json = [];
  const slotIds = ir.filter((x) => /^small_[023]$/.test(x.op)).map((x) => x.id);
  const deepById = new Map(deep.map((x) => [x.id, x]));

  lines.push("# qsign VM input/slot flow");
  lines.push(`# ir=${irPath}`);
  lines.push(`# exec=${execPath}`);
  lines.push("");

  for (const slotId of slotIds) {
    const slotIr = ir.find((x) => x.id === slotId);
    const direct = [];
    const indirect = [];
    for (const item of ir) {
      if (item.id === slotId) continue;
      const raw = JSON.stringify({ expr: item.expr, ir: item.ir, deps: item.deps, sideEffects: item.sideEffects });
      const val = JSON.stringify(values[item.id] || {});
      const deepText = JSON.stringify(deepById.get(item.id) || {});
      if (raw.includes(slotIr.op) || val.includes(slotId)) direct.push(item);
      else if (deepText.includes(slotIr.op)) indirect.push(item);
    }

    lines.push(`## ${slotId} ${slotIr.op} @${slotIr.pc}`);
    lines.push(`definition: ${slotIr.expr || slotIr.ir}`);
    lines.push(`value: ${valueLabel(slotId, values)}`);
    lines.push("");
    lines.push("direct consumers:");
    for (const item of direct) {
      lines.push(`  ${item.id} ${item.op} @${item.pc} => ${exprText(item, values)}${item.best ? ` best=${JSON.stringify(item.best)}` : ""}`);
    }
    if (!direct.length) lines.push("  <none>");
    lines.push("");
    lines.push("deep consumers:");
    for (const item of indirect) {
      const d = deepById.get(item.id);
      lines.push(`  ${item.id} ${item.op} @${item.pc} => ${exprText(item, values)} deep=${d ? d.self : ""}${item.best ? ` best=${JSON.stringify(item.best)}` : ""}`);
    }
    if (!indirect.length) lines.push("  <none>");
    lines.push("");

    json.push({
      id: slotId,
      op: slotIr.op,
      pc: slotIr.pc,
      value: values[slotId],
      direct: direct.map((x) => ({ id: x.id, op: x.op, pc: x.pc, expr: x.expr, value: values[x.id], best: x.best })),
      indirect: indirect.map((x) => ({ id: x.id, op: x.op, pc: x.pc, expr: x.expr, value: values[x.id], best: x.best, deep: deepById.get(x.id) })),
    });
  }

  fs.writeFileSync(outPath, lines.join("\n"));
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
