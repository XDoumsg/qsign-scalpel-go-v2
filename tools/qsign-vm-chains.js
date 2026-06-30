#!/usr/bin/env node

const fs = require("fs");

const execPath = process.argv[2] || "/tmp/qsign-vm-exec.json";
const outPath = process.argv[3] || "/tmp/qsign-vm-chains.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function valueLabel(id, values) {
  const v = values[id];
  if (!v) return `${id}:<missing>`;
  switch (v.kind) {
    case "str":
    case "ref_str":
      return `${id}:"${v.value}"`;
    case "const":
      return `${id}:${v.value}`;
    case "imm":
      return `${id}:imm(${v.imm}, ${v.arg})`;
    case "slice":
      return `${id}:slice(${v.source}, ${v.index})`;
    case "list_build?":
      return `${id}:list_build?(${v.count})`;
    case "list_get?":
      return `${id}:list_get?(${v.source})`;
    case "ref_expr":
      return `${id}:${v.op}_refs`;
    case "input_slot":
      return `${id}:${v.slot}(${v.expr})`;
    case "deep_expr":
      return `${id}:${v.expr}`;
    case "accumulate":
      return `${id}:${v.op}_accumulate`;
    case "terminal":
      return `${id}:${v.expr}`;
    default:
      return `${id}:${v.value || v.kind}`;
  }
}

function collectLeaves(id, values, seen = new Set()) {
  if (seen.has(id)) return [{ id, cycle: true }];
  seen.add(id);
  const v = values[id];
  if (!v) return [{ id, missing: true }];
  if (v.kind === "str" || v.kind === "ref_str" || v.kind === "const") return [{ id, value: v.value || "", kind: v.kind }];
  if (v.kind === "input_slot" || v.kind === "deep_expr") return [{ id, value: v.expr || "", kind: v.kind }];
  if (v.kind === "accumulate") return [{ id, value: (v.effects || []).join("; "), kind: v.kind }];
  if (v.kind === "terminal") return [{ id, value: v.expr || "", kind: v.kind }];
  if (v.kind !== "ref_expr" || !v.refs || !v.refs.length) return [{ id, kind: v.kind, value: v.value || "" }];
  const out = [];
  for (const ref of v.refs) out.push(...collectLeaves(ref, values, new Set(seen)));
  return out;
}

function main() {
  const exec = load(execPath);
  const values = exec.values || {};
  const refIds = Object.keys(values).filter((id) => values[id].kind === "ref_expr" || values[id].kind === "ref_str").sort();
  const lines = [];
  const json = [];
  lines.push("# qsign VM value chains");
  lines.push(`# exec=${execPath}`);
  lines.push(`# refs=${refIds.length}`);
  lines.push("");

  for (const id of refIds) {
    const v = values[id];
    const refs = v.refs || [];
    const leaves = collectLeaves(id, values);
    const uniqueLeaves = [];
    const leafKeys = new Set();
    for (const leaf of leaves) {
      const key = `${leaf.id}:${leaf.kind || ""}:${leaf.value || ""}:${leaf.cycle || ""}`;
      if (!leafKeys.has(key)) {
        leafKeys.add(key);
        uniqueLeaves.push(leaf);
      }
    }
    lines.push(`${valueLabel(id, values)}`);
    if (refs.length) lines.push(`  refs: ${refs.map((ref) => valueLabel(ref, values)).join(" | ")}`);
    lines.push(`  leaves: ${uniqueLeaves.map((leaf) => leaf.cycle ? `${leaf.id}:<cycle>` : valueLabel(leaf.id, values)).join(" | ")}`);
    lines.push("");
    json.push({ id, value: v, refs, leaves: uniqueLeaves });
  }

  fs.writeFileSync(outPath, lines.join("\n"));
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
