#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2] || "/tmp/qsign-vm-ir.json";
const outPrefix = process.argv[3] || "/tmp/qsign-vm-exec";
const refsPath = process.argv[4] || "";
const deepRefsPath = process.argv[5] || "";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function quote(s) {
  return JSON.stringify(s);
}

function normalizeValue(item) {
  if (item.best) return { kind: "str", value: item.best, why: "best" };
  if (item.text) return { kind: "str", value: item.text, why: "text" };
  const listBuildMatch = (item.ir || "").match(/^list_build\? count=(\d+) idx=\[([^\]]*)\]/);
  if (listBuildMatch) return { kind: "list_build?", count: Number(listBuildMatch[1]), idx: listBuildMatch[2].split(",").filter(Boolean).map(Number) };
  if ((item.ir || "").startsWith("list_get? ")) return { kind: "list_get?", source: item.ir.slice("list_get? ".length) };

  const constMatch = (item.expr || "").match(/^const\((0x[0-9a-f]+)\)$/);
  if (constMatch) return { kind: "const", value: constMatch[1] };

  const immMatch = (item.expr || "").match(/^imm\((0x[0-9a-f]+), (.*)\)$/);
  if (immMatch) return { kind: "imm", imm: immMatch[1], arg: immMatch[2] };

  const sliceMatch = (item.expr || "").match(/^slice\((.*), ([^)]+)\)$/);
  if (sliceMatch) return { kind: "slice", source: sliceMatch[1], index: sliceMatch[2] };

  if (item.expr === "cat()") return { kind: "unknown", value: `cat@${item.pc}` };
  if (/record\(small_/.test(item.expr || item.ir || "")) return { kind: "unknown", value: `${item.op}@${item.pc}` };
  return { kind: "unknown", value: `${item.op || "unknown"}@${item.pc}` };
}

function applySuggestion(value, item, suggestion) {
  if (!suggestion) return value;
  if (suggestion.suggestedValue) {
    return {
      kind: "ref_str",
      value: suggestion.suggestedValue,
      sourceKind: value.kind,
      why: "refs",
    };
  }
  if (suggestion.refIds && suggestion.refIds.length) {
    const op = item.op === "small_2" || item.op === "small_3" ? `slot_${item.op.slice("small_".length)}` : (item.op || value.kind);
    return {
      kind: "ref_expr",
      op,
      rawOp: item.op || value.kind,
      refs: [...new Set(suggestion.refIds)].filter((id) => id !== item.id),
      recursive: suggestion.refIds.includes(item.id),
      sourceKind: value.kind,
      why: "refs",
    };
  }
  return value;
}

function applyDeepRef(value, item, deepRef) {
  if (!deepRef || value.kind !== "unknown") return value;
  if (item.op === "small_0" || item.op === "small_2" || item.op === "small_3") {
    const slot = item.op === "small_0" ? "input_table" : `slot_${item.op.slice("small_".length)}`;
    return { kind: "input_slot", slot, rawSlot: item.op, expr: deepRef.self || item.op, why: "deeprefs" };
  }
  if (deepRef.self && !/^cat\(\)$/.test(deepRef.self)) {
    return { kind: "deep_expr", op: item.op || value.kind, expr: deepRef.self, why: "deeprefs" };
  }
  if (item.op === "cat" && item.expr === "cat()" && !item.next) {
    return { kind: "terminal", op: "cat", expr: "terminal_block(cat)", why: "next=null" };
  }
  if (item.op === "cat" && item.expr === "cat()" && (item.sideEffects || []).some((x) => x.startsWith("acc "))) {
    return { kind: "accumulate", op: "cat", effects: item.sideEffects.filter((x) => x.startsWith("acc ")), why: "sideEffects" };
  }
  return value;
}

function valueText(v) {
  switch (v.kind) {
    case "str":
      return quote(v.value);
    case "const":
      return v.value;
    case "imm":
      return `imm(${v.imm}, ${v.arg})`;
    case "slice":
      return `slice(${v.source}, ${v.index})`;
    case "list_build?":
      return `list_build?(${v.count})`;
    case "list_get?":
      return `list_get?(${v.source})`;
    case "ref_str":
      return quote(v.value);
    case "ref_expr": {
      const refs = v.refs.map((id) => `vm.${id}`).join(", ");
      return `${v.op}_refs([${refs}])${v.recursive ? " /* recursive */" : ""}`;
    }
    case "input_slot":
      return `${v.slot}(${v.expr})`;
    case "deep_expr":
      return v.expr;
    case "accumulate":
      return `${v.op}_accumulate(${v.effects.join(", ")})`;
    case "terminal":
      return v.expr;
    default:
      return v.value;
  }
}

function main() {
  const ir = load(input);
  const suggestions = refsPath && fs.existsSync(refsPath) ? load(refsPath) : [];
  const suggestionById = new Map(suggestions.map((s) => [s.id, s]));
  const deepRefs = deepRefsPath && fs.existsSync(deepRefsPath) ? load(deepRefsPath) : [];
  const deepRefById = new Map(deepRefs.map((s) => [s.id, s]));
  const env = new Map();
  const strings = [];
  const refResolved = [];
  const deepResolved = [];
  const unresolved = [];
  const lines = [];
  lines.push(`# qsign VM symbolic execution`);
  lines.push(`# input=${input}`);
  if (refsPath) lines.push(`# refs=${refsPath}`);
  if (deepRefsPath) lines.push(`# deeprefs=${deepRefsPath}`);
  lines.push(`# count=${ir.length}`);

  for (const item of ir) {
    const baseValue = normalizeValue(item);
    const value = applyDeepRef(applySuggestion(baseValue, item, suggestionById.get(item.id)), item, deepRefById.get(item.id));
    env.set(item.id, value);
    if (value.kind === "str" || value.kind === "ref_str") strings.push({ id: item.id, pc: item.pc, op: item.op, value: value.value, inferred: value.kind === "ref_str" });
    if (value.kind === "ref_expr" || value.kind === "ref_str") refResolved.push({ id: item.id, pc: item.pc, op: item.op, value });
    if (value.kind === "deep_expr" || value.kind === "input_slot" || value.kind === "accumulate" || value.kind === "terminal") deepResolved.push({ id: item.id, pc: item.pc, op: item.op, value });
    if (value.kind === "unknown") unresolved.push({ id: item.id, pc: item.pc, op: item.op, expr: item.expr, value: value.value });
    const side = item.sideEffects && item.sideEffects.length ? ` side=${JSON.stringify(item.sideEffects)}` : "";
    lines.push(`${item.id} @${item.pc} ${item.op} => ${valueText(value)}${side}`);
  }

  lines.push("");
  lines.push("## strings");
  for (const s of strings) lines.push(`${s.id} @${s.pc} ${s.op} ${quote(s.value)}`);

  lines.push("");
  lines.push("## refs");
  for (const r of refResolved) lines.push(`${r.id} @${r.pc} ${r.op} ${valueText(r.value)}`);

  lines.push("");
  lines.push("## deeprefs");
  for (const r of deepResolved) lines.push(`${r.id} @${r.pc} ${r.op} ${valueText(r.value)}`);

  lines.push("");
  lines.push("## unresolved");
  for (const u of unresolved) lines.push(`${u.id} @${u.pc} ${u.op} ${u.expr || ""} => ${u.value}`);

  const result = {
    input,
    count: ir.length,
    strings,
    refResolved,
    deepResolved,
    unresolved,
    values: Object.fromEntries([...env.entries()].map(([id, value]) => [id, value])),
  };
  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify(result, null, 2));
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
}

main();
