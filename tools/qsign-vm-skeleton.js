#!/usr/bin/env node

const fs = require("fs");

const execPath = process.argv[2] || "/tmp/qsign-vm-exec.json";
const listflowPath = process.argv[3] || "/tmp/qsign-vm-listflow.json";
const refsPath = process.argv[4] || "";
const outPath = process.argv[5] || "/tmp/qsign-vm-skeleton.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function jsString(s) {
  return JSON.stringify(s);
}

function valueExpr(v) {
  switch (v.kind) {
    case "str":
    case "ref_str":
      return jsString(v.value);
    case "const":
      return v.value;
    case "imm":
      return `imm(${v.imm}, ${v.arg})`;
    case "slice":
      return `slice(${v.source}, ${v.index})`;
    case "list_get?":
      return `list_get(${JSON.stringify(v.source)})`;
    case "ref_expr":
      return `${v.op}_refs([${(v.refs || []).map((x) => `vm.${x}`).join(", ")}])${v.recursive ? " /* recursive */" : ""}`;
    case "input_slot":
      return `${v.slot}(${JSON.stringify(v.expr)})`;
    case "deep_expr":
      return v.expr;
    case "accumulate":
      return `${v.op}_accumulate(${JSON.stringify(v.effects || [])})`;
    case "terminal":
      return v.expr;
    default:
      return "";
  }
}

function main() {
  const exec = load(execPath);
  const edges = load(listflowPath);
  const suggestions = refsPath && fs.existsSync(refsPath) ? load(refsPath) : [];
  const edgeByFrom = new Map(edges.map((e) => [e.from, e]));
  const suggestionById = new Map(suggestions.map((s) => [s.id, s]));
  const ids = Object.keys(exec.values).sort();
  const lines = [];
  lines.push(`# qsign VM algorithm skeleton`);
  lines.push(`# exec=${execPath}`);
  lines.push(`# listflow=${listflowPath}`);
  lines.push("");
  lines.push(`const vm = {};`);

  for (const id of ids) {
    const v = exec.values[id];
    const edge = edgeByFrom.get(id);
    const suggestion = suggestionById.get(id);
    let rhs;
    const existing = valueExpr(v);
    if (existing) {
      rhs = existing;
    } else if (suggestion && suggestion.suggestedValue) {
      rhs = jsString(suggestion.suggestedValue);
    } else if (suggestion && suggestion.refIds && suggestion.refIds.length) {
      rhs = `ref_${v.kind.replace(/\W+/g, "_")}([${suggestion.refIds.map((x) => `vm.${x}`).join(", ")}])`;
    } else switch (v.kind) {
      case "str":
        rhs = jsString(v.value);
        break;
      case "const":
        rhs = v.value;
        break;
      case "imm":
        rhs = `imm(${v.imm}, ${v.arg})`;
        break;
      case "slice":
        rhs = `slice(${v.source}, ${v.index})`;
        break;
      case "list_build?": {
        const elems = edge && edge.elements.length ? edge.elements.map((x) => `vm.${x.id}`).join(", ") : `/* ${v.count} elems unresolved */`;
        rhs = `list_build([${elems}])`;
        break;
      }
      case "list_get?":
        rhs = `list_get(${JSON.stringify(v.source)})`;
        break;
      default:
        rhs = `unknown(${JSON.stringify(v.value)})`;
    }
    lines.push(`vm.${id} = ${rhs};`);
  }

  lines.push("");
  lines.push(`// resolved strings`);
  for (const s of exec.strings) lines.push(`// ${s.id} ${s.value}`);

  lines.push("");
  lines.push(`// unresolved`);
  for (const u of exec.unresolved) {
    const suggestion = suggestionById.get(u.id);
    lines.push(`// ${u.id} ${u.op} ${u.expr || ""}${suggestion ? ` suggestion=${JSON.stringify(suggestion)}` : ""}`);
  }

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
