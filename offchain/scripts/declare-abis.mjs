import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

// TypeScript widens strings in JSON imports. Give viem the literal names and tuples.
for (const contract of ["DomainHub", "DomainSpoke"]) {
  const dir = new URL(`../../out/${contract}.sol/`, import.meta.url);
  const { abi } = JSON.parse(readFileSync(new URL(`${contract}.json`, dir), "utf8"));
  if (!Array.isArray(abi)) throw new Error(`Missing ABI for ${contract}`);
  const types = new URL(`${contract}.d.json.ts`, dir);
  const declaration = `declare const artifact: { readonly abi: readonly ${JSON.stringify(abi)} };\nexport = artifact;\n`;
  if (existsSync(types) && readFileSync(types, "utf8") === declaration) continue;
  const pending = new URL(`${contract}.d.json.ts.${process.pid}.tmp`, dir);
  writeFileSync(pending, declaration);
  renameSync(pending, types);
}
