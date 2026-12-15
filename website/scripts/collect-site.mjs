import { cp, mkdir, readFile, readdir } from "node:fs/promises";
import { existsSync } from "node:fs";

if (process.env.CI && existsSync(".soflution-build/CHANGELOG.md")) {
  const ignored = new Set((await readFile(".assetsignore", "utf8"))
    .split(/\r?\n/).map((entry) => entry.trim().replace(/\/$/, "")));
  await mkdir("dist");
  for (const entry of await readdir(".", { withFileTypes: true })) {
    if (ignored.has(entry.name) || entry.name === "tests" || entry.name === "dist") continue;
    if (entry.isSymbolicLink()) throw new Error("Unexpected link in static assets");
    await cp(entry.name, "dist/" + entry.name, { recursive: true });
  }
}
