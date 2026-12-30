import { existsSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

export async function resolve(specifier, context, next) {
  if (specifier.startsWith(".") && !/\.[a-z]+$/.test(specifier)) {
    const parent = context.parentURL ?? pathToFileURL(process.cwd() + "/").href;
    for (const ext of [".ts", ".tsx", "/index.ts"]) {
      const cand = new URL(specifier + ext, parent);
      if (existsSync(fileURLToPath(cand))) return { url: cand.href, shortCircuit: true };
    }
  }
  return next(specifier, context);
}
