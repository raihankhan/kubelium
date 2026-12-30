// Resolves the extensionless relative imports the Next build uses, so the
// layout modules can be loaded by plain node for measurement.
import { register } from "node:module";
register(new URL("./hook.mjs", import.meta.url));
