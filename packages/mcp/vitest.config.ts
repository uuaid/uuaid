import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// The tools are tested against the SDK source, so a change on either side is seen
// here without a build step.
export default defineConfig({
  resolve: {
    alias: { "@uuaid/sdk": fileURLToPath(new URL("../sdk/src/index.ts", import.meta.url)) },
  },
});
