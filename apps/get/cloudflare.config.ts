import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "tunnet-get",
    compatibilityDate: "2026-09-01",
    entrypoint: "src/index.ts",
    domains: ["get.tunnet.io"],
  },
});
