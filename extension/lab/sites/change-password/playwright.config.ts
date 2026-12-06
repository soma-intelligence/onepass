// "Changer pour moi" lab (spec 2026-12-04, 4.4): the page agent against the five local sites.
// Run with `npm run lab:change`.
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: /.*\.spec\.ts$/,
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  reporter: [["list"]],
  use: { headless: true, trace: "off", screenshot: "off", video: "off" },
});
