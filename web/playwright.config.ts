import { defineConfig } from "@playwright/test";

// Local only: needs the running stack (`make up`). The local planner is slow, hence 400 s per test.
export default defineConfig({
  testDir: "e2e",
  workers: 1,
  fullyParallel: false,
  retries: 0,
  timeout: 400_000,
  expect: { timeout: 20_000 },
  reporter: [["list"]],
  use: {
    baseURL: `http://localhost:${process.env.WEB_HOST_PORT ?? "18000"}`,
    trace: "off",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
