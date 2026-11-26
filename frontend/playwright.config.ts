import { defineConfig } from '@playwright/test';

const port = 4175;
const url = 'http://127.0.0.1:' + port;
const channel = process.env.CG_BROWSER_CHANNEL;

export default defineConfig({
  testDir: './tests',
  workers: 1,
  use: { baseURL: url, channel },
  webServer: {
    command: 'npm run dev -- --host 127.0.0.1 --port ' + port + ' --strictPort',
    url,
    reuseExistingServer: !process.env.CI,
  },
});
