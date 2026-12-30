import { defineConfig, devices } from '@playwright/test';

const port = Number(process.env.SITE_PORT ?? 4187);

export default defineConfig({
	testDir: 'tests',
	fullyParallel: true,
	workers: 4,
	retries: 0,
	reporter: [['list']],
	use: { baseURL: `http://127.0.0.1:${port}`, trace: 'off', video: 'off', screenshot: 'off' },
	webServer: { command: `go run . -listen 127.0.0.1:${port}`, port, reuseExistingServer: false, timeout: 120_000 },
	projects: [
		{ name: 'chromium', use: { ...devices['Desktop Chrome'] } },
		{ name: 'firefox', use: { ...devices['Desktop Firefox'] }, grep: /@browser/ },
		{ name: 'webkit', use: { ...devices['Desktop Safari'] }, grep: /@browser/ }
	]
});
