import { defineConfig, devices } from '@playwright/test';

// Traces, videos and screenshots would keep passwords and codes, so all are off
// (AB-21). The controller of each worker comes from tests/e2e/lab.ts.
export default defineConfig({
	testDir: 'tests/e2e',
	globalSetup: './tests/e2e/setup.ts',
	fullyParallel: true,
	workers: 4,
	retries: 0,
	timeout: 60_000,
	// Four browsers and their controllers share the machine.
	expect: { timeout: 10_000 },
	reporter: [['list']],
	use: { ignoreHTTPSErrors: true, trace: 'off', video: 'off', screenshot: 'off', locale: 'en-GB' },
	projects: [
		{ name: 'chromium', use: { ...devices['Desktop Chrome'] } },
		{ name: 'firefox', use: { ...devices['Desktop Firefox'] }, grepInvert: /@chromium/ },
		{ name: 'webkit', use: { ...devices['Desktop Safari'] }, grepInvert: /@chromium/ },
		{
			name: 'phone-dark-id',
			use: { ...devices['Desktop Chrome'], viewport: { width: 360, height: 740 }, colorScheme: 'dark', locale: 'id-ID' },
			grep: /@layout/
		}
	]
});
