import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

const slugs = ['', 'quickstart/', 'self-hosting/', 'concepts/', 'access-rules/', 'security/', 'devices/', 'dns/', 'routing/', 'console/', 'operations/', 'cli/', 'configuration/', 'api/', 'status/', 'evidence/'];
const languages = { en: { home: '/docs/', word: 'nftables', none: 'Nothing found' }, id: { home: '/id/docs/', word: 'nftables', none: 'Tidak ada hasil' } } as const;

for (const [lang, { home, word, none }] of Object.entries(languages)) {
	test(`${lang}: every page is complete, quiet and plain`, async ({ page, context, baseURL }) => {
		const messages: string[] = [];
		const outside: string[] = [];
		page.on('console', (m) => messages.push(m.text()));
		page.on('pageerror', (e) => messages.push(e.message));
		page.on('request', (r) => r.url().startsWith(`${baseURL}/`) || outside.push(r.url()));
		for (const slug of slugs) {
			const reply = await page.goto(home + slug);
			expect(reply?.status(), slug).toBe(200);
			await expect(page.locator('html')).toHaveAttribute('lang', lang);
			await expect(page.locator('meta[name=robots]')).toHaveAttribute('content', 'noindex');
			await expect(page.locator('h1')).toHaveCount(1);
			await expect(page.locator('.pages [aria-current=page]')).toHaveCount(1);
			await expect(page.locator('script:not([src]), [style], [onclick]')).toHaveCount(0);
			const text = (await page.locator('body').textContent()) ?? '';
			expect(text, slug).not.toMatch(/\u2014|lorem|TODO|\{\{/);
			expect(text, slug).not.toMatch(/seamless|effortless|revolution|cutting.edge|blazing|military|unhackable|zero.trust|next.gen|\bsimply\b/i);
		}
		expect(outside).toEqual([]);
		expect(messages).toEqual([]);
		expect(await context.cookies()).toEqual([]);
	});

	for (const colorScheme of ['light', 'dark'] as const)
		test(`${lang}: axe finds nothing in ${colorScheme}`, async ({ page }) => {
			test.slow();
			await page.emulateMedia({ colorScheme });
			for (const width of [360, 1280])
				for (const slug of slugs) {
					await page.setViewportSize({ width, height: 800 });
					await page.goto(home + slug);
					const { violations } = await new AxeBuilder({ page }).analyze();
					expect(violations.map((v) => `${slug} ${width} ${v.id}: ${v.nodes.map((n) => n.target).join(', ')}`)).toEqual([]);
				}
		});

	test(`${lang}: no page is wider than the window`, async ({ page }) => {
		test.slow();
		for (const zoom of [100, 200])
			for (const width of [320, 768, 1024, 1440])
				for (const slug of slugs) {
					await page.setViewportSize({ width, height: 800 });
					await page.goto(home + slug);
					if (zoom === 200) await page.evaluate(() => (document.documentElement.style.fontSize = '200%'));
					expect(await page.evaluate(() => document.documentElement.scrollWidth), `${slug} at ${width} px, ${zoom}%`).toBeLessThanOrEqual(width);
				}
	});

	test(`${lang}: search works with the keyboard @browser`, async ({ page }) => {
		await page.setViewportSize({ width: 1280, height: 800 });
		await page.goto(home);
		const input = page.locator('#q');
		await input.fill('zzzz');
		await expect(page.locator('#q-state')).toHaveText(none);
		await input.fill(word);
		const first = page.locator('[data-results] a').first();
		await expect(first).toBeVisible();
		await page.keyboard.press('ArrowDown');
		await expect(first).toBeFocused();
		await page.keyboard.press('Escape');
		await expect(first).toBeHidden();
		await expect(input).toBeFocused();
		await input.fill(`${word} `);
		const target = await first.getAttribute('href');
		await page.keyboard.press('ArrowDown');
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(new RegExp(`${target}$`));
		expect(target).toContain(home);
	});

	test(`${lang}: menu, theme and language @browser`, async ({ page }) => {
		await page.setViewportSize({ width: 390, height: 800 });
		await page.emulateMedia({ colorScheme: 'light' });
		await page.goto(`${home}dns/`);
		const menu = page.locator('[data-menu]');
		await expect(page.locator('#pages')).toBeHidden();
		await menu.click();
		await expect(page.locator('#pages')).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(page.locator('#pages')).toBeHidden();
		await expect(menu).toBeFocused();
		await page.locator('[data-theme-toggle]').click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
		await page.locator('.lang').click();
		await expect(page).toHaveURL(new RegExp(`${lang === 'en' ? '/id' : ''}/docs/dns/$`));
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
	});
}

test('a command is copied as it is shown', async ({ page, context }) => {
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('/docs/quickstart/');
	await page.locator('.code button').first().click();
	await expect(page.locator('.code button').first()).toHaveText('Copied');
	expect((await page.evaluate(() => navigator.clipboard.readText())).replaceAll('\r', '')).toBe(await page.locator('.code pre').first().evaluate((e) => e.textContent?.trim()));
});

test('the pages work without scripts', async ({ browser, baseURL }) => {
	const context = await browser.newContext({ javaScriptEnabled: false, baseURL, viewport: { width: 390, height: 800 } });
	const page = await context.newPage();
	await page.goto('/docs/cli/');
	await expect(page.locator('#pages')).toBeVisible();
	for (const dead of ['[data-search]', '[data-theme-toggle]', '[data-menu]']) await expect(page.locator(dead)).toBeHidden();
	await context.close();
});
