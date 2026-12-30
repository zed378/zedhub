import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';
import { readFileSync } from 'node:fs';

const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
const pages = { en: '/', id: '/id/' } as const;
const languages = ['en', 'id'] as const;
const repo = 'https://github.com/zed378/zedhub';
const outside = [repo, `${repo}/issues`, `${repo}/security/advisories/new`];

test('every claim is known and allowed now', async ({ page }) => {
	const rows = [...read('../CLAIMS.md').matchAll(/^\| (C-\d+) \|.*\| ([^|]+) \|$/gm)];
	const status = new Map(rows.map((m) => [m[1], m[2] ?? '']));
	expect(status.size).toBe(rows.length);
	expect(status.size).toBeGreaterThan(30);
	for (const lang of languages) {
		await page.goto(pages[lang]);
		const sections = await page.locator('section, footer').evaluateAll((all) =>
			all.map((s) => ({
				ids: [...s.querySelectorAll('[data-claim]')].flatMap((e) => (e.getAttribute('data-claim') ?? '').split(' ')),
				bare: [...s.querySelectorAll('p, li, figure')]
					.filter((e) => !e.closest('[data-claim], .note, .actions') && !e.querySelector('a, [data-claim]'))
					.map((e) => e.textContent)
			}))
		);
		for (const { ids, bare } of sections) {
			for (const id of ids) expect(status.get(id), id).toMatch(/^NOW/);
			for (const [claim, limit] of [['C-07', 'C-08'], ['C-14', 'C-15'], ['C-16', 'C-17']] as const)
				if (ids.includes(claim)) expect(ids, `${claim} needs ${limit}`).toContain(limit);
			expect(bare, 'statements without a claim').toEqual(lang === 'en' ? [expect.stringContaining('asks you to compare')].slice(0, bare.length) : [expect.stringContaining('membandingkan')].slice(0, bare.length));
		}
		const used = sections.flatMap((s) => s.ids);
		for (const must of ['C-20', 'C-21', 'C-22', 'C-23']) expect(used, must).toContain(must);
	}
});

test('both languages say the same', async ({ page }) => {
	// Otherwise a section can be marked visible on one page and not yet on the other.
	await page.emulateMedia({ reducedMotion: 'reduce' });
	const facts = async (path: string) => {
		await page.goto(path);
		return page.evaluate(() => ({
			shape: [...document.querySelectorAll('body *')].filter((e) => !e.closest('svg text')).map((e) => `${e.tagName}#${e.id}.${e.getAttribute('class') ?? ''}`),
			claims: [...document.querySelectorAll('[data-claim]')].map((e) => e.getAttribute('data-claim')),
			links: [...document.querySelectorAll('main a')].map((e) => e.getAttribute('href')),
			codes: [...document.querySelectorAll('code, time')].map((e) => e.getAttribute('datetime') ?? e.textContent),
			numbers: [...document.querySelectorAll('main p')].map((e) => (e.textContent ?? '').replaceAll(',', '.').match(/\d+(\.\d+)?/g)?.sort() ?? [])
		}));
	};
	expect(await facts(pages.id)).toEqual(await facts(pages.en));
});

test('the chart shows the lab result', async ({ page }) => {
	for (const lang of languages) {
		await page.goto(pages[lang]);
		const cells = await page.locator('tbody tr').evaluateAll((rows) => rows.map((r) => [...r.querySelectorAll('td')].map((c) => c.textContent)));
		// ADR-184: symmetric with port-restricted, symmetric or CGNAT.
		const relayed = cells.flatMap((row, i) => row.flatMap((c, j) => (c === 'relay' ? [`${i + 1}-${j + 1}`] : [])));
		expect(cells.flat()).toHaveLength(25);
		expect(relayed).toEqual(['3-4', '4-3', '4-4', '4-5', '5-4']);
		await expect(page.locator('td.via')).toHaveCount(5);
	}
});

for (const sheet of ['site.css', 'docs.css'])
	test(`${sheet}: the colors are those of the console and have enough contrast`, () => {
	const themes = (css: string) =>
		[...css.matchAll(/:root \{([^}]*)\}/g)].map((m) => Object.fromEntries([...(m[1] ?? '').matchAll(/--([\w-]+): (#[0-9a-f]{6});/g)].map((v) => [v[1], v[2]]))) as Record<string, string>[];
	const site = themes(read(`../public/${sheet}`));
	const console = themes(read('../../console/src/app.css'));
	const luminance = (hex: string) =>
		[1, 3, 5].map((i) => Number.parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * ([0.2126, 0.7152, 0.0722][i] ?? 0), 0);
	expect(site).toHaveLength(2);
	site.forEach((theme, i) => {
		expect(console[i]).toMatchObject(theme);
		const pairs: [string, string, number][] = [
			['ink', 'paper', 4.5], ['ink', 'plate', 4.5], ['quiet', 'paper', 4.5], ['quiet', 'plate', 4.5], ['accent', 'paper', 4.5], ['accent', 'plate', 4.5],
			['accent-strong', 'paper', 4.5], ['on-accent', 'accent', 4.5], ['on-accent', 'accent-strong', 4.5], ['on-bar', 'bar', 4.5], ['line', 'paper', 3], ['line', 'plate', 3]
		];
		for (const [a, b, min] of pairs) {
			const [hi = 0, lo = 0] = [luminance(theme[a] ?? ''), luminance(theme[b] ?? '')].sort((x, y) => y - x);
			expect((hi + 0.05) / (lo + 0.05), `${a} on ${b}`).toBeGreaterThanOrEqual(min);
		}
	});
});

test('the mark is the one in icon/', () => {
	const source = (path: string) => read(`../../icon/${path}`);
	for (const copy of ['../public/favicon.svg', '../../console/static/favicon.svg']) expect(read(copy)).toBe(source('3-favicon/zedhub-favicon-tile.svg'));
	const shapes = [...source('4-lockup/zedhub-horizontal-auto.svg').matchAll(/ (?:d="([^"]+)"|(cx=[^/]+))/g)].map((m) => m[1] ?? m[2] ?? '');
	expect(shapes).toHaveLength(9);
	for (const copy of ['../public/index.html', '../public/id/index.html', '../../console/src/routes/+layout.svelte']) for (const shape of shapes) expect(read(copy)).toContain(shape);
});

test('the text holds no banned word, placeholder or address', async ({ page }) => {
	for (const path of [...Object.values(pages), '/404.html']) {
		await page.goto(path);
		const text = await page.evaluate(() => `${document.title} ${document.querySelector('meta[name=description]')?.getAttribute('content')} ${document.body.textContent}`);
		expect(text).not.toMatch(/\u2014|\[[A-Z]+\]|LANDING_|lorem|\d+\.\d+\.\d+\.\d+|\S@\S/i);
		expect(text).not.toMatch(/seamless|effortless|revolution|cutting.edge|blazing|military|unhackable|zero.trust|next.gen|get started|learn more|any NAT/i);
	}
});

for (const lang of languages) {
	test(`${lang}: nothing leaves the page and nothing runs @browser`, async ({ page, context, baseURL }) => {
		const requests: string[] = [];
		const messages: string[] = [];
		page.on('request', (r) => requests.push(r.url()));
		page.on('console', (m) => messages.push(m.text()));
		page.on('pageerror', (e) => messages.push(e.message));
		const reply = await page.goto(pages[lang]);
		await page.locator('.access img').scrollIntoViewIfNeeded();
		await expect.poll(() => page.locator('.access img').evaluate((i: HTMLImageElement) => i.complete && i.naturalWidth)).toBeGreaterThan(0);
		expect(reply?.headers()['content-security-policy']).toContain("default-src 'none'");
		expect(requests.filter((u) => !u.startsWith(`${baseURL}/`))).toEqual([]);
		// Only some engines report the request for the tab icon.
		expect(new Set(requests.filter((u) => !u.endsWith('/favicon.svg'))).size, 'page, styles, two local scripts and one picture').toBe(5);
		expect(messages).toEqual([]);
		expect(await context.cookies()).toEqual([]);
		await expect(page.locator('script:not([src]), [style], [onclick]')).toHaveCount(0);
		await expect(page.locator('script[src]')).toHaveCount(2);
		await expect(page.locator('meta[name=robots]')).toHaveAttribute('content', 'noindex');
		await expect(page.locator('html')).toHaveAttribute('lang', lang);
		const own = `https://zedhub.zedth.my.id${pages[lang]}`;
		await expect(page.locator('link[rel=canonical]')).toHaveAttribute('href', own);
		await expect(page.locator('meta[property="og:url"]')).toHaveAttribute('content', own);
		await expect(page.locator('link[rel=alternate]')).toHaveCount(3);
		await expect(page.locator(`link[rel=alternate][hreflang=${lang}]`)).toHaveAttribute('href', own);
	});

	test(`${lang}: links have a target and work with the keyboard @browser`, async ({ page, browserName }) => {
		await page.goto(pages[lang]);
		const links = await page.locator('a').evaluateAll((all) => all.map((a) => a.getAttribute('href') ?? ''));
		for (const href of links) {
			if (href.startsWith('#')) await expect(page.locator(href)).toHaveCount(1);
			else if (href.startsWith('https:')) expect(outside).toContain(href);
			else expect((await page.request.get(new URL(href, page.url()).href)).status()).toBe(200);
		}
		// WebKit leaves links out of the Tab order by default, and this build offers no way to change it.
		// There only the table region is reached, and the order of the links stays unchecked.
		const buttons = await page.locator('button, select').count();
		const stops = browserName === 'webkit' ? 1 + buttons : links.length + buttons + 1;
		const seen: string[] = [];
		for (let i = 0; i < stops; i++) {
			await page.keyboard.press('Tab');
			const now = await page.evaluate(() => {
				const el = document.activeElement as HTMLElement;
				return { name: el.getAttribute('href') ?? el.className, ring: getComputedStyle(el).outlineWidth, top: el.getBoundingClientRect().top };
			});
			expect(now.ring, now.name).toBe('3px');
			expect(now.top, now.name).toBeGreaterThanOrEqual(0);
			seen.push(now.name);
		}
		expect(seen).toContain('scroll');
		if (browserName !== 'webkit') expect(seen.filter((s) => s.startsWith('#') || s.startsWith('http') || s.endsWith('/'))).toEqual(links);
		await page.locator('.lang').click();
		await expect(page.locator('html')).toHaveAttribute('lang', lang === 'en' ? 'id' : 'en');
	});

	test(`${lang}: interactive controls update state without errors @browser`, async ({ page }) => {
		await page.goto(pages[lang]);
		await page.locator('[data-theme-toggle]').click();
		await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
		await expect.poll(() => page.locator('.access img').evaluate((i: HTMLImageElement) => (i.loading = 'eager') && i.currentSrc)).toContain('-dark.png');
		await page.locator('[data-path-btn="relay"]').click();
		await expect(page.locator('[data-topology]')).toHaveAttribute('data-path', 'relay');
		await page.locator('[data-status-filter="lab"]').click();
		await expect(page.locator('.states li:not([hidden])')).toHaveCount(2);
		const [first, second] = [page.locator('.nat-select').first(), page.locator('.nat-select').last()];
		const readout = page.locator('[data-nat-readout]');
		await expect(readout).toHaveAttribute('data-state', 'direct');
		await first.selectOption('Port-restricted');
		await second.selectOption('Symmetric');
		await expect(readout).toHaveAttribute('data-state', 'relay');
		await expect(readout).toHaveText(/\S/);
		await expect(page.locator('td[data-selected]')).toHaveCount(1);
		await expect(page.locator('tbody tr:nth-child(3) td:nth-child(5)')).toHaveAttribute('data-selected', 'true');
	});

	for (const scheme of ['light', 'dark'] as const)
		test(`${lang}: axe finds nothing in ${scheme}`, async ({ page }) => {
			// A section that is still fading in has too little contrast.
			await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
			for (const width of [360, 1280]) {
				await page.setViewportSize({ width, height: 800 });
				await page.goto(pages[lang]);
				const { violations } = await new AxeBuilder({ page }).analyze();
				expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(', ')}`)).toEqual([]);
			}
		});

	test(`${lang}: the layout holds from 320 px and with large text @browser`, async ({ page }) => {
		for (const zoom of [100, 200])
			for (const width of [320, 360, 768, 1024, 1440]) {
				await page.setViewportSize({ width, height: 800 });
				await page.goto(pages[lang]);
				if (zoom === 200) await page.evaluate(() => (document.documentElement.style.fontSize = '200%'));
				expect(await page.evaluate(() => document.documentElement.scrollWidth), `${width} px at ${zoom}%`).toBeLessThanOrEqual(width);
				expect(await clipped(page), `${width} px at ${zoom}%`).toEqual([]);
				if (zoom === 100) await expect(page.locator('.plate:visible')).toHaveCount(1);
				for (const box of await page.locator('.top a, .actions a').evaluateAll((all) => all.map((a) => a.getBoundingClientRect().height))) expect(box).toBeGreaterThanOrEqual(43.9);
			}
	});
}

/** Words of the diagram that leave it, and text that leaves the window outside the table. */
function clipped(page: Page): Promise<(string | null)[]> {
	return page.evaluate(() =>
		[...document.querySelectorAll('h1, h2, h3, p, figcaption, svg text')]
			.filter((e) => {
				const box = e.getBoundingClientRect();
				const frame = e.closest('svg')?.getBoundingClientRect() ?? { left: 0, right: window.innerWidth };
				return box.width > 0 && (box.right > frame.right + 1 || box.left < frame.left - 1);
			})
			.map((e) => e.textContent)
	);
}

test('the picture has the size that the page reserves', async ({ page }) => {
	for (const lang of languages)
		for (const colorScheme of ['light', 'dark'] as const) {
			await page.emulateMedia({ colorScheme });
			await page.goto(pages[lang]);
			const img = page.locator('.access img');
			await img.scrollIntoViewIfNeeded();
			await expect.poll(() => img.evaluate((i: HTMLImageElement) => i.naturalWidth)).toBeGreaterThan(0);
			const { ratio, real } = await img.evaluate((i: HTMLImageElement) => ({ ratio: i.width / i.height, real: i.naturalWidth / i.naturalHeight }));
			expect(Math.abs(ratio - real)).toBeLessThan(0.02);
		}
});

test('an unknown path gives the error page', async ({ page }) => {
	const reply = await page.goto('/nothing/here');
	expect(reply?.status()).toBe(404);
	await page.getByRole('link', { name: 'Buka halaman awal' }).click();
	await expect(page.locator('html')).toHaveAttribute('lang', 'id');
});
