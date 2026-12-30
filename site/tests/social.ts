import { chromium } from '@playwright/test';
import { fileURLToPath } from 'node:url';

// Draws the preview picture from the diagram of the English page. Needs npm run serve.
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, colorScheme: 'light' });
await page.goto(`http://127.0.0.1:${process.env.SITE_PORT ?? 4187}/`);
await page.evaluate(() => {
	const plate = document.querySelector('.plate-wide');
	const name = document.querySelector('.brand svg');
	const state = document.createElement('p');
	state.textContent = 'A WireGuard network you host yourself. Pre-release.';
	if (!plate || !name) throw new Error('no diagram or mark');
	document.body.dataset.path = 'direct';
	document.body.replaceChildren(name, state, plate);
	const style = (el: Element, css: Partial<CSSStyleDeclaration>) => Object.assign((el as HTMLElement).style, css);
	style(document.body, { display: 'grid', gridTemplateColumns: 'auto 1fr', gap: '30px 48px', alignContent: 'center', height: '630px', padding: '0 48px' });
	style(name, { height: '72px', width: 'auto' });
	style(state, { fontSize: '30px', lineHeight: '1.25', alignSelf: 'center' });
	style(plate, { gridColumn: '1 / -1', padding: '20px 0', background: 'var(--color-surface)' });
});
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: fileURLToPath(new URL('../public/img/social.png', import.meta.url)) });
await browser.close();
