import { chromium } from '@playwright/test';
import { fileURLToPath } from 'node:url';

// Draws the preview picture from the diagram of the English page. Needs npm run serve.
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, colorScheme: 'light' });
await page.goto(`http://127.0.0.1:${process.env.SITE_PORT ?? 4187}/`);
await page.evaluate(() => {
	const plate = document.querySelector('.plate-wide');
	const name = document.createElement('h1');
	const state = document.createElement('p');
	name.textContent = 'Zedhub';
	state.textContent = 'A WireGuard network you host yourself. Not released yet.';
	if (!plate) throw new Error('no diagram');
	document.body.replaceChildren(name, state, plate);
	const style = (el: Element, css: Partial<CSSStyleDeclaration>) => Object.assign((el as HTMLElement).style, css);
	style(document.body, { display: 'grid', gridTemplateColumns: '360px 700px', gap: '20px 60px', alignContent: 'center', height: '630px', padding: '0 40px' });
	style(name, { fontSize: '72px', alignSelf: 'end' });
	style(state, { gridColumn: '1', fontSize: '28px', lineHeight: '1.35' });
	style(plate, { gridColumn: '2', gridRow: '1 / 3', alignSelf: 'center' });
});
await page.screenshot({ path: fileURLToPath(new URL('../public/img/social.png', import.meta.url)) });
await browser.close();
