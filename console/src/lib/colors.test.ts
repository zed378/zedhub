import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const css = readFileSync(new URL('../app.css', import.meta.url), 'utf8');
const [light = '', dark = ''] = [...css.matchAll(/:root \{([^}]*)\}/g)].map((m) => m[1] ?? '');

function tokens(block: string): Record<string, string> {
	return Object.fromEntries([...block.matchAll(/--([\w-]+): (#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
}

function luminance(hex: string): number {
	const [r = 0, g = 0, b = 0] = [1, 3, 5].map((i) => {
		const v = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
		return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
	});
	return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
	const [low = 0, high = 0] = [luminance(a), luminance(b)].sort((x, y) => x - y);
	return (high + 0.05) / (low + 0.05);
}

const text = [
	...['ink', 'quiet', 'accent', 'accent-strong', 'danger'].flatMap((c) => [[c, 'paper'], [c, 'plate']]),
	['on-accent', 'accent'],
	['on-accent', 'accent-strong'],
	['on-bar', 'bar']
];

// WCAG 2.2: 4.5 for text, 3 for the edges of controls.
test.each([
	['light', light],
	['dark', dark]
])('the %s colors have enough contrast', (_, block) => {
	const t = tokens(block);
	expect(Object.keys(t)).toHaveLength(11);
	for (const [front = '', back = ''] of text) {
		expect(contrast(t[front] ?? '', t[back] ?? ''), `${front} on ${back}`).toBeGreaterThanOrEqual(4.5);
	}
	for (const back of ['paper', 'plate']) {
		expect(contrast(t.line ?? '', t[back] ?? ''), `line on ${back}`).toBeGreaterThanOrEqual(3);
	}
});
