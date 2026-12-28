import { afterEach, expect, test } from 'vitest';
import { ApiError } from '../api.ts';
import { en } from './en.ts';
import type { Key } from './en.ts';
import { id } from './id.ts';
import { format, i18n, matchLocale } from './index.svelte.ts';

const keys = Object.keys(en) as Key[];
const holes = (text: string) => [...text.matchAll(/\{\w+\}/g)].map((m) => m[0]).sort();

afterEach(() => {
	i18n.locale = 'en';
});

test('both catalogs have the same keys and values to fill in', () => {
	expect(Object.keys(id)).toEqual(keys);
	for (const key of keys) expect(holes(id[key]), key).toEqual(holes(en[key]));
});

test.each([
	['en', en],
	['id', id]
])('the texts of %s are complete and plain', (_, catalog) => {
	for (const [key, text] of Object.entries(catalog)) {
		expect(text.trim(), key).toBe(text);
		expect(text, key).not.toBe('');
		expect(text, key).not.toMatch(/[\u2013\u2014<>!]/);
	}
});

test('picks the first known language', () => {
	expect(matchLocale(['fr', 'id-ID', 'en'])).toBe('id');
	expect(matchLocale(['in'])).toBe('id');
	expect(matchLocale(['EN-us', 'id'])).toBe('en');
	expect(matchLocale(['ide', 'fr'])).toBe('en');
	expect(matchLocale([])).toBe('en');
});

test('fills in values once and leaves unknown names', () => {
	expect(format('{a} {b}', { a: '{b}' })).toBe('{b} {b}');
});

test('shows a role that it does not know as it is', () => {
	expect(i18n.role('member')).toBe('Member');
	expect(i18n.role('future-role')).toBe('future-role');
});

test('says how long to wait in words of the language', () => {
	expect(i18n.error(new ApiError('rate-limited', 1))).toBe('Too many attempts. Try again in 1 second.');
	expect(i18n.error(new ApiError('rate-limited', 89))).toContain('89 seconds');
	expect(i18n.error(new ApiError('rate-limited', 91))).toContain('2 minutes');
	expect(i18n.error(new ApiError('rate-limited'))).toBe(en['error.rate-limited-soon']);
	i18n.locale = 'id';
	expect(i18n.error(new ApiError('rate-limited', 120))).toContain('2 menit');
});
