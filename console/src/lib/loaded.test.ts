import { afterEach, expect, test, vi } from 'vitest';
import { api } from './api.ts';
import { ApiError } from './http.ts';
import { Loaded, Pages } from './loaded.svelte.ts';
import { session } from './session.svelte.ts';
import type { SignedIn } from './types.ts';

const me = {
	csrfToken: 'token',
	user: { userId: 'u1', username: 'person', displayName: '', roles: [], totpRequired: false, totpEnabled: false, remainingRecoveryCodes: 0 }
} as SignedIn;

vi.stubGlobal('BroadcastChannel', class { postMessage() {} close() {} });
afterEach(() => {
	session.end(null);
	vi.restoreAllMocks();
});

test('only the last question counts', async () => {
	session.adopt(me);
	const answers: ((v: string) => void)[] = [];
	const l = new Loaded(() => new Promise<string>((resolve) => answers.push(resolve)));
	const second = l.load();
	answers[1]?.('new');
	await second;
	answers[0]?.('old');
	await new Promise((r) => setTimeout(r));
	expect([l.value, l.busy]).toEqual(['new', false]);
});

test('a failed question leaves no old value on the page', async () => {
	session.adopt(me);
	let fail = false;
	const l = new Loaded(async () => {
		if (fail) throw new ApiError('unavailable');
		return 1;
	});
	await vi.waitFor(() => expect(l.value).toBe(1));
	fail = true;
	await l.load();
	expect([l.value, l.error?.failure]).toEqual([undefined, 'unavailable']);
});

test('adds pages and stops at the last one', async () => {
	session.adopt(me);
	const read = vi.fn(async (cursor?: string) => ({ items: [cursor ?? 'a'], next: cursor === undefined ? 'b' : undefined }));
	const l = new Pages(read);
	await vi.waitFor(() => expect(l.value).toBeDefined());
	await l.more();
	await l.more();
	expect(l.value).toEqual({ items: ['a', 'b'], next: undefined });
	expect(read).toHaveBeenCalledTimes(2);
});

test('an answer for an account that is gone is dropped', async () => {
	session.adopt(me);
	let answer: (v: string) => void = () => undefined;
	const l = new Loaded(() => new Promise<string>((resolve) => (answer = resolve)));
	session.end('ended');
	answer('secret of the first account');
	await new Promise((r) => setTimeout(r));
	expect(l.value).toBeUndefined();
});

test('a refused right checks the session again (AB-15)', async () => {
	session.adopt(me);
	const again = vi.spyOn(api, 'me').mockResolvedValue(me);
	new Loaded(() => Promise.reject(new ApiError('forbidden')));
	await vi.waitFor(() => expect(session.refused).toBe('forbidden'));
	expect(again).toHaveBeenCalledOnce();
});
