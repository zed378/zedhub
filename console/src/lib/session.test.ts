import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { api, ApiError } from './api.ts';
import { hideAfterMs, Session } from './session.svelte.ts';
import type { SignedIn } from './types.ts';

function person(userId: string, csrfToken = `token-${userId}`, role = 'member'): SignedIn {
	return {
		csrfToken,
		user: { userId, username: userId, displayName: '', roles: [{ role }], totpRequired: false, totpEnabled: false, remainingRecoveryCodes: 0 }
	};
}

let session: Session;

beforeEach(() => {
	vi.useFakeTimers();
	session = new Session();
});

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

test('hides after 29 minutes without a request, and a request starts over', async () => {
	session.adopt(person('a'));
	vi.advanceTimersByTime(hideAfterMs - 1);
	await session.run(async () => 1);
	vi.advanceTimersByTime(hideAfterMs - 1);
	expect(session.phase).toBe('signedIn');
	vi.advanceTimersByTime(1);
	expect(session.phase).toBe('hidden');
	expect(session.user).toBeNull();
});

test('drops a reply that arrives after the account changed', async () => {
	session.adopt(person('a'));
	let answer = (_: string) => {};
	const out = session.run((csrf) => new Promise<string>((resolve) => (answer = () => resolve(csrf))));
	session.adopt(person('b'));
	answer('');
	expect(await out).toBeUndefined();
	expect(session.user?.userId).toBe('b');
});

test('drops a refusal that arrives after the account changed', async () => {
	session.adopt(person('a'));
	const out = session.run(async () => {
		session.adopt(person('b'));
		throw new ApiError('session-required');
	});
	expect(await out).toBeUndefined();
	expect(session.phase).toBe('signedIn');
});

test('the same account with the same rights keeps its view', () => {
	session.adopt(person('a'));
	const before = session.epoch;
	session.adopt(person('a'));
	expect(session.epoch).toBe(before);
	session.adopt(person('a', 'token-a', 'owner'));
	expect(session.epoch).toBe(before + 1);
});

test('only the last of two checks counts', async () => {
	const answers: ((v: SignedIn) => void)[] = [];
	vi.spyOn(api, 'me').mockImplementation(() => new Promise((resolve) => answers.push(resolve)));
	const checks = [session.check(), session.check()];
	answers[1]?.(person('new'));
	answers[0]?.(person('old'));
	await Promise.all(checks);
	expect(session.user?.userId).toBe('new');
});

test('no answer shows nothing, but does not call it a sign-out', async () => {
	session.adopt(person('a'));
	vi.spyOn(api, 'me').mockRejectedValue(new ApiError('no-reply'));
	await session.check();
	expect(session.phase).toBe('offline');
	expect(session.user).toBeNull();
});

test('a refused action reads the rights again and says so', async () => {
	session.adopt(person('a'));
	vi.spyOn(api, 'me').mockResolvedValue(person('a', 'fresh'));
	expect(await session.run(() => Promise.reject(new ApiError('csrf-rejected')))).toBeUndefined();
	expect(session.refused).toBe('csrf-rejected');
	expect(await session.run(async (csrf) => csrf)).toBe('fresh');
});

test('signing out without an answer is not a sign-out', async () => {
	session.adopt(person('a'));
	vi.spyOn(api, 'logout').mockRejectedValueOnce(new ApiError('no-reply'));
	await expect(session.signOut()).rejects.toThrow();
	expect(session.phase).toBe('signedIn');
	vi.spyOn(api, 'logout').mockRejectedValueOnce(new ApiError('session-required'));
	await session.signOut();
	expect(session.phase).toBe('signedOut');
	expect(session.notice).toBe('signedOut');
});
