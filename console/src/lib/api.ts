import { readLogin, readMe, readResult, readReview, readSetup, ShapeError } from './types.ts';
import type { DeviceResult, DeviceReview, LoginResult, Setup, SignedIn } from './types.ts';

const base = '/api/v1';
const problemPrefix = 'urn:zedhub:problem:';
// Initial values (ADR-215). An account can have many roles, so its limit is higher.
const timeoutMs = 20_000;
const smallReply = 64 * 1024;
const accountReply = 1024 * 1024;

/** Problems that the console explains with their own text. */
const known = [
	'invalid-request',
	'invalid-credentials',
	'login-expired',
	'session-required',
	'origin-rejected',
	'csrf-rejected',
	'forbidden',
	'remote-management-disabled',
	'not-found',
	'totp-already-enabled',
	'fingerprint-mismatch',
	'conflict',
	'rate-limited',
	'unavailable',
	'overloaded',
	'internal'
] as const;

/** `no-reply` means that the controller may or may not have done the work. */
export type Failure = (typeof known)[number] | 'no-reply' | 'unexpected';

export class ApiError extends Error {
	readonly failure: Failure;
	readonly retryAfter: number | undefined;

	// The message never holds text from the reply or the request (AB-21).
	constructor(failure: Failure, retryAfter?: number) {
		super(failure);
		this.failure = failure;
		this.retryAfter = retryAfter;
	}
}

export function failureOf(err: unknown): Failure {
	return err instanceof ApiError ? err.failure : 'unexpected';
}

type Call<T> = {
	method: 'GET' | 'POST';
	path: string;
	csrf?: string;
	body?: Record<string, string>;
	limit?: number;
	read: (v: unknown) => T;
};

async function readText(res: Response, limit: number): Promise<string> {
	if (!res.body) return '';
	const reader = res.body.getReader();
	const chunks: Uint8Array[] = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.byteLength;
		if (size > limit) {
			await reader.cancel();
			throw new ShapeError();
		}
		chunks.push(value);
	}
	const all = new Uint8Array(size);
	let at = 0;
	for (const c of chunks) {
		all.set(c, at);
		at += c.byteLength;
	}
	return new TextDecoder('utf-8', { fatal: true }).decode(all);
}

function hasType(res: Response, type: string): boolean {
	return (res.headers.get('Content-Type') ?? '').split(';')[0]?.trim() === type;
}

async function problem(res: Response): Promise<ApiError> {
	if (!hasType(res, 'application/problem+json')) return new ApiError('unexpected');
	const parsed: unknown = JSON.parse(await readText(res, smallReply));
	const type = typeof parsed === 'object' && parsed !== null && 'type' in parsed ? parsed.type : undefined;
	const failure = known.find((k) => type === problemPrefix + k);
	const wait = Number(res.headers.get('Retry-After') ?? '');
	return new ApiError(failure ?? 'unexpected', Number.isInteger(wait) && wait > 0 ? wait : undefined);
}

async function call<T>(c: Call<T>): Promise<T> {
	const headers: Record<string, string> = { Accept: 'application/json, application/problem+json' };
	if (c.csrf !== undefined) headers['X-CSRF-Token'] = c.csrf;
	if (c.body !== undefined) headers['Content-Type'] = 'application/json';
	let res: Response;
	try {
		res = await fetch(base + c.path, {
			method: c.method,
			headers,
			body: c.body === undefined ? null : JSON.stringify(c.body),
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			referrerPolicy: 'no-referrer',
			signal: AbortSignal.timeout(timeoutMs)
		});
	} catch {
		throw new ApiError('no-reply');
	}
	try {
		if (!res.ok) throw await problem(res);
		if (res.status === 204) return c.read(undefined);
		if (res.status !== 200 || !hasType(res, 'application/json')) throw new ShapeError();
		return c.read(JSON.parse(await readText(res, c.limit ?? smallReply)));
	} catch (err) {
		if (err instanceof ApiError) throw err;
		// The controller did the work, but what it answered is lost.
		if (res.ok && c.method === 'POST') throw new ApiError('no-reply');
		const broken = !(err instanceof ShapeError) && !(err instanceof SyntaxError);
		throw new ApiError(res.ok && broken ? 'no-reply' : 'unexpected');
	}
}

export const api = {
	me: (): Promise<SignedIn> => call({ method: 'GET', path: '/me', limit: accountReply, read: readMe }),

	login: (username: string, password: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/login', body: { username, password }, limit: accountReply, read: readLogin }),

	verifyCode: (code: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/totp', body: { code }, limit: accountReply, read: readLogin }),

	verifyRecoveryCode: (recoveryCode: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/totp', body: { recoveryCode }, limit: accountReply, read: readLogin }),

	startSetup: (): Promise<Setup> => call({ method: 'POST', path: '/auth/enroll', body: {}, read: readSetup }),

	finishSetup: (code: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/enroll/confirm', body: { code }, limit: accountReply, read: readLogin }),

	logout: (csrf: string): Promise<void> => call({ method: 'POST', path: '/auth/logout', csrf, read: () => undefined }),

	findDevice: (csrf: string, userCode: string): Promise<DeviceReview> =>
		call({ method: 'POST', path: '/enrollments/lookup', csrf, body: { userCode }, read: readReview }),

	confirmDevice: (csrf: string, userCode: string, review: DeviceReview): Promise<DeviceResult> =>
		call({
			method: 'POST',
			path: '/enrollments/confirm',
			csrf,
			body: { userCode, machineFingerprint: review.machineFingerprint },
			read: (v) => readResult(v, review)
		})
};
