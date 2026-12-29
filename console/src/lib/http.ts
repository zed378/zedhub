import { ShapeError } from './types.ts';

const base = '/api/v1';
const problemPrefix = 'urn:zedhub:problem:';
// Initial values (ADR-215, ADR-217). A full page of a list fits into the second one.
const timeoutMs = 20_000;
const smallReply = 64 * 1024;
export const listReply = 2 * 1024 * 1024;
const maxIssues = 100;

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
	'internal',
	'request-too-large',
	'own-password',
	'last-owner',
	'precondition-failed',
	'idempotency-mismatch',
	'password-policy',
	'token-limit',
	'route-conflict',
	'route-limit',
	'unknown-tag',
	'tag-in-use',
	'tag-limit',
	'dns-route-conflict',
	'network-name-not-dns-label',
	'legacy-not-convertible',
	'legacy-preview-required',
	'invalid-policy',
	'policy-assertion',
	'invalid-query'
] as const;

/** `no-reply` means that the controller may or may not have done the work. */
export type Failure = (typeof known)[number] | 'no-reply' | 'unexpected';

/** A place in a policy that the controller refused. */
export type Issue = { code: string; pointer: string; byteOffset?: number };

export class ApiError extends Error {
	readonly failure: Failure;
	/** Only for a refused policy. */
	issues: Issue[] = [];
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

export type Call<T> = {
	method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
	path: string;
	csrf?: string;
	body?: Record<string, unknown>;
	/** A JSON text that must reach the controller as the person wrote it. */
	raw?: string;
	/** The version of the object that this change was made for. */
	etag?: string;
	/** Lets the controller recognize a repeated request to create something. */
	replayKey?: string;
	limit?: number;
	read: (v: unknown, etag: string) => T;
};

export async function readText(res: Response, limit: number): Promise<string> {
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

export function hasType(res: Response, type: string): boolean {
	return (res.headers.get('Content-Type') ?? '').split(';')[0]?.trim() === type;
}

export async function problem(res: Response): Promise<ApiError> {
	if (!hasType(res, 'application/problem+json')) return new ApiError('unexpected');
	const parsed: unknown = JSON.parse(await readText(res, smallReply));
	const type = typeof parsed === 'object' && parsed !== null && 'type' in parsed ? parsed.type : undefined;
	const failure = known.find((k) => type === problemPrefix + k);
	const wait = Number(res.headers.get('Retry-After') ?? '');
	const err = new ApiError(failure ?? 'unexpected', Number.isInteger(wait) && wait > 0 ? wait : undefined);
	if (failure === 'invalid-policy' || failure === 'policy-assertion') err.issues = readIssues((parsed as { errors?: unknown }).errors);
	return err;
}

/** Codes and places only. A form that is not expected is left out, never shown. */
export function readIssues(v: unknown): Issue[] {
	if (!Array.isArray(v)) return [];
	return v.slice(0, maxIssues).flatMap((raw: unknown): Issue[] => {
		const { code, pointer, byteOffset } = (raw ?? {}) as Record<string, unknown>;
		if (typeof code !== 'string' || !/^[A-Za-z]{1,40}$/.test(code)) return [];
		if (typeof pointer !== 'string' || !/^(\/[\w~.-]{0,64}){0,16}$/.test(pointer)) return [];
		return [typeof byteOffset === 'number' && byteOffset >= 0 ? { code, pointer, byteOffset } : { code, pointer }];
	});
}

/** Sends a request and gives the reply, or throws an ApiError. */
export async function request(c: Omit<Call<unknown>, 'read' | 'limit'>, accept = 'application/json'): Promise<Response> {
	const headers: Record<string, string> = { Accept: `${accept}, application/problem+json` };
	const body = c.raw ?? (c.body === undefined ? undefined : JSON.stringify(c.body));
	if (c.csrf !== undefined) headers['X-CSRF-Token'] = c.csrf;
	if (body !== undefined) headers['Content-Type'] = 'application/json';
	if (c.etag !== undefined) headers['If-Match'] = c.etag;
	if (c.replayKey !== undefined) headers['Idempotency-Key'] = c.replayKey;
	try {
		return await fetch(base + c.path, {
			method: c.method,
			headers,
			body: body ?? null,
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'error',
			referrerPolicy: 'no-referrer',
			signal: AbortSignal.timeout(timeoutMs)
		});
	} catch {
		throw new ApiError('no-reply');
	}
}

export async function call<T>(c: Call<T>): Promise<T> {
	const res = await request(c);
	try {
		if (!res.ok) throw await problem(res);
		const etag = res.headers.get('ETag') ?? '';
		if (res.status === 204) return c.read(undefined, etag);
		if ((res.status !== 200 && res.status !== 201) || !hasType(res, 'application/json')) throw new ShapeError();
		return c.read(JSON.parse(await readText(res, c.limit ?? smallReply)), etag);
	} catch (err) {
		if (err instanceof ApiError) throw err;
		// The controller did the work, but what it answered is lost.
		if (res.ok && c.method !== 'GET') throw new ApiError('no-reply');
		const broken = !(err instanceof ShapeError) && !(err instanceof SyntaxError);
		throw new ApiError(res.ok && broken ? 'no-reply' : 'unexpected');
	}
}
