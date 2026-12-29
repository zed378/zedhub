import { ApiError, hasType, problem, request } from './http.ts';
import { auditPath } from './manage.ts';
import type { AuditFilter } from './manage.ts';

/** The last line of an export. Without it the file is not complete (ADR-210). */
export type Export = { file: Blob; next: string | undefined };

const maxBytes = 64 * 1024 * 1024; // initial value
const newline = 10;

/** Reads an export and checks its last line, which is not part of the file. */
export async function exportAudit(filter: AuditFilter, cursor?: string): Promise<Export> {
	const type = 'application/x-ndjson';
	const res = await request({ method: 'GET', path: auditPath(filter, cursor, 'ndjson') }, type);
	if (!res.ok) throw await problem(res).catch(() => new ApiError('unexpected'));
	if (!hasType(res, type) || !res.body) throw new ApiError('unexpected');
	const chunks: Uint8Array<ArrayBuffer>[] = [];
	let size = 0;
	try {
		const reader = res.body.getReader();
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			size += value.byteLength;
			if (size > maxBytes) {
				await reader.cancel();
				throw new ApiError('unexpected');
			}
			chunks.push(value);
		}
	} catch (err) {
		throw err instanceof ApiError ? err : new ApiError('no-reply');
	}
	const whole = new Uint8Array(size);
	let at = 0;
	for (const c of chunks) {
		whole.set(c, at);
		at += c.byteLength;
	}
	// The file ends with a line break, so the last line starts after the one before.
	const start = size < 2 ? 0 : whole.lastIndexOf(newline, size - 2) + 1;
	const next = readEnd(new TextDecoder().decode(whole.subarray(start)));
	return { file: new Blob([whole.subarray(0, start)], { type }), next };
}

function readEnd(line: string): string | undefined {
	let end: { end?: unknown; truncated?: unknown; nextCursor?: unknown };
	try {
		end = JSON.parse(line) as typeof end;
	} catch {
		throw new ApiError('no-reply');
	}
	if (end?.end !== true) throw new ApiError('no-reply');
	if (end.truncated !== true) return undefined;
	if (typeof end.nextCursor !== 'string') throw new ApiError('unexpected');
	return end.nextCursor;
}
