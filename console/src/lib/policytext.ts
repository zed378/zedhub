import type { Issue } from './http.ts';

/** Where a value starts in a JSON text, or undefined if the text or the path is broken. */
export function offsetOf(text: string, pointer: string): number | undefined {
	const path = pointer === '' ? [] : pointer.slice(1).split('/').map((p) => p.replaceAll('~1', '/').replaceAll('~0', '~'));
	try {
		JSON.parse(text);
	} catch {
		return undefined;
	}
	let at = 0;
	const skip = () => {
		while (' \t\r\n'.includes(text[at] ?? 'x')) at++;
	};
	const string = (): string => {
		const start = at++;
		while (text[at] !== '"') at += text[at] === '\\' ? 2 : 1;
		return JSON.parse(text.slice(start, ++at)) as string;
	};
	// The text is valid, so every branch moves on. Depth has the limit of JSON.parse.
	const find = (depth: number): number | undefined => {
		skip();
		const start = at;
		if (depth === path.length) return start;
		const open = text[at];
		if (open !== '{' && open !== '[') return undefined;
		at++;
		for (let i = 0; ; i++) {
			skip();
			if (text[at] === '}' || text[at] === ']') return undefined;
			let name = String(i);
			if (open === '{') {
				name = string();
				skip();
				at++; // the colon
			}
			if (name === path[depth]) return find(depth + 1);
			pass();
			skip();
			if (text[at] === ',') at++;
		}
	};
	const pass = () => {
		skip();
		let depth = 0;
		do {
			const c = text[at];
			if (c === '"') string();
			else {
				if (c === '{' || c === '[') depth++;
				else if (c === '}' || c === ']') depth--;
				at++;
				if (depth === 0 && c !== '}' && c !== ']') while (/[\w.+-]/.test(text[at] ?? '')) at++;
			}
		} while (depth > 0);
	};
	return find(0);
}

/** Turns the byte position of the controller into a position in the text. */
export function fromBytes(text: string, bytes: number): number {
	return new TextDecoder().decode(new TextEncoder().encode(text).subarray(0, bytes)).length;
}

export function placeOf(text: string, issue: Issue): { offset: number; line: number } | undefined {
	const offset = issue.byteOffset === undefined ? offsetOf(text, issue.pointer) : fromBytes(text, issue.byteOffset);
	return offset === undefined ? undefined : { offset, line: text.slice(0, offset).split('\n').length };
}
