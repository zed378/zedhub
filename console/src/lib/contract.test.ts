import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, expect, test, vi } from 'vitest';
import { api } from './api.ts';
import { auditActions } from './auditactions.ts';
import { exportAudit } from './auditexport.ts';
import { manage } from './manage.ts';
import { neverDelegated, outsideNetworks, table } from './rights.ts';

// The console and the controller live in one repository, so these tests read
// the tables of the controller from its source.
const go = (path: string) => readFileSync(fileURLToPath(new URL(`../../../internal/controller/${path}`, import.meta.url)), 'utf8').replaceAll('\r\n', '\n');

function between(source: string, start: string, end: string): string {
	const from = source.indexOf(start);
	const to = source.indexOf(end, from);
	if (from < 0 || to < 0) throw new Error(`the source has no ${start}`);
	return source.slice(from + start.length, to);
}

/** Every route of the controller, such as `GET /networks/{}`. */
function routes(): string[] {
	const source = go('httpapi/authroutes.go');
	const names = new Map<string, string>([['logoutPath', '/auth/logout']]);
	const [, keys = '', values = ''] = /const (network, .*?) = (".*")\n/.exec(source) ?? [];
	const paths = values.split(', ').map((v) => v.slice(1, -1));
	for (const [i, key] of keys.split(', ').entries()) names.set(key, paths[i] ?? '');
	const out: string[] = [];
	for (const raw of between(source, '\treturn []route{\n', '\n\t}\n').split('\n')) {
		const line = raw.trim();
		if (line === '' || line.startsWith('//')) continue;
		const m = /^(\w+)\((?:http\.Method(\w+), )?((?:\w+|"[^"]*")(?:\+"[^"]*")?),/.exec(line);
		if (line === 'listTokens,') {
			out.push('GET /api-tokens');
			continue;
		}
		if (!m) throw new Error(`cannot read the route: ${line}`);
		const method = m[2]?.toUpperCase() ?? (m[1] === 'list' ? 'GET' : 'POST');
		const path = (m[3] ?? '').split('+').map((p) => (p.startsWith('"') ? p.slice(1, -1) : (names.get(p) ?? p)));
		out.push(`${method} ${path.join('').replaceAll(/\{\w+\}/g, '{}')}`);
	}
	return out.sort();
}

// The lists show the same objects, so the console never reads one alone.
const unused = ['GET /api-tokens/{}', 'GET /networks/{}/exits/{}', 'GET /networks/{}/routes/{}'];

afterEach(() => vi.unstubAllGlobals());

test('the console can do everything that the API can do, and calls nothing else', async () => {
	const called = new Set<string>();
	const send = vi.fn(async (url: string, init: RequestInit) => {
		const path = url.replace(/^\/api\/v1/, '').split('?')[0] ?? '';
		called.add(`${init.method} ${path.split('/').map((p) => (p === 'ID' ? '{}' : p)).join('/')}`);
		return new Response('{}', { status: 500 });
	});
	vi.stubGlobal('fetch', send);
	const { factor: _, ...own } = api;
	const calls = [...Object.values(own), ...Object.values(manage)] as unknown as ((...args: unknown[]) => Promise<unknown>)[];
	// An argument that works as an ID, a proof and a review.
	const any = Object.assign('ID', { password: 'ID', code: 'ID', machineFingerprint: 'ID' });
	for (const run of calls) await run(...Array.from({ length: 6 }, () => any)).catch(() => undefined);
	await exportAudit({}).catch(() => undefined);
	expect(send).toHaveBeenCalledTimes(calls.length + 1);
	expect([...called, ...unused].sort()).toEqual(routes());
});

test('hides controls by the same table that the controller checks (AB-15)', () => {
	const source = go('store/authz.go');
	const sets: Record<string, string[]> = { adminOnly: ['network-admin'], staff: ['network-admin', 'network-auditor'], everyone: ['network-admin', 'network-auditor', 'member'] };
	for (const [name, roles] of Object.entries(sets)) {
		const list = new RegExp(`${name}\\s*=\\s*\\[\\]Role\\{([^}]*)\\}`).exec(source)?.[1];
		expect(list?.split(', ').map((r) => r.replace('Role', '').replace(/(?<=[a-z])(?=[A-Z])/g, '-').toLowerCase()), name).toEqual(roles);
	}
	const rights = new Map([...source.matchAll(/(Perm\w+)\s+Permission = "([^"]+)"/g)].map((m) => [m[1], m[2]]));
	const theirs: Record<string, unknown> = {};
	for (const m of between(source, 'var permissionTable = map[Permission]permissionRow{\n', '\n}\n').matchAll(/^\t(Perm\w+):\s+\{(.*)\},$/gm)) {
		const row = m[2] ?? '';
		theirs[rights.get(m[1]) ?? ''] = {
			roles: sets[/roles: (\w+)/.exec(row)?.[1] ?? ''] ?? [],
			...(row.includes('memberOwn: true') ? { memberOwn: true } : {}),
			...(row.includes('anyNetwork: true') ? { anyNetwork: true } : {})
		};
	}
	expect(Object.keys(theirs)).toHaveLength(rights.size);
	expect(table).toEqual(theirs);

	const tokens = go('store/apitokens.go');
	const scopes = (name: string) =>
		[...between(tokens, `var ${name} = []string{`, '}\n').matchAll(/Perm\w+/g)].map((m) => rights.get(m[0])?.split('/')[0]);
	expect(neverDelegated).toEqual(scopes('neverDelegated'));
	expect(outsideNetworks).toEqual(scopes('outsideNetworks'));
});

test('offers every audit action of the controller', () => {
	const names = between(go('store/audit.go'), 'var auditActions = map[string][]string{\n', '\n}\n').match(/^\tAuditAction\w+(?=:)/gm)?.map((n) => n.trim());
	const folder = fileURLToPath(new URL('../../../internal/controller/store', import.meta.url));
	const source = readdirSync(folder).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go')).map((f) => go(`store/${f}`)).join('\n');
	const texts = new Map([...source.matchAll(/^\t(AuditAction\w+)\s+= "([^"]+)"/gm)].map((m) => [m[1], m[2]]));
	expect([...auditActions]).toEqual(names?.map((n) => texts.get(n)).sort());
});
