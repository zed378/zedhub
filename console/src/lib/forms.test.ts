import { expect, test } from 'vitest';
import { day, hour, isName, isPort, isTagName, isUsername, proofMissing, seconds } from './forms.ts';
import { makePassword } from './password.ts';
import { fromBytes, offsetOf, placeOf } from './policytext.ts';
import { ReplayKey } from './replay.ts';
import { can, canSomewhere, grantable, isOwner, scopesOf } from './rights.ts';
import type { User } from './types.ts';

const person = (...roles: User['roles']): User => ({
	userId: 'u1',
	username: 'person',
	displayName: '',
	roles,
	totpRequired: false,
	totpEnabled: true,
	remainingRecoveryCodes: 1
});

test('reads days and hours with a comma or a point', () => {
	expect(seconds('1,5', hour)).toBe(5400);
	expect(seconds(' 180 ', day)).toBe(180 * 86400);
	for (const bad of ['', '0', '-1', '1e3', '1.', 'two', '0,000001']) expect(seconds(bad, 1), bad).toBeUndefined();
});

test('knows the forms of names', () => {
	expect([isName('office.1'), isName('-office'), isName('a'.repeat(65))]).toEqual([true, false, false]);
	expect([isTagName('servers'), isTagName('Servers'), isTagName('1a')]).toEqual([true, false, false]);
	expect([isUsername('casey@example'), isUsername('ab'), isUsername('a b c')]).toEqual([true, false, false]);
	expect([isPort('65535'), isPort('0'), isPort('65536'), isPort('1.5')]).toEqual([true, false, false, false]);
});

test('asks for the second factor only from a person who has one', () => {
	const none = { password: 'phrase', code: '' };
	expect(proofMissing(none, person())).toEqual({ 'proof-code': 'proof.needCode' });
	expect(proofMissing(none, { ...person(), totpEnabled: false })).toEqual({});
	expect(proofMissing({ password: '', code: 'ABCD' }, person(), true)).toEqual({ 'proof-password': 'login.needPassword', 'proof-code': 'code.need' });
});

test('makes passwords that differ and that a person can type', () => {
	const made = new Set(Array.from({ length: 200 }, makePassword));
	expect(made.size).toBe(200);
	for (const p of made) expect(p).toMatch(/^([a-km-np-zA-HJ-NP-Z2-9]{6}-){3}[a-km-np-zA-HJ-NP-Z2-9]{6}$/);
});

test('keeps the key for a repeated input and changes it for a new one', () => {
	const replay = new ReplayKey();
	const first = replay.for({ name: 'a' });
	expect(replay.for({ name: 'a' })).toBe(first);
	expect(replay.for({ name: 'b' })).not.toBe(first);
});

test('finds the place of an error in the text of a policy', () => {
	const text = '{\n  "a": [1, -2.5e3, "}\\"]"],\n  "b/c": {"d": true, "e": [[], {}, null]}\n}';
	const at = (pointer: string) => text.slice(offsetOf(text, pointer));
	expect(at('')).toBe(text);
	expect(at('/a/1')).toMatch(/^-2\.5e3,/);
	expect(at('/a/2')).toMatch(/^"}/);
	expect(at('/b~1c/e/2')).toMatch(/^null/);
	expect(at('/b~1c/d')).toMatch(/^true/);
	for (const missing of ['/x', '/a/9', '/a/0/1', '/b~1c/e/0/0']) expect(offsetOf(text, missing), missing).toBeUndefined();
	expect(offsetOf('{', '')).toBeUndefined();
	expect(placeOf(text, { code: 'x', pointer: '/b~1c/e' })).toMatchObject({ line: 3 });
	expect(placeOf(text, { code: 'x', pointer: '/x' })).toBeUndefined();
	expect(fromBytes('é"x', 3)).toBe(2);
});

test('rights follow the roles and their networks (AB-15)', () => {
	const owner = person({ role: 'owner' });
	const admin = person({ role: 'network-admin', networkId: 'n1' });
	const member = person({ role: 'member', networkId: 'n1' });
	expect([isOwner(owner), isOwner(admin), isOwner(null)]).toEqual([true, false, false]);
	expect(isOwner(person({ role: 'owner', networkId: 'n1' })), 'an owner of one network does not exist').toBe(false);
	expect([can(admin, 'policy:write', 'n1'), can(admin, 'policy:write', 'n2'), can(admin, 'network:create')]).toEqual([true, false, false]);
	expect([can(member, 'node:delete', 'n1'), can(member, 'node:delete', 'n1', true), can(member, 'node:tag', 'n1', true)]).toEqual([false, true, false]);
	expect([can(admin, 'relay:read'), can(member, 'relay:read'), can(null, 'relay:read')]).toEqual([true, false, false]);
	expect([canSomewhere(admin, 'audit:read'), canSomewhere(member, 'audit:read')]).toEqual([true, false]);
	expect([grantable(owner, 'n1').length, grantable(admin, 'n1'), grantable(admin, 'n2')]).toEqual([3, ['network-auditor', 'member'], []]);
});

test('a token never gets a scope that its owner lacks or that no token has (AB-16)', () => {
	const admin = person({ role: 'network-admin', networkId: 'n1' });
	expect(scopesOf(admin)).toContain('relay:read');
	expect(scopesOf(admin, 'n1')).not.toContain('relay:read');
	expect(scopesOf(admin, 'n2')).toEqual([]);
	expect(scopesOf(person({ role: 'owner' }))).not.toEqual(expect.arrayContaining(['token:manage']));
	expect(scopesOf(person({ role: 'owner' }))).not.toContain('user:manage');
	expect(scopesOf(person({ role: 'member', networkId: 'n1' }), 'n1')).toEqual(['network:read', 'node:delete', 'node:read', 'node:update']);
});
