import type { User } from './types.ts';

// What the roles allow, to hide controls that would be refused anyway. The
// controller checks every request by itself. A test compares this table with
// the one of the controller.
type Row = {
	roles: readonly string[];
	/** A member has it on the own nodes. */
	memberOwn?: boolean;
	/** A role in one network is enough for an object outside networks. */
	anyNetwork?: boolean;
};

const admin = ['network-admin'];
const staff = ['network-admin', 'network-auditor'];
const everyone = ['network-admin', 'network-auditor', 'member'];

export const table = {
	'network:read': { roles: everyone },
	'network:create': { roles: [] },
	'network:update': { roles: admin },
	'network:delete': { roles: [] },
	'node:read': { roles: staff, memberOwn: true },
	'node:update/rename': { roles: admin, memberOwn: true },
	'node:update/disable': { roles: admin, memberOwn: true },
	'node:update/enable': { roles: admin },
	'node:update/expire': { roles: admin },
	'node:tag': { roles: admin },
	'node:approve': { roles: admin },
	'node:delete': { roles: admin, memberOwn: true },
	'preauthkey:read': { roles: staff },
	'preauthkey:create': { roles: admin },
	'preauthkey:revoke': { roles: admin },
	'policy:read': { roles: staff },
	'policy:write': { roles: admin },
	'route:read': { roles: staff },
	'route:approve': { roles: admin },
	'user:read': { roles: staff },
	'user:manage': { roles: [] },
	'role:read': { roles: staff },
	'role:grant': { roles: admin },
	'audit:read': { roles: staff },
	'relay:read': { roles: staff, anyNetwork: true },
	'relay:manage': { roles: [] },
	'system:read': { roles: [] },
	'token:manage': { roles: everyone, anyNetwork: true }
} as const satisfies Record<string, Row>;

export type Right = keyof typeof table;

const rows: Record<Right, Row> = table;

/** A token can never do these, and these exist only outside networks. */
export const neverDelegated = ['token:manage', 'user:manage', 'role:grant'];
export const outsideNetworks = ['network:create', 'relay:read', 'relay:manage', 'system:read'];

export function isOwner(user: User | null): boolean {
	return user?.roles.some((r) => r.role === 'owner' && r.networkId === undefined) ?? false;
}

/** Whether the person has a right in one network, or outside networks. */
export function can(user: User | null, right: Right, networkId?: string, own = false): boolean {
	if (user === null) return false;
	if (isOwner(user)) return true;
	const row = rows[right];
	if (networkId === undefined) {
		return row.anyNetwork === true && user.roles.some((r) => r.networkId !== undefined && row.roles.includes(r.role));
	}
	return user.roles.some(
		(r) => r.networkId === networkId && (row.roles.includes(r.role) || (own && r.role === 'member' && row.memberOwn === true))
	);
}

/** Whether the person has a right in at least one network. */
export function canSomewhere(user: User | null, right: Right, own = false): boolean {
	return can(user, right) || (user?.roles.some((r) => r.networkId !== undefined && can(user, right, r.networkId, own)) ?? false);
}

/** The scopes that the person can pass on to a token. */
export function scopesOf(user: User | null, networkId?: string): string[] {
	const out = new Set<string>();
	for (const right of Object.keys(table) as Right[]) {
		const scope = right.split('/')[0] ?? right;
		if (neverDelegated.includes(scope)) continue;
		if (networkId !== undefined && outsideNetworks.includes(scope)) continue;
		if (networkId === undefined ? canSomewhere(user, right, true) : can(user, right, networkId, true)) out.add(scope);
	}
	return [...out].sort();
}

/** The roles that the person can give in a network (ADR-198). */
export function grantable(user: User | null, networkId: string): string[] {
	if (isOwner(user)) return everyone;
	return can(user, 'role:grant', networkId) ? ['network-auditor', 'member'] : [];
}
