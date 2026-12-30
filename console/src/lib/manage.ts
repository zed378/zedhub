// The management API as the administration pages use it. A test compares the
// calls with the route table of the controller.
import { call, listReply } from './http.ts';
import type { Call } from './http.ts';
import { count, fields, flag, id, list, maybe, oneOf, ShapeError, text, texts, time } from './types.ts';
import type { Fields } from './types.ts';

export type Page<T> = { items: T[]; next: string | undefined };

/** An object with the version that a change must name. */
export type Versioned<T> = { value: T; etag: string };

export type Network = {
	networkId: string;
	name: string;
	ipv4Prefix: string;
	ipv6UlaPrefix: string;
	requireApproval: boolean;
	nodeKeyLifetimeS: number;
	createdAt: Date;
};
export type NetworkInput = Pick<Network, 'name' | 'ipv4Prefix' | 'requireApproval' | 'nodeKeyLifetimeS'>;

export const nodeStates = ['active', 'disabled', 'expired', 'removed'] as const;
export type NodeState = (typeof nodeStates)[number] | 'pending';
export type Node = {
	nodeId: string;
	networkId: string;
	name: string;
	dnsLabel: string | null;
	state: NodeState;
	ipv4: string;
	ipv6: string;
	keyExpiresAt: Date;
	createdAt: Date;
	ownerUserId: string | null;
	tagIds: string[];
	machinePubKey: string | null;
	nodePubKey: string | null;
	/** Null when an older controller does not send the field. */
	connected: boolean | null;
	/** Last control contact since the controller started, or null when unknown. */
	lastSeenAt: Date | null;
};
export type JoinRequest = {
	requestId: string;
	purpose: 'enroll' | 'reauth';
	suggestedName: string;
	machineFingerprint: string;
	confirmedByUserId: string | null;
	preAuthKeyId: string | null;
	createdAt: Date;
	expiresAt: Date;
};
export type Tag = { tagId: string; name: string };

export type AuthKey = {
	credentialId: string;
	reusable: boolean;
	useCount: number;
	createdAt: Date;
	expiresAt: Date;
	consumedAt: Date | null;
	revokedAt: Date | null;
	tagIds: string[];
};
export type AuthKeyInput = { expiresInSeconds: number; reusable: boolean; tagIds: string[] };

export type SplitRoute = { domain: string; servers: string[] };
export type NetworkDns = { enabled: boolean; baseDomain: string; networkDomain: string | null; splitRoutes: SplitRoute[] };

export type Policy = {
	active: boolean;
	revision: string;
	document: unknown;
	warnings: { code: string; pointer: string }[];
	warningCount: number;
} & Outdated;
/** Nodes whose program is too old for a part of the policy. */
export type Outdated = { withoutPorts: string[]; withoutRoutes: string[]; withoutExits: string[] };
export type PolicyCheck = { tests: number } & Outdated;
export type PolicyVersion = { documentId: string; revision: string; createdBy: string; createdAt: Date; current: boolean };

export const routeStates = ['advertised', 'approved', 'withdrawn', 'revoked'] as const;
/** A subnet or an exit that a node offers. Both have the same life. */
export type Offer = {
	id: string;
	nodeId: string;
	prefix: string;
	state: (typeof routeStates)[number];
	advertisedAt: Date;
};
export type OfferKind = 'routes' | 'exits';

export type Account = {
	userId: string;
	username: string;
	displayName: string;
	state: string;
	/** Only an owner sees the rest. */
	createdAt: Date | null;
	totpEnrolled: boolean | null;
	remainingRecoveryCodes: number | null;
};
export type Grant = { role: string; networkId: string | null };
export type Binding = Grant & { bindingId: string; userId: string; createdAt: Date; etag: string };

export type Relay = {
	relayId: string;
	name: string;
	hostname: string;
	tlsServerName: string;
	tcpPort: number;
	udpStunPort: number;
	ipv4Addr: string | null;
	ipv6Addr: string | null;
	identityPubKey: string;
	enabled: boolean;
	/** Empty unless the person may change relays. */
	etag: string;
	/** Last state fetch since the controller started, or null when unknown. */
	lastFetchedAt: Date | null;
};
export type RelayInput = Omit<Relay, 'relayId' | 'enabled' | 'etag' | 'lastFetchedAt'>;

export type Token = {
	tokenId: string;
	userId: string;
	name: string;
	scopes: string[];
	networkId: string | null;
	createdAt: Date;
	expiresAt: Date;
	lastUsedAt: Date | null;
	revokedAt: Date | null;
};
export type TokenInput = { name: string; scopes: string[]; networkId: string | null; expiresInSeconds: number };

export type AuditEvent = {
	eventId: string;
	networkId: string | null;
	actor: string;
	action: string;
	targetType: string;
	targetId: string | null;
	outcome: string;
	metadata: Fields;
	occurredAt: Date;
};
export type AuditFilter = {
	networkId?: string | undefined;
	scope?: string | undefined;
	action?: string | undefined;
	targetId?: string | undefined;
	from?: string | undefined;
	to?: string | undefined;
	order?: string | undefined;
};

/** Puts IDs into a path. */
function at(parts: TemplateStringsArray, ...ids: string[]): string {
	return parts.reduce((path, part, i) => path + encodeURIComponent(ids[i - 1] ?? '') + part);
}

function query(path: string, values: Record<string, string | undefined>): string {
	const q = new URLSearchParams();
	for (const [name, value] of Object.entries(values)) if (value !== undefined && value !== '') q.set(name, value);
	const s = q.toString();
	return s === '' ? path : `${path}?${s}`;
}

const nothing = () => undefined;

const get = <T>(path: string, read: Call<T>['read']): Promise<T> => call({ method: 'GET', path, limit: listReply, read });

function page<T>(path: string, values: Record<string, string | undefined>, read: (v: unknown) => T): Promise<Page<T>> {
	return get(query(path, values), (v) => {
		const o = fields(v);
		return { items: list(o.items).map(read), next: o.nextCursor === undefined ? undefined : text(o, 'nextCursor') };
	});
}

function versioned<T>(read: (v: unknown) => T): (v: unknown, etag: string) => Versioned<T> {
	return (v, etag) => {
		if (etag === '') throw new ShapeError();
		return { value: read(v), etag };
	};
}

/** Refuses an object of another network, so that nobody acts on the wrong one. */
function inside<T>(networkId: string, read: (v: unknown) => T): (v: unknown) => T {
	return (v) => {
		if (fields(v).networkId !== networkId) throw new ShapeError();
		return read(v);
	};
}

function readNetwork(v: unknown): Network {
	const o = fields(v);
	return {
		networkId: id(o, 'networkId'),
		name: text(o, 'name'),
		ipv4Prefix: text(o, 'ipv4Prefix'),
		ipv6UlaPrefix: text(o, 'ipv6UlaPrefix'),
		requireApproval: flag(o, 'requireApproval'),
		nodeKeyLifetimeS: count(o, 'nodeKeyLifetimeS'),
		createdAt: time(o, 'createdAt')
	};
}

function readNode(v: unknown): Node {
	const o = fields(v);
	return {
		nodeId: id(o, 'nodeId'),
		networkId: id(o, 'networkId'),
		name: text(o, 'name'),
		dnsLabel: maybe(o, 'dnsLabel', text),
		state: oneOf(o, 'state', [...nodeStates, 'pending'] as const),
		ipv4: text(o, 'ipv4', true),
		ipv6: text(o, 'ipv6', true),
		keyExpiresAt: time(o, 'keyExpiresAt'),
		createdAt: time(o, 'createdAt'),
		ownerUserId: maybe(o, 'ownerUserId', id),
		tagIds: texts(o, 'tagIds'),
		machinePubKey: maybe(o, 'machinePubKey', text),
		nodePubKey: maybe(o, 'nodePubKey', text),
		connected: maybe(o, 'connected', flag),
		lastSeenAt: maybe(o, 'lastSeenAt', time)
	};
}

function readJoinRequest(v: unknown): JoinRequest {
	const o = fields(v);
	const machineFingerprint = text(o, 'machineFingerprint');
	if (!/^[0-9a-f]{4}(-[0-9a-f]{4}){7}$/.test(machineFingerprint)) throw new ShapeError();
	return {
		requestId: id(o, 'requestId'),
		purpose: oneOf(o, 'purpose', ['enroll', 'reauth'] as const),
		suggestedName: text(o, 'suggestedName', true),
		machineFingerprint,
		confirmedByUserId: maybe(o, 'confirmedByUserId', id),
		preAuthKeyId: maybe(o, 'preAuthKeyId', id),
		createdAt: time(o, 'createdAt'),
		expiresAt: time(o, 'expiresAt')
	};
}

function readTag(v: unknown): Tag {
	const o = fields(v);
	return { tagId: id(o, 'tagId'), name: text(o, 'name') };
}

function readAuthKey(v: unknown): AuthKey {
	const o = fields(v);
	return {
		credentialId: id(o, 'credentialId'),
		reusable: flag(o, 'reusable'),
		useCount: count(o, 'useCount'),
		createdAt: time(o, 'createdAt'),
		expiresAt: time(o, 'expiresAt'),
		consumedAt: maybe(o, 'consumedAt', time),
		revokedAt: maybe(o, 'revokedAt', time),
		tagIds: texts(o, 'tagIds')
	};
}

function readNetworkDns(v: unknown): NetworkDns {
	const o = fields(v);
	return {
		enabled: flag(o, 'enabled'),
		baseDomain: text(o, 'baseDomain'),
		networkDomain: maybe(o, 'networkDomain', text),
		splitRoutes: list(o.splitRoutes).map((r) => ({ domain: text(fields(r), 'domain'), servers: texts(fields(r), 'servers') }))
	};
}

function readOutdated(o: Fields): Outdated {
	const nodes = (key: string) => texts(fields(o[key]), 'nodeIds');
	return {
		withoutPorts: nodes('nodesWithoutPortFilter'),
		withoutRoutes: nodes('nodesWithoutSubnetRoutes'),
		withoutExits: nodes('nodesWithoutExitNodes')
	};
}

function readPolicy(v: unknown): Policy {
	const o = fields(v);
	return {
		active: oneOf(o, 'mode', ['active', 'legacy'] as const) === 'active',
		revision: text(o, 'revision'),
		document: fields(o.policy),
		warnings: list(o.warnings).map((w) => ({ code: text(fields(w), 'code'), pointer: text(fields(w), 'pointer', true) })),
		warningCount: count(o, 'warningCount'),
		...readOutdated(o)
	};
}

function readPolicyVersion(v: unknown): PolicyVersion {
	const o = fields(v);
	return {
		documentId: id(o, 'documentId'),
		revision: text(o, 'revision'),
		createdBy: id(o, 'createdBy'),
		createdAt: time(o, 'createdAt'),
		current: flag(o, 'current')
	};
}

function readOffer(kind: OfferKind): (v: unknown) => Offer {
	return (v) => {
		const o = fields(v);
		return {
			id: id(o, kind === 'routes' ? 'routeId' : 'exitId'),
			nodeId: id(o, 'nodeId'),
			prefix: text(o, 'prefix'),
			state: oneOf(o, 'state', routeStates),
			advertisedAt: time(o, 'advertisedAt')
		};
	};
}

function readAccount(v: unknown): Account {
	const o = fields(v);
	return {
		userId: id(o, 'userId'),
		username: text(o, 'username'),
		displayName: text(o, 'displayName', true),
		state: text(o, 'state'),
		createdAt: maybe(o, 'createdAt', time),
		totpEnrolled: maybe(o, 'totpEnrolled', flag),
		remainingRecoveryCodes: maybe(o, 'remainingRecoveryCodes', count)
	};
}

function readBinding(v: unknown): Binding {
	const o = fields(v);
	return {
		bindingId: id(o, 'bindingId'),
		userId: id(o, 'userId'),
		role: text(o, 'role'),
		networkId: maybe(o, 'networkId', id),
		createdAt: time(o, 'createdAt'),
		etag: text(o, 'etag')
	};
}

function readRelay(v: unknown): Relay {
	const o = fields(v);
	return {
		relayId: id(o, 'relayId'),
		name: text(o, 'name'),
		hostname: text(o, 'hostname'),
		tlsServerName: text(o, 'tlsServerName'),
		tcpPort: count(o, 'tcpPort'),
		udpStunPort: count(o, 'udpStunPort'),
		ipv4Addr: maybe(o, 'ipv4Addr', text),
		ipv6Addr: maybe(o, 'ipv6Addr', text),
		identityPubKey: text(o, 'identityPubKey'),
		enabled: flag(o, 'enabled'),
		etag: maybe(o, 'etag', text) ?? '',
		lastFetchedAt: maybe(o, 'lastFetchedAt', time)
	};
}

function readToken(v: unknown): Token {
	const o = fields(v);
	return {
		tokenId: id(o, 'tokenId'),
		userId: id(o, 'userId'),
		name: text(o, 'name'),
		scopes: texts(o, 'scopes'),
		networkId: maybe(o, 'networkId', id),
		createdAt: time(o, 'createdAt'),
		expiresAt: time(o, 'expiresAt'),
		lastUsedAt: maybe(o, 'lastUsedAt', time),
		revokedAt: maybe(o, 'revokedAt', time)
	};
}

function readAuditEvent(v: unknown): AuditEvent {
	const o = fields(v);
	return {
		eventId: id(o, 'eventId'),
		networkId: maybe(o, 'networkId', id),
		actor: text(o, 'actor'),
		action: text(o, 'action'),
		targetType: text(o, 'targetType'),
		targetId: maybe(o, 'targetId', id),
		outcome: text(o, 'outcome'),
		metadata: fields(o.metadata ?? {}),
		occurredAt: time(o, 'occurredAt')
	};
}

export const auditPath = (filter: AuditFilter, cursor?: string, format?: string): string =>
	query('/audit-events', { ...filter, cursor, format });

export const manage = {
	networks: (cursor?: string, limit?: string) => page('/networks', { cursor, limit }, readNetwork),
	network: (net: string) => get(at`/networks/${net}`, versioned(inside(net, readNetwork))),
	createNetwork: (csrf: string, replayKey: string, body: NetworkInput) =>
		call({ method: 'POST', path: '/networks', csrf, replayKey, body, read: readNetwork }),
	updateNetwork: (csrf: string, net: string, etag: string, body: Partial<NetworkInput>) =>
		call({ method: 'PATCH', path: at`/networks/${net}`, csrf, etag, body, read: inside(net, readNetwork) }),
	deleteNetwork: (csrf: string, net: string, etag: string) =>
		call({ method: 'DELETE', path: at`/networks/${net}`, csrf, etag, read: nothing }),

	networkDns: (net: string) => get(at`/networks/${net}/dns`, versioned(inside(net, readNetworkDns))),
	setNetworkDns: (csrf: string, net: string, etag: string, body: { enabled: boolean; splitRoutes: SplitRoute[] }) =>
		call({ method: 'PUT', path: at`/networks/${net}/dns`, csrf, etag, body, read: inside(net, readNetworkDns) }),
	dnsSettings: () => get('/dns/settings', versioned((v) => text(fields(v), 'baseDomain'))),
	setDnsSettings: (csrf: string, etag: string, baseDomain: string) =>
		call({ method: 'PUT', path: '/dns/settings', csrf, etag, body: { baseDomain }, read: (v) => text(fields(v), 'baseDomain') }),

	nodes: (net: string, filter: { state?: string; tag?: string } = {}, cursor?: string, limit?: string) =>
		page(at`/networks/${net}/nodes`, { ...filter, cursor, limit }, inside(net, readNode)),
	joinRequests: (net: string, cursor?: string) => page(at`/networks/${net}/nodes`, { state: 'pending', cursor }, readJoinRequest),
	node: (net: string, node: string) => get(at`/networks/${net}/nodes/${node}`, inside(net, readNode)),
	renameNode: (csrf: string, net: string, node: string, name: string) =>
		call({ method: 'PATCH', path: at`/networks/${net}/nodes/${node}`, csrf, body: { name }, read: inside(net, readNode) }),
	tagNode: (csrf: string, net: string, node: string, tagIds: string[]) =>
		call({ method: 'PATCH', path: at`/networks/${net}/nodes/${node}`, csrf, body: { tagIds }, read: inside(net, readNode) }),
	disableNode: (csrf: string, net: string, node: string) =>
		call({ method: 'POST', path: at`/networks/${net}/nodes/${node}/disable`, csrf, read: inside(net, readNode) }),
	enableNode: (csrf: string, net: string, node: string) =>
		call({ method: 'POST', path: at`/networks/${net}/nodes/${node}/enable`, csrf, read: inside(net, readNode) }),
	expireNode: (csrf: string, net: string, node: string) =>
		call({ method: 'POST', path: at`/networks/${net}/nodes/${node}/expire`, csrf, read: inside(net, readNode) }),
	removeNode: (csrf: string, net: string, node: string) =>
		call({ method: 'DELETE', path: at`/networks/${net}/nodes/${node}`, csrf, read: nothing }),
	approveJoin: (csrf: string, net: string, request: string, tagIds: string[]) =>
		call({
			method: 'POST',
			path: at`/networks/${net}/nodes/${request}/approve`,
			csrf,
			...(tagIds.length > 0 ? { body: { tagIds } } : {}),
			read: inside(net, nothing)
		}),
	rejectJoin: (csrf: string, net: string, request: string) =>
		call({ method: 'POST', path: at`/networks/${net}/nodes/${request}/reject`, csrf, read: nothing }),

	tags: (net: string) => get(at`/networks/${net}/tags`, (v) => list(fields(v).items).map(inside(net, readTag))),
	tag: (net: string, tag: string) => get(at`/networks/${net}/tags/${tag}`, versioned(inside(net, readTag))),
	createTag: (csrf: string, replayKey: string, net: string, name: string) =>
		call({ method: 'POST', path: at`/networks/${net}/tags`, csrf, replayKey, body: { name }, read: inside(net, readTag) }),
	renameTag: (csrf: string, net: string, tag: string, etag: string, name: string) =>
		call({ method: 'PATCH', path: at`/networks/${net}/tags/${tag}`, csrf, etag, body: { name }, read: inside(net, readTag) }),
	deleteTag: (csrf: string, net: string, tag: string, etag: string) =>
		call({ method: 'DELETE', path: at`/networks/${net}/tags/${tag}`, csrf, etag, read: nothing }),

	authKeys: (net: string, cursor?: string) => page(at`/networks/${net}/preauth-keys`, { cursor }, inside(net, readAuthKey)),
	/** Null if the key exists but its secret went out with an answer that got lost. */
	createAuthKey: (csrf: string, replayKey: string, net: string, body: AuthKeyInput) =>
		call({
			method: 'POST',
			path: at`/networks/${net}/preauth-keys`,
			csrf,
			replayKey,
			body,
			read: (v) => ({ key: inside(net, readAuthKey)(v), secret: maybe(fields(v), 'secret', text) })
		}),
	revokeAuthKey: (csrf: string, net: string, key: string) =>
		call({ method: 'DELETE', path: at`/networks/${net}/preauth-keys/${key}`, csrf, read: nothing }),

	policy: (net: string) => get(at`/networks/${net}/policy`, versioned(readPolicy)),
	checkPolicy: (csrf: string, net: string, raw: string): Promise<PolicyCheck> =>
		call({
			method: 'POST',
			path: at`/networks/${net}/policy/validate`,
			csrf,
			raw,
			limit: listReply,
			read: (v) => {
				const o = fields(v);
				if (o.valid !== true) throw new ShapeError();
				return { tests: list(o.tests).length, ...readOutdated(o) };
			}
		}),
	publishPolicy: (csrf: string, net: string, etag: string, raw: string) =>
		call({ method: 'PUT', path: at`/networks/${net}/policy`, csrf, etag, raw, limit: listReply, read: versioned(readPolicy) }),
	policyVersions: (net: string, cursor?: string) =>
		page(at`/networks/${net}/policy/revisions`, { cursor }, readPolicyVersion),

	routes: (net: string, state?: string, cursor?: string) =>
		page(at`/networks/${net}/routes`, { state, cursor }, inside(net, readOffer('routes'))),
	approveRoute: (csrf: string, net: string, route: string) =>
		call({ method: 'POST', path: at`/networks/${net}/routes/${route}/approve`, csrf, read: inside(net, readOffer('routes')) }),
	revokeRoute: (csrf: string, net: string, route: string) =>
		call({ method: 'POST', path: at`/networks/${net}/routes/${route}/revoke`, csrf, read: inside(net, readOffer('routes')) }),
	exits: (net: string, state?: string, cursor?: string) =>
		page(at`/networks/${net}/exits`, { state, cursor }, inside(net, readOffer('exits'))),
	approveExit: (csrf: string, net: string, exit: string) =>
		call({ method: 'POST', path: at`/networks/${net}/exits/${exit}/approve`, csrf, read: inside(net, readOffer('exits')) }),
	revokeExit: (csrf: string, net: string, exit: string) =>
		call({ method: 'POST', path: at`/networks/${net}/exits/${exit}/revoke`, csrf, read: inside(net, readOffer('exits')) }),

	users: (networkId?: string, cursor?: string, limit?: string) => page('/users', { networkId, cursor, limit }, readAccount),
	/** The version is empty unless the person may change accounts. */
	user: (user: string) => get(at`/users/${user}`, (v, etag): Versioned<Account> => ({ value: readAccount(v), etag })),
	createUser: (csrf: string, body: { username: string; displayName: string; password: string; grants: Grant[] }) =>
		call({ method: 'POST', path: '/users', csrf, body, read: readAccount }),
	updateUser: (
		csrf: string,
		user: string,
		etag: string,
		body: { displayName: string } | { state: 'active' | 'disabled' } | { password: string }
	) => call({ method: 'PATCH', path: at`/users/${user}`, csrf, etag, body, read: readAccount }),
	deleteUser: (csrf: string, user: string, etag: string) =>
		call({ method: 'DELETE', path: at`/users/${user}`, csrf, etag, read: nothing }),
	bindings: (cursor?: string, limit?: string) => page('/role-bindings', { cursor, limit }, readBinding),
	grantRole: (csrf: string, replayKey: string, userId: string, grant: Grant) =>
		call({ method: 'POST', path: '/role-bindings', csrf, replayKey, body: { userId, ...grant }, read: readBinding }),
	revokeRole: (csrf: string, binding: string, etag: string) =>
		call({ method: 'DELETE', path: at`/role-bindings/${binding}`, csrf, etag, read: nothing }),

	relays: (cursor?: string) => page('/relays', { cursor }, readRelay),
	createRelay: (csrf: string, replayKey: string, body: RelayInput) =>
		call({ method: 'POST', path: '/relays', csrf, replayKey, body, read: readRelay }),
	updateRelay: (csrf: string, relay: string, etag: string, body: RelayInput | { enabled: boolean }) =>
		call({ method: 'PATCH', path: at`/relays/${relay}`, csrf, etag, body, read: readRelay }),
	deleteRelay: (csrf: string, relay: string, etag: string) =>
		call({ method: 'DELETE', path: at`/relays/${relay}`, csrf, etag, read: nothing }),

	tokens: (cursor?: string) => page('/api-tokens', { cursor }, readToken),
	createToken: (csrf: string, body: TokenInput & { password: string; code?: string; recoveryCode?: string }) =>
		call({
			method: 'POST',
			path: '/api-tokens',
			csrf,
			body,
			read: (v) => ({ token: readToken(v), secret: text(fields(v), 'secret') })
		}),
	revokeToken: (csrf: string, token: string) =>
		call({ method: 'DELETE', path: at`/api-tokens/${token}`, csrf, read: nothing }),

	auditEvents: (filter: AuditFilter, cursor?: string) => page(auditPath(filter, cursor), {}, readAuditEvent),

	health: () => get('/health', (v) => ({ status: text(fields(v), 'status'), database: text(fields(v), 'database') }))
};

/** Reads whole lists, up to a limit that keeps a page usable (initial value). */
export async function all<T>(read: (cursor: string | undefined) => Promise<Page<T>>, pages = 10): Promise<{ items: T[]; complete: boolean }> {
	const items: T[] = [];
	let cursor: string | undefined;
	for (let i = 0; i < pages; i++) {
		const p = await read(cursor);
		items.push(...p.items);
		cursor = p.next;
		if (cursor === undefined) return { items, complete: true };
	}
	return { items, complete: false };
}

/** The largest page that the controller gives. */
export const fullPage = '200';
