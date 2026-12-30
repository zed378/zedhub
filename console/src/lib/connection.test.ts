import { afterEach, expect, test, vi } from 'vitest';
import { nodeConnectionText, relayContactText } from './connection.ts';
import { failureOf } from './http.ts';
import { en } from './i18n/en.ts';
import { id } from './i18n/id.ts';
import { i18n } from './i18n/index.svelte.ts';
import { manage } from './manage.ts';

const net = '018f0000-0000-7000-8000-000000000001';
const nodeId = '018f0000-0000-7000-8000-000000000011';
const relayId = '018f0000-0000-7000-8000-000000000021';
const seen = '2026-12-30T10:00:00Z';
const seenAt = new Date(seen);

const olderNode = {
	nodeId,
	networkId: net,
	name: 'laptop',
	dnsLabel: null,
	state: 'active',
	ipv4: '10.80.0.1',
	ipv6: 'fd00::1:0',
	keyExpiresAt: '2027-06-01T10:00:00Z',
	createdAt: '2026-12-28T10:00:00Z',
	ownerUserId: null,
	tagIds: [],
	machinePubKey: null,
	nodePubKey: null
};

const olderRelay = {
	relayId,
	name: 'relay-1',
	hostname: 'relay.example',
	tlsServerName: 'relay.example',
	tcpPort: 443,
	udpStunPort: 3478,
	ipv4Addr: null,
	ipv6Addr: null,
	identityPubKey: 'A'.repeat(43),
	enabled: true
};

function reply(body: object) {
	vi.stubGlobal(
		'fetch',
		vi.fn<typeof fetch>(async () => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } }))
	);
}

const failure = (p: Promise<unknown>) => p.then(() => 'none', failureOf);

afterEach(() => {
	vi.unstubAllGlobals();
	i18n.locale = 'en';
});

test('maps node connection fields to their texts, including missing and null fields', async () => {
	reply({ ...olderNode, connected: true, lastSeenAt: seen });
	const connected = await manage.node(net, nodeId);
	expect(connected).toMatchObject({ connected: true, lastSeenAt: seenAt });
	expect(nodeConnectionText(connected, i18n.t, i18n.time)).toBe(en['node.connected']);

	reply({ items: [{ ...olderNode, connected: false, lastSeenAt: seen }] });
	const listed = (await manage.nodes(net)).items[0];
	if (!listed) throw new Error('missing node');
	expect(listed).toMatchObject({ connected: false, lastSeenAt: seenAt });
	expect(nodeConnectionText(listed, i18n.t, i18n.time)).toBe(`Not connected, last contact ${i18n.time(seenAt)}`);

	reply({ ...olderNode, state: 'disabled', connected: false, lastSeenAt: null });
	const changed = await manage.disableNode('token', net, nodeId);
	expect(changed).toMatchObject({ connected: false, lastSeenAt: null });
	expect(nodeConnectionText(changed, i18n.t, i18n.time)).toBe(en['node.notConnected']);

	// An older controller leaves both fields out: never an error and never "not connected".
	reply(olderNode);
	const omitted = await manage.node(net, nodeId);
	expect(omitted).toMatchObject({ connected: null, lastSeenAt: null });
	expect(nodeConnectionText(omitted, i18n.t, i18n.time)).toBe(en['node.connectionUnknown']);

	reply({ ...olderNode, connected: null, lastSeenAt: null });
	const nulls = await manage.node(net, nodeId);
	expect(nodeConnectionText(nulls, i18n.t, i18n.time)).toBe(en['node.connectionUnknown']);

	reply({ ...olderNode, connected: null, lastSeenAt: seen });
	expect(nodeConnectionText(await manage.node(net, nodeId), i18n.t, i18n.time)).toBe(en['node.connectionUnknown']);

	reply({ ...olderNode, connected: false });
	expect(nodeConnectionText(await manage.node(net, nodeId), i18n.t, i18n.time)).toBe(en['node.notConnected']);

	reply({ ...olderNode, connected: true, lastSeenAt: null });
	expect(nodeConnectionText(await manage.node(net, nodeId), i18n.t, i18n.time)).toBe(en['node.connected']);

	i18n.locale = 'id';
	expect(nodeConnectionText(connected, i18n.t, i18n.time)).toBe(id['node.connected']);
	expect(nodeConnectionText(listed, i18n.t, i18n.time)).toBe(`Tidak tersambung, kontak terakhir ${i18n.time(seenAt)}`);
	expect(nodeConnectionText(omitted, i18n.t, i18n.time)).toBe(id['node.connectionUnknown']);
});

test('maps relay lastFetchedAt to formatted time or unknown, including missing and null', async () => {
	reply({ items: [{ ...olderRelay, lastFetchedAt: seen }] });
	const fetched = (await manage.relays()).items[0];
	if (!fetched) throw new Error('missing relay');
	expect(fetched.lastFetchedAt).toEqual(seenAt);
	expect(relayContactText(fetched, i18n.t, i18n.time)).toBe(i18n.time(seenAt));

	reply({ items: [{ ...olderRelay, lastFetchedAt: null }] });
	const empty = (await manage.relays()).items[0];
	if (!empty) throw new Error('missing relay');
	expect(empty.lastFetchedAt).toBeNull();
	expect(relayContactText(empty, i18n.t, i18n.time)).toBe(en['relay.lastContactUnknown']);

	reply({ items: [olderRelay] });
	const omitted = (await manage.relays()).items[0];
	if (!omitted) throw new Error('missing relay');
	expect(omitted.lastFetchedAt).toBeNull();
	expect(relayContactText(omitted, i18n.t, i18n.time)).toBe(en['relay.lastContactUnknown']);

	i18n.locale = 'id';
	expect(relayContactText(omitted, i18n.t, i18n.time)).toBe(id['relay.lastContactUnknown']);
});

test('rejects invalid types for connection fields', async () => {
	reply({ ...olderNode, connected: 'yes', lastSeenAt: null });
	expect(await failure(manage.node(net, nodeId))).toBe('unexpected');
	reply({ ...olderNode, connected: false, lastSeenAt: 'soon' });
	expect(await failure(manage.node(net, nodeId))).toBe('unexpected');
	reply({ items: [{ ...olderRelay, lastFetchedAt: 'soon' }] });
	expect(await failure(manage.relays())).toBe('unexpected');
});
