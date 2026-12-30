import type { Key } from './i18n/en.ts';
import type { Node, Relay } from './manage.ts';

type Translate = (key: Key, values?: Record<string, string>) => string;
type Format = (at: Date) => string;

/** A missing field means an older controller, which must not look like a lost connection. */
export function nodeConnectionText(node: Pick<Node, 'connected' | 'lastSeenAt'>, t: Translate, time: Format): string {
	if (node.connected === null) return t('node.connectionUnknown');
	if (node.connected) return t('node.connected');
	return node.lastSeenAt ? t('node.disconnectedAt', { time: time(node.lastSeenAt) }) : t('node.notConnected');
}

export function relayContactText(relay: Pick<Relay, 'lastFetchedAt'>, t: Translate, time: Format): string {
	return relay.lastFetchedAt ? time(relay.lastFetchedAt) : t('relay.lastContactUnknown');
}
