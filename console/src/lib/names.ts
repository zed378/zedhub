import { all, fullPage, manage } from './manage.ts';

/** Names by ID. An ID without a name shows as it is. */
export type Names = ReadonlyMap<string, string>;

export const nameOf = (names: Names | undefined, id: string): string => names?.get(id) ?? id;

export async function nodeNames(net: string): Promise<Names> {
	const { items } = await all((cursor) => manage.nodes(net, {}, cursor, fullPage));
	return new Map(items.map((n) => [n.nodeId, n.name]));
}

export async function tagNames(net: string): Promise<Names> {
	return new Map((await manage.tags(net)).map((tag) => [tag.tagId, tag.name]));
}

export async function networkNames(): Promise<Names> {
	const { items } = await all((cursor) => manage.networks(cursor, fullPage));
	return new Map(items.map((n) => [n.networkId, n.name]));
}

export async function userNames(networkId?: string): Promise<Names> {
	const { items } = await all((cursor) => manage.users(networkId, cursor, fullPage));
	return new Map(items.map((u) => [u.userId, u.username]));
}

export const optionsOf = (names: Names): { value: string; text: string }[] =>
	[...names].map(([value, text]) => ({ value, text })).sort((a, b) => a.text.localeCompare(b.text));
