<script lang="ts">
	import { goto } from '$app/navigation';
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Several from '#lib/components/Several.svelte';
	import Title from '#lib/components/Title.svelte';
	import { nodeConnectionText } from '#lib/connection.ts';
	import { isName } from '#lib/forms.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Node } from '#lib/manage.ts';
	import { nameOf, optionsOf, tagNames } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can } from '#lib/rights.ts';
	import type { Right } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	type What = 'rename' | 'tags' | 'disable' | 'enable' | 'expire' | 'remove';

	let { node: nodeId }: { node: string } = $props();
	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';

	const node = new Loaded(() => manage.node(net, nodeId));
	const tags = new Loaded(
		async (): Promise<Names> => (can(session.user, 'policy:read', net) ? tagNames(net) : new Map())
	);
	const owner = $derived(node.value?.ownerUserId);
	// The owner loads once the node tells who it is.
	const people = $derived.by(() => {
		const id = owner;
		if (!id || id === session.user?.userId || !can(session.user, 'user:read', net)) return undefined;
		return new Loaded(async () => (await manage.user(id)).value.username);
	});

	let open = $state.raw<{ what: What; node: Node } | undefined>();
	let name = $state('');
	let tagIds = $state<string[]>([]);
	let wrong = $state<Key | undefined>();

	const own = (n: Node) => n.ownerUserId !== null && n.ownerUserId === session.user?.userId;
	const may = (right: Right, n: Node) => can(session.user, right, net, own(n));

	function choices(n: Node): What[] {
		const alive = n.state !== 'removed';
		const list: [What, boolean][] = [
			['rename', alive && may('node:update/rename', n)],
			['tags', alive && may('node:tag', n)],
			['disable', n.state === 'active' && may('node:update/disable', n)],
			['enable', n.state === 'disabled' && may('node:update/enable', n)],
			['expire', (n.state === 'active' || n.state === 'disabled') && may('node:update/expire', n)],
			['remove', alive && may('node:delete', n)]
		];
		return list.filter(([, show]) => show).map(([what]) => what);
	}

	function start(what: What, n: Node) {
		name = n.name;
		tagIds = [...n.tagIds];
		wrong = undefined;
		open = { what, node: n };
	}

	function check() {
		wrong = isName(name.trim()) ? undefined : 'network.needName';
		return wrong && 'node-name';
	}

	function run(csrf: string, what: What): Promise<unknown> {
		switch (what) {
			case 'rename':
				return manage.renameNode(csrf, net, nodeId, name.trim());
			case 'tags':
				return manage.tagNode(csrf, net, nodeId, tagIds);
			case 'disable':
				return manage.disableNode(csrf, net, nodeId);
			case 'enable':
				return manage.enableNode(csrf, net, nodeId);
			case 'expire':
				return manage.expireNode(csrf, net, nodeId);
			case 'remove':
				return manage.removeNode(csrf, net, nodeId);
		}
	}

	function done(what: What, n: Node) {
		open = undefined;
		if (what === 'remove') {
			outcome.sayNext('node.removeDone', { name: n.name });
			void goto(`/networks/${net}/nodes`);
			return;
		}
		outcome.say(`node.${what}Done`, { name: what === 'rename' ? name.trim() : n.name });
		void node.load();
	}
</script>

<Loads from={node}>
	{#snippet children(n)}
		<Title text={n.name} />
		<h1>{n.name}</h1>
		<dl class="facts">
			<dt>{t('node.state')}</dt>
			<dd>{t(`node.${n.state}`)}</dd>
			{#if n.state !== 'removed'}
				<dt>{t('node.connection')}</dt>
				<dd>{nodeConnectionText(n, t, i18n.time)}</dd>
			{/if}
			<dt>{t('node.expires')}</dt>
			<dd>{i18n.time(n.keyExpiresAt)}</dd>
			<dt>{t('node.address')}</dt>
			<dd class="code-text">{n.ipv4}<br />{n.ipv6}</dd>
			{#if n.dnsLabel}
				<dt>{t('node.dns')}</dt>
				<dd class="code-text">{n.dnsLabel}</dd>
			{/if}
			<dt>{t('node.owner')}</dt>
			<dd>{owner ? (own(n) ? t('node.you') : (people?.value ?? owner)) : t('node.noOwner')}</dd>
			{#if tags.value && tags.value.size > 0}
				<dt>{t('tag.list')}</dt>
				<dd class={{ 'code-text': n.tagIds.length > 0 }}>
					{n.tagIds.length > 0 ? n.tagIds.map((id) => nameOf(tags.value, id)).join(', ') : t('review.noName')}
				</dd>
			{/if}
			<dt>{t('node.since')}</dt>
			<dd>{i18n.time(n.createdAt)}</dd>
			<dt>{t('done.nodeId')}</dt>
			<dd class="code-text">{n.nodeId}</dd>
			{#if n.nodePubKey}
				<dt>{t('node.key')}</dt>
				<dd class="code-text">{n.nodePubKey}</dd>
			{/if}
		</dl>
		{#if n.state !== 'removed'}
			<p class="quiet">{t('node.connectionNote')}</p>
		{/if}
		<div class="actions">
			{#each choices(n) as what (what)}
				<button type="button" aria-expanded={open?.what === what} onclick={() => start(what, n)}>{t(`node.${what}`)}</button>
			{/each}
		</div>
		{#if open}
			{#key open}
				<!-- svelte-ignore state_referenced_locally: the step keeps what the person saw. -->
				{const { what, node: seen } = open}
				<Action
					title={t(`node.${what}Title`, { name: seen.name })}
					text={t(`node.${what}Text`)}
					label={t(`node.${what}Yes`)}
					run={(csrf) => run(csrf, what)}
					{...what === 'rename' ? { check } : {}}
					ondone={() => done(what, seen)}
					oncancel={() => (open = undefined)}
					onstale={node.load}
				>
					{#if what === 'rename'}
						<Field
							id="node-name"
							label={t('manage.name')}
							hint={t('network.nameHint')}
							bind:value={name}
							autocomplete="off"
							spellcheck={false}
							required
							error={wrong && t(wrong)}
						/>
					{:else if what === 'tags'}
						{#if tags.value && tags.value.size > 0}
							<Several id="node-tags" label={t('tag.list')} options={optionsOf(tags.value)} bind:value={tagIds} />
						{:else}
							<p>{t('tag.none')}</p>
						{/if}
					{/if}
				</Action>
			{/key}
		{/if}
	{/snippet}
</Loads>
