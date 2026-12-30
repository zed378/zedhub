<script lang="ts">
	import Choice from '#lib/components/Choice.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Title from '#lib/components/Title.svelte';
	import { nodeConnectionText } from '#lib/connection.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage, nodeStates } from '#lib/manage.ts';
	import { nameOf, optionsOf, tagNames } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';
	import Waiting from './Waiting.svelte';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const staff = can(session.user, 'policy:read', net);

	let only = $state('');
	let tag = $state('');
	// A member may not read tags, and own nodes have none.
	const tags = new Loaded(async (): Promise<Names> => (staff ? tagNames(net) : new Map()));
	const list = new Pages((cursor) => manage.nodes(net, { state: only, tag }, cursor));
</script>

<Title text={t(staff ? 'node.list' : 'node.own')} />
<h1>{t(staff ? 'node.list' : 'node.own')}</h1>

{#if can(session.user, 'node:read', net)}
	<Waiting {net} tags={tags.value} onchange={list.load} />
{/if}

<section aria-labelledby="members">
	<h2 id="members">{t('node.members')}</h2>
	<p class="quiet">{t('node.connectionReset')}</p>
	<div class="filters">
		<Choice
			id="node-state"
			label={t('node.state')}
			bind:value={only}
			options={[{ value: '', text: t('manage.any') }, ...nodeStates.map((s) => ({ value: s, text: t(`node.${s}`) }))]}
			onchange={list.load}
		/>
		{#if tags.value && tags.value.size > 0}
			<Choice
				id="node-tag"
				label={t('tag.one')}
				bind:value={tag}
				options={[{ value: '', text: t('manage.any') }, ...optionsOf(tags.value)]}
				onchange={list.load}
			/>
		{/if}
		<div class="field"><button type="button" onclick={list.load}>{t('manage.reload')}</button></div>
	</div>
	<Rows
		from={list}
		label={t('node.members')}
		empty={only || tag ? t('manage.noMatch') : t(staff ? 'node.none' : 'node.noneOwn')}
		key={(n) => n.nodeId}
	>
		{#snippet row(n)}
			<h3 class="row"><a href="/networks/{net}/nodes/{n.nodeId}">{n.name}</a></h3>
			<dl class="pairs">
				<div><dt>{t('node.state')}</dt><dd>{t(`node.${n.state}`)}</dd></div>
				{#if n.state !== 'removed'}
					<div><dt>{t('node.connection')}</dt><dd>{nodeConnectionText(n, t, i18n.time)}</dd></div>
				{/if}
				<div><dt>{t('node.address')}</dt><dd class="code-text">{n.ipv4}</dd></div>
				<div><dt>{t('node.expires')}</dt><dd>{i18n.time(n.keyExpiresAt)}</dd></div>
				{#if n.tagIds.length > 0}
					<div>
						<dt>{t('tag.list')}</dt>
						<dd class="code-text">{n.tagIds.map((id) => nameOf(tags.value, id)).join(', ')}</dd>
					</div>
				{/if}
			</dl>
		{/snippet}
	</Rows>
</section>
