<script lang="ts">
	import { goto } from '$app/navigation';
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import Title from '#lib/components/Title.svelte';
	import { day, firstOf, isName, seconds } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Network, NetworkInput, Versioned } from '#lib/manage.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const network = networkOf();

	// The form belongs to the version that it was opened with.
	let editing = $state.raw<Versioned<Network> | undefined>();
	let deleting = $state.raw<Versioned<Network> | undefined>();
	let name = $state('');
	let days = $state('');
	let prefix = $state('');
	let approval = $state(false);
	let missing = $state.raw<Missing>({});

	const inDays = (s: number) => String(Number((s / day).toFixed(6)));

	function edit(n: Versioned<Network>) {
		deleting = undefined;
		editing = n;
		name = n.value.name;
		prefix = n.value.ipv4Prefix;
		approval = n.value.requireApproval;
		days = inDays(n.value.nodeKeyLifetimeS);
		missing = {};
	}

	function check() {
		missing = {
			...(isName(name.trim()) ? {} : { 'net-name': 'network.needName' as const }),
			...(/^[0-9.]+\/(1[6-9]|2[0-6])$/.test(prefix.trim()) ? {} : { 'net-prefix': 'network.needPrefix' as const }),
			...(seconds(days, day) === undefined ? { 'net-days': 'network.needDays' as const } : {})
		};
		return firstOf(missing);
	}

	function save(csrf: string, from: Versioned<Network>) {
		// Only what the person changed is sent, so a rounded number of days never is.
		const body: Partial<NetworkInput> = { name: name.trim(), ipv4Prefix: prefix.trim(), requireApproval: approval };
		if (days !== inDays(from.value.nodeKeyLifetimeS)) body.nodeKeyLifetimeS = seconds(days, day) ?? 0;
		return manage.updateNetwork(csrf, from.value.networkId, from.etag, body);
	}
</script>

{#if network.value}
	{const current = $derived(network.value)}
	{const n = $derived(current.value)}
	<Title text={n.name} />
	<h1>{n.name}</h1>
	<dl class="facts">
		<dt>{t('network.prefix')}</dt>
		<dd class="code-text">{n.ipv4Prefix}</dd>
		<dt>{t('network.prefix6')}</dt>
		<dd class="code-text">{n.ipv6UlaPrefix}</dd>
		<dt>{t('network.approval')}</dt>
		<dd>{t(n.requireApproval ? 'network.approvalOn' : 'network.approvalOff')}</dd>
		<dt>{t('network.lifetime')}</dt>
		<dd>{i18n.duration(n.nodeKeyLifetimeS)}</dd>
		<dt>{t('manage.created')}</dt>
		<dd>{i18n.time(n.createdAt)}</dd>
		<dt>{t('review.networkId')}</dt>
		<dd class="code-text">{n.networkId}</dd>
	</dl>

	<div class="actions">
		{#if can(session.user, 'network:update', n.networkId)}
			<button type="button" aria-expanded={editing !== undefined} onclick={() => edit(current)}>{t('network.edit')}</button>
		{/if}
		{#if can(session.user, 'network:delete', n.networkId)}
			<button
				type="button"
				aria-expanded={deleting !== undefined}
				onclick={() => {
					editing = undefined;
					deleting = current;
				}}>{t('network.delete')}</button
			>
		{/if}
	</div>

	{#if editing}
		{const from = $derived(editing)}
		<Action
			title={t('network.editTitle', { name: from.value.name })}
			label={t('manage.save')}
			run={(csrf) => save(csrf, from)}
			{check}
			ondone={(out) => {
				editing = undefined;
				outcome.say('network.saved', { name: out.name });
				void network.load();
			}}
			oncancel={() => (editing = undefined)}
			onstale={network.load}
			explain={{ conflict: 'network.editConflict' }}
		>
			<Field
				id="net-name"
				label={t('manage.name')}
				hint={t('network.nameHint')}
				bind:value={name}
				autocomplete="off"
				spellcheck={false}
				required
				error={missing['net-name'] && t(missing['net-name'])}
			/>
			<Field
				id="net-prefix"
				label={t('network.prefix')}
				hint={t('network.prefixEditHint')}
				bind:value={prefix}
				mono
				autocomplete="off"
				spellcheck={false}
				required
				error={missing['net-prefix'] && t(missing['net-prefix'])}
			/>
			<Field
				id="net-days"
				label={t('network.days')}
				hint={t('network.daysHint')}
				bind:value={days}
				inputmode="decimal"
				autocomplete="off"
				required
				error={missing['net-days'] && t(missing['net-days'])}
			/>
			<Tick id="net-approval" label={t('network.approvalTick')} bind:checked={approval} />
		</Action>
	{:else if deleting}
		{const from = $derived(deleting)}
		<Action
			title={t('network.deleteTitle', { name: from.value.name })}
			text={t('network.deleteText')}
			label={t('network.deleteYes')}
			run={(csrf) => manage.deleteNetwork(csrf, from.value.networkId, from.etag)}
			ondone={() => {
				outcome.sayNext('network.deleted', { name: from.value.name });
				void goto('/networks');
			}}
			oncancel={() => (deleting = undefined)}
			onstale={network.load}
			explain={{ conflict: 'network.notEmpty' }}
		/>
	{/if}
{/if}
