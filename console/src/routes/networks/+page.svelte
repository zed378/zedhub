<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import Title from '#lib/components/Title.svelte';
	import { day, firstOf, isName, seconds } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Network } from '#lib/manage.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { ReplayKey } from '#lib/replay.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const list = new Pages((cursor) => manage.networks(cursor));

	let adding = $state(false);
	let name = $state('');
	let prefix = $state('');
	let approval = $state(true);
	let days = $state('180');
	let missing = $state.raw<Missing>({});
	let replay = new ReplayKey();

	function open() {
		name = prefix = '';
		approval = true;
		days = '180';
		missing = {};
		replay = new ReplayKey();
		adding = true;
	}

	function check() {
		missing = {
			...(isName(name.trim()) ? {} : { 'net-name': 'network.needName' as const }),
			...(/^[0-9.]+\/(1[6-9]|2[0-6])$/.test(prefix.trim()) ? {} : { 'net-prefix': 'network.needPrefix' as const }),
			...(seconds(days, day) === undefined ? { 'net-days': 'network.needDays' as const } : {})
		};
		return firstOf(missing);
	}

	function create(csrf: string) {
		const body = {
			name: name.trim(),
			ipv4Prefix: prefix.trim(),
			requireApproval: approval,
			nodeKeyLifetimeS: seconds(days, day) ?? 0
		};
		return manage.createNetwork(csrf, replay.for(body), body);
	}

	function done(network: Network) {
		adding = false;
		outcome.say('network.created', { name: network.name });
		void list.load();
	}
</script>

<Title text={t('network.list')} />
<h1>{t('network.list')}</h1>

{#if can(session.user, 'network:create')}
	<button type="button" aria-expanded={adding} onclick={open}>{t('network.add')}</button>
	{#if adding}
		<Action
			title={t('network.add')}
			text={t('network.addText')}
			label={t('network.create')}
			run={create}
			{check}
			ondone={done}
			oncancel={() => (adding = false)}
			onstale={list.load}
			explain={{ conflict: 'network.addConflict' }}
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
				hint={t('network.prefixHint')}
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
	{/if}
{/if}

<section aria-label={t('network.list')}>
	<Rows from={list} label={t('network.list')} empty={t('network.none')} key={(n) => n.networkId}>
		{#snippet row(n)}
			<h2 class="row"><a href="/networks/{n.networkId}">{n.name}</a></h2>
			<dl class="pairs">
				<div><dt>{t('network.prefix')}</dt><dd class="code-text">{n.ipv4Prefix}</dd></div>
				<div><dt>{t('network.approval')}</dt><dd>{t(n.requireApproval ? 'network.approvalOn' : 'network.approvalOff')}</dd></div>
			</dl>
		{/snippet}
	</Rows>
</section>
