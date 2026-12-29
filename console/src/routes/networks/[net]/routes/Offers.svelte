<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Choice from '#lib/components/Choice.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Pages } from '#lib/loaded.svelte.ts';
	import { manage, routeStates } from '#lib/manage.ts';
	import type { Offer, OfferKind } from '#lib/manage.ts';
	import { nameOf } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	let { net, kind, nodes }: { net: string; kind: OfferKind; nodes: Names | undefined } = $props();
	const { t } = i18n;

	let only = $state('');
	// svelte-ignore state_referenced_locally
	const list = new Pages((cursor) => (kind === 'routes' ? manage.routes : manage.exits)(net, only, cursor));
	const mayDecide = $derived(can(session.user, 'route:approve', net));

	/** The controller knows one way to end an offer. Before the approval it is a refusal. */
	const ending = (o: Offer) => (o.state === 'approved' ? 'revoke' : 'reject');
	let open = $state.raw<{ what: 'approve' | 'revoke' | 'reject'; offer: Offer } | undefined>();

	const values = (o: Offer) => ({ prefix: o.prefix, node: nameOf(nodes, o.nodeId) });

	function run(csrf: string, what: 'approve' | 'revoke' | 'reject', o: Offer) {
		if (kind === 'routes') return (what === 'approve' ? manage.approveRoute : manage.revokeRoute)(csrf, net, o.id);
		return (what === 'approve' ? manage.approveExit : manage.revokeExit)(csrf, net, o.id);
	}
</script>

<section aria-labelledby={kind}>
	<h2 id={kind}>{t(`${kind}.title`)}</h2>
	<p>{t(`${kind}.text`)}</p>
	<div class="filters">
		<Choice
			id="{kind}-state"
			label={t('node.state')}
			bind:value={only}
			options={[{ value: '', text: t('manage.any') }, ...routeStates.map((s) => ({ value: s, text: t(`offer.${s}`) }))]}
			onchange={list.load}
		/>
		<div class="field"><button type="button" onclick={list.load}>{t('manage.reload')}</button></div>
	</div>
	<Rows from={list} label={t(`${kind}.title`)} empty={only ? t('manage.noMatch') : t(`${kind}.none`)} key={(o) => o.id}>
		{#snippet row(o)}
			<h3 class="row code-text">{o.prefix}</h3>
			<dl class="pairs">
				<div><dt>{t('node.state')}</dt><dd>{t(`offer.${o.state}`)}</dd></div>
				<div><dt>{t('offer.node')}</dt><dd><a href="/networks/{net}/nodes/{o.nodeId}">{nameOf(nodes, o.nodeId)}</a></dd></div>
				<div><dt>{t('offer.since')}</dt><dd>{i18n.time(o.advertisedAt)}</dd></div>
			</dl>
			{#if mayDecide && (o.state === 'advertised' || o.state === 'approved')}
				<div class="actions">
					{#if o.state === 'advertised'}
						<button
							type="button"
							aria-label={t('offer.approveOf', values(o))}
							aria-expanded={open?.what === 'approve' && open.offer.id === o.id}
							onclick={() => (open = { what: 'approve', offer: o })}>{t('join.approve')}</button
						>
					{/if}
					<button
						type="button"
						aria-label={t(`offer.${ending(o)}Of`, values(o))}
						aria-expanded={open !== undefined && open.what !== 'approve' && open.offer.id === o.id}
						onclick={() => (open = { what: ending(o), offer: o })}>{t(o.state === 'approved' ? 'manage.revoke' : 'join.reject')}</button
					>
				</div>
			{/if}
			{#if open?.offer.id === o.id}
				{#key open}
					<!-- svelte-ignore state_referenced_locally: the step keeps what the person saw. -->
					{const { what, offer: seen } = open}
					<Action
						title={t(`offer.${what}Of`, values(seen))}
						text={t(what === 'reject' ? 'offer.rejectText' : `${kind}.${what}Text`)}
						label={t(`offer.${what}Yes`)}
						run={(csrf) => run(csrf, what, seen)}
						ondone={() => {
							open = undefined;
							outcome.say(`offer.${what}Done`, values(seen));
							void list.load();
						}}
						oncancel={() => (open = undefined)}
						onstale={list.load}
						explain={{ conflict: 'offer.conflict' }}
					/>
				{/key}
			{/if}
		{/snippet}
	</Rows>
</section>
