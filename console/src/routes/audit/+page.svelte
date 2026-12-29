<script lang="ts">
	import Choice from '#lib/components/Choice.svelte';
	import Field from '#lib/components/Field.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Title from '#lib/components/Title.svelte';
	import { auditActions } from '#lib/auditactions.ts';
	import { exportAudit } from '#lib/auditexport.ts';
	import { ApiError } from '#lib/http.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { AuditFilter } from '#lib/manage.ts';
	import { nameOf, networkNames, optionsOf, userNames } from '#lib/names.ts';
	import { isOwner } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const networks = new Loaded(networkNames);
	const people = new Loaded(() => userNames());

	let network = $state('');
	let action = $state('');
	let from = $state('');
	let to = $state('');
	let order = $state('desc');
	// The list and the export use what was asked for last, not what is typed now.
	let filter = $state.raw<AuditFilter>({});
	const list = new Pages((cursor) => manage.auditEvents(filter, cursor));

	let wrong = $state(false);
	let busy = $state(false);
	let problem = $state('');
	let part = $state(0);
	let rest = $state<string | undefined>();

	/** The controller takes whole seconds in UTC. */
	const instant = (local: string) =>
		local === '' ? undefined : new Date(local).toISOString().replace(/\.\d+Z$/, 'Z');

	function show(e: SubmitEvent) {
		e.preventDefault();
		wrong = from !== '' && to !== '' && new Date(from) >= new Date(to);
		if (wrong) return document.getElementById('audit-to')?.focus();
		filter = {
			networkId: network === 'global' ? undefined : network,
			scope: network === 'global' ? 'global' : undefined,
			action,
			from: instant(from),
			to: instant(to),
			order
		};
		rest = undefined;
		part = 0;
		problem = '';
		void list.load();
	}

	async function save() {
		if (busy) return;
		busy = true;
		problem = '';
		try {
			const out = await session.run(() => exportAudit(filter, rest));
			if (!out) return;
			part++;
			const link = document.createElement('a');
			link.href = URL.createObjectURL(out.file);
			link.download = `zedhub-audit-events${part > 1 || out.next ? `-${part}` : ''}.ndjson`;
			link.click();
			setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
			rest = out.next;
		} catch (err) {
			const failure = err instanceof ApiError ? err : new ApiError('unexpected');
			problem = failure.failure === 'no-reply' ? t('audit.exportBroken') : i18n.error(failure);
		} finally {
			busy = false;
		}
	}

	function who(actor: string): string {
		return actor.startsWith('user:') ? nameOf(people.value, actor.slice(5)) : actor;
	}

	const plain = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v));
</script>

<Title text={t('audit.title')} />
<h1>{t('audit.title')}</h1>
<p>{t('audit.text')}</p>

<form method="post" onsubmit={show} novalidate>
	<div class="filters">
		<Choice
			id="audit-network"
			label={t('review.network')}
			bind:value={network}
			options={[
				{ value: '', text: t('manage.any') },
				...(isOwner(session.user) ? [{ value: 'global', text: t('account.everywhere') }] : []),
				...optionsOf(networks.value ?? new Map())
			]}
		/>
		<Choice
			id="audit-action"
			label={t('audit.action')}
			bind:value={action}
			options={[{ value: '', text: t('manage.any') }, ...auditActions.map((a) => ({ value: a, text: a }))]}
		/>
		<Field id="audit-from" label={t('audit.from')} type="datetime-local" bind:value={from} />
		<Field
			id="audit-to"
			label={t('audit.to')}
			type="datetime-local"
			bind:value={to}
			error={wrong ? t('audit.needOrder') : undefined}
		/>
		<Choice
			id="audit-order"
			label={t('audit.order')}
			bind:value={order}
			options={[
				{ value: 'desc', text: t('audit.newest') },
				{ value: 'asc', text: t('audit.oldest') }
			]}
		/>
	</div>
	<div class="actions">
		<button type="submit">{t('audit.show')}</button>
		<button type="button" onclick={save} aria-disabled={busy}
			>{busy ? t('audit.exporting') : t(rest ? 'audit.exportNext' : 'audit.export')}</button
		>
	</div>
	<p class="hint">{t('audit.exportHint')}</p>
	<div role="alert">
		{#if problem}<p class="notice problem">{problem}</p>{/if}
	</div>
	<p role="status">
		{#if part > 0 && !busy && !problem}{t(rest ? 'audit.exportedPart' : 'audit.exported', { part: String(part) })}{/if}
	</p>
</form>

<section aria-label={t('audit.title')}>
	<Rows from={list} label={t('audit.title')} empty={t('audit.none')} key={(e) => e.eventId}>
		{#snippet row(e)}
			<h2 class="row code-text">{e.action}</h2>
			<dl class="pairs">
				<div><dt>{t('audit.at')}</dt><dd>{i18n.time(e.occurredAt)}</dd></div>
				<div><dt>{t('audit.actor')}</dt><dd>{who(e.actor)}</dd></div>
				<div>
					<dt>{t('review.network')}</dt>
					<dd>{e.networkId === null ? t('account.everywhere') : nameOf(networks.value, e.networkId)}</dd>
				</div>
				{#if e.outcome !== 'success'}<div><dt>{t('audit.outcome')}</dt><dd>{e.outcome}</dd></div>{/if}
				{#if e.targetId}
					<div><dt>{t('audit.target')}</dt><dd class="code-text">{e.targetType} {e.targetId}</dd></div>
				{/if}
				{#each Object.entries(e.metadata) as [key, value] (key)}
					<div><dt class="code-text">{key}</dt><dd class="code-text">{plain(value)}</dd></div>
				{/each}
			</dl>
		{/snippet}
	</Rows>
</section>
