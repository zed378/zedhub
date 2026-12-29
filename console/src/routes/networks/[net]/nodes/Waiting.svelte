<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Fingerprint from '#lib/components/Fingerprint.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Several from '#lib/components/Several.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { JoinRequest } from '#lib/manage.ts';
	import { nameOf, optionsOf, userNames } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	type Props = { net: string; tags: Names | undefined; onchange: () => void };

	let { net, tags, onchange }: Props = $props();
	const { t } = i18n;

	// svelte-ignore state_referenced_locally
	const list = new Pages((cursor) => manage.joinRequests(net, cursor));
	// svelte-ignore state_referenced_locally
	const people = new Loaded(() => userNames(net));
	const mayDecide = $derived(can(session.user, 'node:approve', net));
	const label = (r: JoinRequest) => r.suggestedName || t('review.noName');

	let open = $state.raw<{ what: 'approve' | 'reject'; request: JoinRequest } | undefined>();
	let tagIds = $state<string[]>([]);

	function start(what: 'approve' | 'reject', request: JoinRequest) {
		tagIds = [];
		open = { what, request };
	}

	function done(key: 'join.approved' | 'join.rejected', name: string) {
		open = undefined;
		outcome.say(key, { name });
		void list.load();
		onchange();
	}
</script>

<section aria-labelledby="waiting">
	<h2 id="waiting">{t('join.title')}</h2>
	<Rows from={list} label={t('join.title')} empty={t('join.none')} key={(r) => r.requestId}>
		{#snippet row(r)}
			<h3 class="row">{label(r)}</h3>
			<dl class="pairs">
				<div><dt>{t('review.purpose')}</dt><dd>{t(r.purpose === 'enroll' ? 'review.enroll' : 'review.reauth')}</dd></div>
				<div>
					<dt>{t('join.askedBy')}</dt>
					<dd>{r.confirmedByUserId ? nameOf(people.value, r.confirmedByUserId) : t('join.byKey')}</dd>
				</div>
				<div><dt>{t('review.created')}</dt><dd>{i18n.time(r.createdAt)}</dd></div>
				<div><dt>{t('done.waitUntil')}</dt><dd>{i18n.time(r.expiresAt)}</dd></div>
				<div><dt>{t('review.fingerprint')}</dt><dd class="code-text">{r.machineFingerprint}</dd></div>
			</dl>
			{#if mayDecide}
				<div class="actions">
					<button
						type="button"
						aria-label={t('join.approveOf', { name: label(r) })}
						aria-expanded={open?.what === 'approve' && open.request.requestId === r.requestId}
						onclick={() => start('approve', r)}>{t('join.approve')}</button
					>
					<button
						type="button"
						aria-label={t('join.rejectOf', { name: label(r) })}
						aria-expanded={open?.what === 'reject' && open.request.requestId === r.requestId}
						onclick={() => start('reject', r)}>{t('join.reject')}</button
					>
				</div>
			{/if}
			{#if open?.request.requestId === r.requestId}
				{const seen = $derived(open.request)}
				{#if open.what === 'approve'}
					<Action
						title={t('join.approveOf', { name: label(seen) })}
						text={t(seen.purpose === 'enroll' ? 'join.approveText' : 'join.approveAgainText')}
						label={t('join.approveYes')}
						run={(csrf) => manage.approveJoin(csrf, net, seen.requestId, tagIds)}
						ondone={() => done('join.approved', label(seen))}
						oncancel={() => (open = undefined)}
						onstale={list.load}
					>
						<Fingerprint value={seen.machineFingerprint} label={t('review.fingerprint')} />
						{#if seen.purpose === 'enroll' && tags && tags.size > 0}
							<Several id="join-tags" label={t('tag.list')} hint={t('join.tagsHint')} options={optionsOf(tags)} bind:value={tagIds} />
						{/if}
					</Action>
				{:else}
					<Action
						title={t('join.rejectOf', { name: label(seen) })}
						text={t('join.rejectText')}
						label={t('join.rejectYes')}
						run={(csrf) => manage.rejectJoin(csrf, net, seen.requestId)}
						ondone={() => done('join.rejected', label(seen))}
						oncancel={() => (open = undefined)}
						onstale={list.load}
					/>
				{/if}
			{/if}
		{/snippet}
	</Rows>
</section>
