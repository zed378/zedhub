<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Secret from '#lib/components/Secret.svelte';
	import Several from '#lib/components/Several.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import Title from '#lib/components/Title.svelte';
	import { hour, seconds } from '#lib/forms.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { AuthKey } from '#lib/manage.ts';
	import { nameOf, optionsOf, tagNames } from '#lib/names.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { ReplayKey } from '#lib/replay.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const list = new Pages((cursor) => manage.authKeys(net, cursor));
	const tags = new Loaded(() => tagNames(net));
	const maxHours = 24;

	type Open = { what: 'add' } | { what: 'secret'; secret: string } | { what: 'revoke'; key: AuthKey };
	let open = $state.raw<Open | undefined>();
	let hours = $state('1');
	let reusable = $state(false);
	let tagIds = $state<string[]>([]);
	let wrong = $state<Key | undefined>();
	let replay = new ReplayKey();

	function add() {
		hours = '1';
		reusable = false;
		tagIds = [];
		wrong = undefined;
		replay = new ReplayKey();
		open = { what: 'add' };
	}

	function check() {
		const s = seconds(hours, hour);
		wrong = s === undefined || s > maxHours * hour ? 'key.needHours' : undefined;
		return wrong && 'key-hours';
	}

	function create(csrf: string) {
		const body = { expiresInSeconds: seconds(hours, hour) ?? 0, reusable, tagIds: [...tagIds] };
		return manage.createAuthKey(csrf, replay.for(body), net, body);
	}

	function created(secret: string | null) {
		void list.load();
		if (secret === null) {
			open = undefined;
			outcome.say('key.lost');
		} else open = { what: 'secret', secret };
	}

	function stateOf(k: AuthKey): Key {
		if (k.revokedAt) return 'key.revoked';
		if (k.consumedAt) return 'key.used';
		return k.expiresAt.getTime() <= Date.now() ? 'key.ended' : 'key.usable';
	}
</script>

<Title text={t('key.list')} />
<h1>{t('key.list')}</h1>
<p>{t('key.text')}</p>

{#if can(session.user, 'preauthkey:create', net) && open?.what !== 'secret'}
	<button type="button" aria-expanded={open?.what === 'add'} onclick={add}>{t('key.add')}</button>
{/if}
{#if open?.what === 'add'}
	<Action
		title={t('key.add')}
		label={t('key.create')}
		run={create}
		{check}
		ondone={(out) => created(out.secret)}
		once
		oncancel={() => (open = undefined)}
		onstale={list.load}
	>
		<Field
			id="key-hours"
			label={t('key.hours')}
			hint={t('key.hoursHint')}
			bind:value={hours}
			inputmode="decimal"
			autocomplete="off"
			required
			error={wrong && t(wrong)}
		/>
		<Tick id="key-reusable" label={t('key.reusableTick')} bind:checked={reusable} />
		{#if tags.value && tags.value.size > 0 && can(session.user, 'node:tag', net)}
			<Several id="key-tags" label={t('tag.list')} hint={t('key.tagsHint')} options={optionsOf(tags.value)} bind:value={tagIds} />
		{/if}
	</Action>
{:else if open?.what === 'secret'}
	<Secret
		title={t('key.secretTitle')}
		text={t('key.secretText')}
		label={t('key.secret')}
		value={open.secret}
		ondone={() => {
			open = undefined;
			outcome.say('key.created');
		}}
	/>
{/if}

<section aria-label={t('key.list')}>
	<Rows from={list} label={t('key.list')} empty={t('key.none')} key={(k) => k.credentialId}>
		{#snippet row(k)}
			<h2 class="row">{t('key.madeAt', { time: i18n.time(k.createdAt) })}</h2>
			<dl class="pairs">
				<div><dt>{t('node.state')}</dt><dd>{t(stateOf(k))}</dd></div>
				<div><dt>{t('key.ends')}</dt><dd>{i18n.time(k.expiresAt)}</dd></div>
				<div><dt>{t('key.uses')}</dt><dd>{t(k.reusable ? 'key.many' : 'key.once', { count: String(k.useCount) })}</dd></div>
				{#if k.tagIds.length > 0}
					<div>
						<dt>{t('tag.list')}</dt>
						<dd class="code-text">{k.tagIds.map((id) => nameOf(tags.value, id)).join(', ')}</dd>
					</div>
				{/if}
				<div><dt>ID</dt><dd class="code-text">{k.credentialId}</dd></div>
			</dl>
			{#if stateOf(k) === 'key.usable' && can(session.user, 'preauthkey:revoke', net)}
				<div class="actions">
					<button
						type="button"
						aria-label={t('key.revokeOf', { time: i18n.time(k.createdAt) })}
						aria-expanded={open?.what === 'revoke' && open.key.credentialId === k.credentialId}
						onclick={() => (open = { what: 'revoke', key: k })}>{t('manage.revoke')}</button
					>
				</div>
			{/if}
			{#if open?.what === 'revoke' && open.key.credentialId === k.credentialId}
				<Action
					title={t('key.revokeOf', { time: i18n.time(k.createdAt) })}
					text={t('key.revokeText')}
					label={t('key.revokeYes')}
					run={(csrf) => manage.revokeAuthKey(csrf, net, k.credentialId)}
					ondone={() => {
						open = undefined;
						outcome.say('key.revokeDone');
						void list.load();
					}}
					oncancel={() => (open = undefined)}
					onstale={list.load}
				/>
			{/if}
		{/snippet}
	</Rows>
</section>
