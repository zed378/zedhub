<script lang="ts">
	import { api } from '#lib/api.ts';
	import type { Proof } from '#lib/api.ts';
	import Action from '#lib/components/Action.svelte';
	import Choice from '#lib/components/Choice.svelte';
	import Field from '#lib/components/Field.svelte';
	import ProofFields from '#lib/components/ProofFields.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Secret from '#lib/components/Secret.svelte';
	import Several from '#lib/components/Several.svelte';
	import Title from '#lib/components/Title.svelte';
	import { day, firstOf, isName, proofMissing, seconds } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Token } from '#lib/manage.ts';
	import { nameOf, networkNames, optionsOf } from '#lib/names.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { scopesOf } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const list = new Pages((cursor) => manage.tokens(cursor));
	const networks = new Loaded(networkNames);
	const maxDays = 365;

	type Open = { what: 'add' } | { what: 'secret'; secret: string } | { what: 'revoke'; token: Token };
	let open = $state.raw<Open | undefined>();
	let name = $state('');
	let network = $state('');
	let days = $state('90');
	let scopes = $state<string[]>([]);
	let proof = $state<Proof>({ password: '', code: '' });
	let missing = $state.raw<Missing>({});

	const offered = $derived(scopesOf(session.user, network || undefined));

	function add() {
		name = network = '';
		days = '90';
		scopes = [];
		proof = { password: '', code: '' };
		missing = {};
		open = { what: 'add' };
	}

	function check() {
		const s = seconds(days, day);
		missing = {
			...(isName(name.trim()) ? {} : { 'token-name': 'network.needName' as const }),
			...(s === undefined || s > maxDays * day || s < 3600 ? { 'token-days': 'token.needDays' as const } : {}),
			...(scopes.some((x) => offered.includes(x)) ? {} : { 'token-scopes': 'token.needScope' as const }),
			...proofMissing(proof, session.user)
		};
		return firstOf(missing);
	}

	function create(csrf: string) {
		return manage.createToken(csrf, {
			name: name.trim(),
			// A scope that the chosen network does not have is no longer on the page.
			scopes: scopes.filter((s) => offered.includes(s)),
			networkId: network || null,
			expiresInSeconds: seconds(days, day) ?? 0,
			password: proof.password,
			...api.factor(proof.code)
		});
	}

	function stateOf(k: Token): Key {
		if (k.revokedAt) return 'key.revoked';
		return k.expiresAt.getTime() <= Date.now() ? 'key.ended' : 'key.usable';
	}
</script>

<Title text={t('token.list')} />
<h1>{t('token.list')}</h1>
<p>{t('token.text')}</p>

{#if open?.what !== 'secret'}
	<button type="button" aria-expanded={open?.what === 'add'} onclick={add}>{t('token.add')}</button>
{/if}
{#if open?.what === 'add'}
	<Action
		title={t('token.add')}
		label={t('token.create')}
		run={create}
		once
		{check}
		ondone={(out) => {
			proof = { password: '', code: '' };
			open = { what: 'secret', secret: out.secret };
			void list.load();
		}}
		oncancel={() => (open = undefined)}
		onstale={list.load}
		onfail={() => (proof = { password: '', code: '' })}
		explain={{ 'invalid-credentials': 'proof.wrong', 'no-reply': 'token.unclear' }}
	>
		<Field
			id="token-name"
			label={t('manage.name')}
			hint={t('token.nameHint')}
			bind:value={name}
			autocomplete="off"
			spellcheck={false}
			required
			error={missing['token-name'] && t(missing['token-name'])}
		/>
		<Field
			id="token-days"
			label={t('token.days')}
			hint={t('token.daysHint')}
			bind:value={days}
			inputmode="decimal"
			autocomplete="off"
			required
			error={missing['token-days'] && t(missing['token-days'])}
		/>
		<Choice
			id="token-network"
			label={t('account.scope')}
			bind:value={network}
			options={[{ value: '', text: t('token.everyNetwork') }, ...optionsOf(networks.value ?? new Map())]}
		/>
		<Several
			id="token-scopes"
			label={t('token.scopes')}
			hint={t('token.scopesHint')}
			options={offered.map((s) => ({ value: s, text: s }))}
			bind:value={scopes}
			mono
			error={missing['token-scopes'] && t(missing['token-scopes'])}
		/>
		<ProofFields bind:proof {missing} />
	</Action>
{:else if open?.what === 'secret'}
	<Secret
		title={t('token.secretTitle')}
		text={t('token.secretText')}
		label={t('token.secret')}
		value={open.secret}
		ondone={() => {
			open = undefined;
			outcome.say('token.created');
		}}
	/>
{/if}

<section aria-label={t('token.list')}>
	<Rows from={list} label={t('token.list')} empty={t('token.none')} key={(k) => k.tokenId}>
		{#snippet row(k)}
			<h2 class="row">{k.name}</h2>
			<dl class="pairs">
				<div><dt>{t('node.state')}</dt><dd>{t(stateOf(k))}</dd></div>
				<div><dt>{t('key.ends')}</dt><dd>{i18n.time(k.expiresAt)}</dd></div>
				<div><dt>{t('token.used')}</dt><dd>{k.lastUsedAt ? i18n.time(k.lastUsedAt) : t('token.never')}</dd></div>
				<div>
					<dt>{t('account.scope')}</dt>
					<dd>{k.networkId === null ? t('token.everyNetwork') : nameOf(networks.value, k.networkId)}</dd>
				</div>
				{#if k.userId !== session.user?.userId}
					<div><dt>{t('account.id')}</dt><dd><a class="code-text" href="/users/{k.userId}">{k.userId}</a></dd></div>
				{/if}
				<div><dt>{t('token.scopes')}</dt><dd class="code-text">{k.scopes.join(', ')}</dd></div>
			</dl>
			{#if stateOf(k) === 'key.usable'}
				<div class="actions">
					<button
						type="button"
						aria-label={t('token.revokeOf', { name: k.name })}
						aria-expanded={open?.what === 'revoke' && open.token.tokenId === k.tokenId}
						onclick={() => (open = { what: 'revoke', token: k })}>{t('manage.revoke')}</button
					>
				</div>
			{/if}
			{#if open?.what === 'revoke' && open.token.tokenId === k.tokenId}
				<Action
					title={t('token.revokeOf', { name: k.name })}
					text={t('token.revokeText')}
					label={t('token.revokeYes')}
					run={(csrf) => manage.revokeToken(csrf, k.tokenId)}
					ondone={() => {
						open = undefined;
						outcome.say('token.revokeDone', { name: k.name });
						void list.load();
					}}
					oncancel={() => (open = undefined)}
					onstale={list.load}
				/>
			{/if}
		{/snippet}
	</Rows>
</section>
