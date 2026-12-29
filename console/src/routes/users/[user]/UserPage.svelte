<script lang="ts">
	import { goto } from '$app/navigation';
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Secret from '#lib/components/Secret.svelte';
	import Title from '#lib/components/Title.svelte';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { all, fullPage, manage } from '#lib/manage.ts';
	import type { Account, Binding, Versioned } from '#lib/manage.ts';
	import { nameOf, networkNames } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { makePassword } from '#lib/password.ts';
	import { ReplayKey } from '#lib/replay.ts';
	import { can, grantable, isOwner } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';
	import RoleFields from '../RoleFields.svelte';

	type What = 'rename' | 'disable' | 'enable' | 'reset' | 'delete';

	let { user: userId }: { user: string } = $props();
	const { t } = i18n;

	const user = new Loaded(() => manage.user(userId));
	const networks = new Loaded(networkNames);
	const bindings = new Loaded(async () => {
		const { items, complete } = await all((cursor) => manage.bindings(cursor, fullPage));
		return { items: items.filter((b) => b.userId === userId), complete };
	});

	const self = $derived(userId === session.user?.userId);
	const owner = $derived(isOwner(session.user));
	/** The networks where the person may give a role. */
	const open = $derived<Names>(new Map([...(networks.value ?? [])].filter(([id]) => grantable(session.user, id).length > 0)));

	let act = $state.raw<{ what: What; from: Versioned<Account> } | undefined>();
	let granting = $state(false);
	let revoking = $state.raw<Binding | undefined>();
	let displayName = $state('');
	let password = '';
	let shown = $state('');
	let role = $state('member');
	let network = $state('');
	let missing = $state<Key | undefined>();
	let replay = new ReplayKey();

	const roles = $derived(owner ? ['owner', 'network-admin', 'network-auditor', 'member'] : ['network-auditor', 'member']);
	const mayRevoke = (b: Binding) => owner || (b.networkId !== null && grantable(session.user, b.networkId).includes(b.role));
	const scope = (b: Binding) => (b.networkId === null ? t('account.everywhere') : nameOf(networks.value, b.networkId));

	function choices(u: Account): What[] {
		if (!owner) return [];
		const list: [What, boolean][] = [
			['rename', true],
			['disable', u.state === 'active'],
			['enable', u.state === 'disabled'],
			['reset', !self],
			['delete', true]
		];
		return list.filter(([, show]) => show).map(([what]) => what);
	}

	function start(what: What, from: Versioned<Account>) {
		granting = false;
		revoking = undefined;
		displayName = from.value.displayName;
		act = { what, from };
	}

	function run(csrf: string, what: What, etag: string): Promise<unknown> {
		switch (what) {
			case 'rename':
				return manage.updateUser(csrf, userId, etag, { displayName: displayName.trim() });
			case 'disable':
				return manage.updateUser(csrf, userId, etag, { state: 'disabled' });
			case 'enable':
				return manage.updateUser(csrf, userId, etag, { state: 'active' });
			case 'reset':
				password = makePassword();
				return manage.updateUser(csrf, userId, etag, { password });
			case 'delete':
				return manage.deleteUser(csrf, userId, etag);
		}
	}

	function done(what: What, name: string) {
		act = undefined;
		if (what === 'delete') {
			outcome.sayNext('user.deleteDone', { name });
			void goto('/users');
			return;
		}
		void user.load();
		if (what === 'reset') {
			shown = password;
			password = '';
		} else outcome.say(`user.${what}Done`, { name });
	}

	function grant() {
		act = revoking = undefined;
		role = 'member';
		network = '';
		missing = undefined;
		replay = new ReplayKey();
		granting = true;
	}

	function checkGrant() {
		missing = role !== 'owner' && network === '' ? 'user.needNetwork' : undefined;
		return missing && 'role-network';
	}
</script>

<p class="crumbs"><a href="/users">{t('user.list')}</a></p>
<Loads from={user}>
	{#snippet children(current)}
		{const u = $derived(current.value)}
		<Title text={u.username} />
		<h1>{u.username}</h1>
		<dl class="facts">
			{#if u.displayName}
				<dt>{t('account.name')}</dt>
				<dd>{u.displayName}</dd>
			{/if}
			<dt>{t('node.state')}</dt>
			<dd>{t(u.state === 'active' ? 'user.active' : 'user.disabled')}</dd>
			{#if u.totpEnrolled !== null}
				<dt>{t('account.factor')}</dt>
				<dd>{t(u.totpEnrolled ? 'account.factorOn' : 'account.factorOff')}</dd>
			{/if}
			{#if u.totpEnrolled && u.remainingRecoveryCodes !== null}
				<dt>{t('account.codes')}</dt>
				<dd>{u.remainingRecoveryCodes}</dd>
			{/if}
			{#if u.createdAt}
				<dt>{t('manage.created')}</dt>
				<dd>{i18n.time(u.createdAt)}</dd>
			{/if}
			<dt>{t('account.id')}</dt>
			<dd class="code-text">{u.userId}</dd>
		</dl>
		{#if shown}
			<Secret
				title={t('user.secretTitle', { name: u.username })}
				text={t('user.resetSecretText')}
				label={t('user.password')}
				value={shown}
				ondone={() => {
					shown = '';
					outcome.say('user.resetDone', { name: u.username });
				}}
			/>
		{:else}
			<div class="actions">
				{#each choices(u) as what (what)}
					<button type="button" aria-expanded={act?.what === what} onclick={() => start(what, current)}>{t(`user.${what}`)}</button>
				{/each}
			</div>
		{/if}
		{#if act}
			{#key act}
				<!-- svelte-ignore state_referenced_locally: the step keeps what the person saw. -->
				{const { what, from } = act}
				<Action
					title={t(`user.${what}Title`, { name: from.value.username })}
					text={t(self && (what === 'disable' || what === 'delete') ? 'user.selfText' : `user.${what}Text`)}
					label={t(`user.${what}Yes`)}
					run={(csrf) => run(csrf, what, from.etag)}
					ondone={() => done(what, from.value.username)}
					once={what === 'reset'}
					oncancel={() => (act = undefined)}
					onstale={user.load}
				>
					{#if what === 'rename'}
						<Field id="user-display" label={t('user.displayName')} bind:value={displayName} autocomplete="off" maxlength={128} />
					{/if}
				</Action>
			{/key}
		{/if}
	{/snippet}
</Loads>

<section aria-labelledby="roles">
	<h2 id="roles">{t('account.roles')}</h2>
	<Loads from={bindings}>
		{#snippet children({ items, complete })}
			{#if !complete}<p class="notice">{t('manage.incomplete')}</p>{/if}
			{#if items.length === 0}
				<p>{t('user.noRoles')}</p>
			{:else}
				<ul class="rows" aria-label={t('account.roles')}>
					{#each items as b (b.bindingId)}
						<li>
							<h3 class="row">{i18n.role(b.role)}</h3>
							<dl class="pairs">
								<div><dt>{t('account.scope')}</dt><dd>{scope(b)}</dd></div>
								<div><dt>{t('user.roleSince')}</dt><dd>{i18n.time(b.createdAt)}</dd></div>
							</dl>
							{#if mayRevoke(b)}
								<div class="actions">
									<button
										type="button"
										aria-label={t('user.revokeOf', { role: i18n.role(b.role), scope: scope(b) })}
										aria-expanded={revoking?.bindingId === b.bindingId}
										onclick={() => {
											act = undefined;
											granting = false;
											revoking = b;
										}}>{t('manage.revoke')}</button
									>
								</div>
							{/if}
							{#if revoking?.bindingId === b.bindingId}
								{const seen = $derived(revoking)}
								<Action
									title={t('user.revokeOf', { role: i18n.role(seen.role), scope: scope(seen) })}
									text={t(self ? 'user.revokeSelfText' : 'user.revokeText')}
									label={t('user.revokeYes')}
									run={(csrf) => manage.revokeRole(csrf, seen.bindingId, seen.etag)}
									ondone={() => {
										revoking = undefined;
										outcome.say('user.revokeDone');
										void bindings.load();
										if (self) void session.check();
									}}
									oncancel={() => (revoking = undefined)}
									onstale={bindings.load}
								/>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		{/snippet}
	</Loads>
	{#if owner || open.size > 0}
		<button type="button" aria-expanded={granting} onclick={grant}>{t('user.grant')}</button>
	{/if}
	{#if granting}
		<Action
			title={t('user.grant')}
			text={t('user.grantText')}
			label={t('user.grantYes')}
			run={(csrf) => {
				const g = { role, networkId: role === 'owner' ? null : network };
				return manage.grantRole(csrf, replay.for(g), userId, g);
			}}
			check={checkGrant}
			ondone={() => {
				granting = false;
				outcome.say('user.grantDone');
				void bindings.load();
				if (self) void session.check();
			}}
			oncancel={() => (granting = false)}
			onstale={bindings.load}
			explain={{ conflict: 'user.grantConflict' }}
		>
			<RoleFields bind:role bind:network {roles} networks={open} {missing} />
		</Action>
	{/if}
</section>
