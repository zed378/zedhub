<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Choice from '#lib/components/Choice.svelte';
	import Field from '#lib/components/Field.svelte';
	import Rows from '#lib/components/Rows.svelte';
	import Secret from '#lib/components/Secret.svelte';
	import Title from '#lib/components/Title.svelte';
	import { firstOf, isUsername } from '#lib/forms.ts';
	import type { Missing } from '#lib/forms.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded, Pages } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import { networkNames, optionsOf } from '#lib/names.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { makePassword } from '#lib/password.ts';
	import { can, isOwner } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';
	import RoleFields from './RoleFields.svelte';

	const { t } = i18n;
	const networks = new Loaded(networkNames);

	let networkId = $state('');
	const list = new Pages((cursor) => manage.users(networkId, cursor));

	let open = $state<'add' | 'secret' | undefined>();
	let username = $state('');
	let displayName = $state('');
	let role = $state('');
	let roleNetwork = $state('');
	let password = '';
	let missing = $state.raw<Missing>({});
	let shown = $state('');

	function add() {
		username = displayName = role = roleNetwork = '';
		missing = {};
		open = 'add';
	}

	function check() {
		missing = {
			...(isUsername(username.trim().toLowerCase()) ? {} : { 'user-name': 'user.needName' as const }),
			...(role !== '' && role !== 'owner' && roleNetwork === '' ? { 'role-network': 'user.needNetwork' as const } : {})
		};
		return firstOf(missing);
	}

	function create(csrf: string) {
		password = makePassword();
		const grants = role === '' ? [] : [{ role, networkId: role === 'owner' ? null : roleNetwork }];
		return manage.createUser(csrf, { username: username.trim().toLowerCase(), displayName: displayName.trim(), password, grants });
	}
</script>

<Title text={t('user.list')} />
<h1>{t('user.list')}</h1>

{#if can(session.user, 'user:manage') && open !== 'secret'}
	<button type="button" aria-expanded={open === 'add'} onclick={add}>{t('user.add')}</button>
{/if}
{#if open === 'add'}
	<Action
		title={t('user.add')}
		text={t('user.addText')}
		label={t('user.create')}
		run={create}
		once
		{check}
		ondone={(user) => {
			username = user.username;
			shown = password;
			password = '';
			open = 'secret';
			void list.load();
		}}
		oncancel={() => (open = undefined)}
		onstale={list.load}
		explain={{ conflict: 'user.taken', 'no-reply': 'user.unclear' }}
	>
		<Field
			id="user-name"
			label={t('login.username')}
			hint={t('user.nameHint')}
			bind:value={username}
			autocomplete="off"
			autocapitalize="none"
			spellcheck={false}
			required
			error={missing['user-name'] && t(missing['user-name'])}
		/>
		<Field id="user-display" label={t('user.displayName')} bind:value={displayName} autocomplete="off" maxlength={128} />
		<RoleFields
			bind:role
			bind:network={roleNetwork}
			roles={['owner', 'network-admin', 'network-auditor', 'member']}
			networks={networks.value}
			optional
			missing={missing['role-network']}
		/>
	</Action>
{:else if open === 'secret'}
	<Secret
		title={t('user.secretTitle', { name: username })}
		text={t('user.secretText')}
		label={t('user.password')}
		value={shown}
		ondone={() => {
			open = undefined;
			shown = '';
			outcome.say('user.created', { name: username });
		}}
	/>
{/if}

<section aria-label={t('user.list')}>
	{#if networks.value && networks.value.size > 1}
		<div class="filters">
			<Choice
				id="user-network"
				label={t('review.network')}
				bind:value={networkId}
				options={[{ value: '', text: t('manage.any') }, ...optionsOf(networks.value)]}
				onchange={list.load}
			/>
		</div>
	{/if}
	<Rows
		from={list}
		label={t('user.list')}
		empty={networkId ? t('manage.noMatch') : t('user.none')}
		key={(u) => u.userId}
	>
		{#snippet row(u)}
			<h2 class="row"><a href="/users/{u.userId}">{u.username}</a></h2>
			<dl class="pairs">
				{#if u.displayName}<div><dt>{t('account.name')}</dt><dd>{u.displayName}</dd></div>{/if}
				<div><dt>{t('node.state')}</dt><dd>{t(u.state === 'active' ? 'user.active' : 'user.disabled')}</dd></div>
				{#if isOwner(session.user) && u.totpEnrolled !== null}
					<div><dt>{t('account.factor')}</dt><dd>{t(u.totpEnrolled ? 'account.factorOn' : 'account.factorOff')}</dd></div>
				{/if}
			</dl>
		{/snippet}
	</Rows>
</section>
