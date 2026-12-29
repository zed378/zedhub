<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import Own from './Own.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { nameOf, networkNames } from '#lib/names.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const user = $derived(session.user);
	const networks = new Loaded(async () => (session.user?.roles.length ? networkNames() : new Map()));
</script>

<Title text={t('account.title')} />

{#if user}
	<h1>{t('account.title')}</h1>
	{#if user.roles.length > 0}
		<p>{t('account.deviceText')} <a href="/device">{t('nav.device')}</a></p>
	{/if}
	<div class="columns">
		<dl class="facts">
			<dt>{t('account.username')}</dt>
			<dd>{user.username}</dd>
			{#if user.displayName}
				<dt>{t('account.name')}</dt>
				<dd>{user.displayName}</dd>
			{/if}
			<dt>{t('account.factor')}</dt>
			<dd>{user.totpEnabled ? t('account.factorOn') : t('account.factorOff')}</dd>
			{#if user.totpEnabled}
				<dt>{t('account.codes')}</dt>
				<dd>{user.remainingRecoveryCodes}</dd>
			{/if}
			<dt>{t('account.id')}</dt>
			<dd class="code-text">{user.userId}</dd>
		</dl>

		<section aria-labelledby="roles">
			<h2 id="roles">{t('account.roles')}</h2>
			{#if user.roles.length === 0}
				<p>{t('account.noRoles')}</p>
			{:else}
				<ul>
					{#each user.roles as role (`${role.role} ${role.networkId ?? ''}`)}
						<li>
							<strong>{i18n.role(role.role)}</strong>
							<span class="quiet"
								>{role.networkId === undefined
									? t('account.everywhere')
									: t('account.network', { id: nameOf(networks.value, role.networkId) })}</span
							>
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	</div>
	<Own {user} />
{/if}

<style>
	ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}

	li {
		display: grid;
		padding: 0.6rem 0;
		border-top: 1px solid var(--line);
	}

	@media (min-width: 56rem) {
		.columns {
			display: grid;
			grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
			gap: 3rem;
			margin-top: 1.5rem;
		}

		.columns section {
			margin-top: 0;
		}
	}
</style>
