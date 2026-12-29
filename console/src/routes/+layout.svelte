<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import '../app.css';
	import { afterNavigate, goto, onNavigate } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount, tick } from 'svelte';
	import type { Snippet } from 'svelte';
	import { ApiError } from '#lib/api.ts';
	import { takeFocus } from '#lib/components/heading.ts';
	import { i18n, matchLocale } from '#lib/i18n/index.svelte.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { can, canSomewhere } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	let { children }: { children: Snippet } = $props();

	const { t } = i18n;
	i18n.locale = matchLocale(navigator.languages);

	// Only these pages can follow a sign-in, so an address cannot send a person
	// to another site.
	const pages = /^\/((device|networks|users|tokens|audit|relays|system)(\/[0-9a-z-]+)*)?$/;
	let next = '/';
	let signingOut = $state(false);
	let signOutFailed = $state(false);
	let menu = $state(false);

	const path = $derived(page.url.pathname);
	const atLogin = $derived(path === '/login');
	const known = $derived(page.status === 200);

	const areas = $derived.by(() => {
		const { user } = session;
		const any = (user?.roles.length ?? 0) > 0;
		const list: [string, Key, boolean][] = [
			['/networks', 'nav.networks', any],
			['/users', 'nav.users', canSomewhere(user, 'user:read')],
			['/audit', 'nav.audit', canSomewhere(user, 'audit:read')],
			['/relays', 'nav.relays', can(user, 'relay:read')],
			['/system', 'nav.system', can(user, 'system:read')],
			['/tokens', 'nav.tokens', can(user, 'token:manage')],
			['/device', 'nav.device', true],
			['/', 'nav.account', true]
		];
		return list.filter(([, , show]) => show);
	});
	const here = (area: string) => path === area || (area !== '/' && path.startsWith(`${area}/`));

	onMount(() => {
		const stop = session.start();
		void session.check();
		return stop;
	});

	onNavigate(() => {
		session.refused = null;
		signOutFailed = false;
		menu = false;
		outcome.clear();
	});

	// The result shows at the top, so the focus goes there too. A new page takes
	// the focus to its own heading first.
	const showResult = (node: HTMLElement) => {
		void tick().then(() => takeFocus(node));
	};
	afterNavigate(() => {
		if (outcome.said) document.getElementById('outcome')?.focus();
	});

	$effect(() => {
		document.documentElement.lang = i18n.locale;
	});

	$effect(() => {
		if (!known) return;
		if (session.phase === 'signedOut' && !atLogin) {
			next = pages.test(path) ? path : '/';
			void goto('/login', { replaceState: true });
		} else if (session.phase === 'signedIn' && atLogin) {
			const target = next;
			next = '/';
			void goto(target, { replaceState: true });
		}
	});

	async function signOut() {
		if (signingOut) return;
		signingOut = true;
		signOutFailed = false;
		try {
			await session.signOut();
		} catch (err) {
			// Without an answer the session may be open or not. The next check tells.
			await session.check();
			signOutFailed = err instanceof ApiError && session.phase !== 'signedOut';
		} finally {
			signingOut = false;
		}
	}
</script>

<a class="off-screen-link" href="#content">{t('app.skip')}</a>

<header>
	<span class="name">{t('app.title')}</span>
	<div class="tools">
		<button
			type="button"
			lang={i18n.locale === 'en' ? 'id' : 'en'}
			onclick={() => (i18n.locale = i18n.locale === 'en' ? 'id' : 'en')}>{t('app.language')}</button
		>
		{#if session.user}
			<button type="button" onclick={signOut} aria-disabled={signingOut}
				>{signingOut ? t('nav.signingOut') : t('nav.signOut')}</button
			>
		{/if}
	</div>
	{#if session.user && !atLogin}
		<button class="menu" type="button" aria-expanded={menu} aria-controls="areas" onclick={() => (menu = !menu)}
			>{t('nav.menu')}</button
		>
		<nav id="areas" class={{ open: menu }} aria-label={t('nav.label')}>
			{#each areas as [area, name] (area)}
				<a href={area} aria-current={path === area ? 'page' : here(area) ? 'true' : undefined}>{t(name)}</a>
			{/each}
		</nav>
	{/if}
</header>

<main id="content" tabindex="-1">
	<div role="alert">
		{#if signOutFailed}<p class="notice problem">{t('error.logout')}</p>{/if}
		{#if session.refused === 'csrf-rejected' || session.refused === 'forbidden'}
			<p class="notice problem">{t(`error.${session.refused}`)}</p>
		{/if}
	</div>
	{#if outcome.said && session.user}
		{#key outcome.said}
			<p class="notice" id="outcome" {@attach showResult}>{t(outcome.said.key, outcome.said.values)}</p>
		{/key}
	{/if}

	{#if !known}
		{@render children()}
	{:else if signingOut || session.phase === 'loading'}
		<Title text={t('load.title')} />
		<h1>{t('load.title')}</h1>
		<p role="status">{t('load.text')}</p>
	{:else if session.phase === 'offline'}
		<Title text={t('offline.title')} />
		<h1 {@attach takeFocus}>{t('offline.title')}</h1>
		<p>{t('offline.text')}</p>
		<button class="act" type="button" onclick={() => session.check()}>{t('offline.retry')}</button>
	{:else if session.phase === 'hidden'}
		<Title text={t('hidden.title')} />
		<h1 {@attach takeFocus}>{t('hidden.title')}</h1>
		<p>{t('hidden.text')}</p>
		<button class="act" type="button" onclick={() => session.check()}>{t('hidden.continue')}</button>
	{:else if atLogin ? session.phase === 'signedOut' : session.user}
		{#key session.epoch}
			{@render children()}
		{/key}
	{/if}
</main>

<style>
	header {
		display: flex;
		flex-wrap: wrap;
		gap: 0.25rem 1.5rem;
		align-items: center;
		padding: 0.5rem clamp(1rem, 4vw, 2.5rem);
		background: var(--bar);
		color: var(--on-bar);
	}

	.name {
		font-size: 1.15rem;
		font-weight: 700;
	}

	.tools {
		display: flex;
		gap: 0.5rem;
		margin-left: auto;
	}

	header button {
		padding-inline: 0.75rem;
		border-color: transparent;
		color: inherit;
	}

	header button:hover,
	header button:active {
		border-color: currentcolor;
		background: transparent;
		color: inherit;
	}

	nav {
		display: none;
		flex-basis: 100%;
	}

	nav.open {
		display: block;
	}

	nav a {
		display: flex;
		align-items: center;
		min-height: 2.75rem;
		padding: 0.25rem 0.25rem;
		border-bottom: 3px solid transparent;
		color: inherit;
		text-decoration: none;
	}

	nav a:hover {
		color: inherit;
		text-decoration: underline;
	}

	nav a[aria-current] {
		border-bottom-color: currentcolor;
		font-weight: 600;
	}

	header :focus-visible {
		outline-color: var(--on-bar);
	}

	main {
		max-width: 64rem;
		padding: clamp(1.25rem, 4vw, 2.5rem) clamp(1rem, 4vw, 2.5rem) 4rem;
	}

	main:focus,
	#outcome:focus {
		outline: none;
	}

	@media (min-width: 44rem) {
		.menu {
			display: none;
		}

		nav,
		nav.open {
			display: flex;
			flex-wrap: wrap;
			gap: 0 0.25rem;
			margin-inline: -0.75rem;
		}

		nav a {
			flex: none;
			padding-inline: 0.75rem;
		}
	}
</style>
