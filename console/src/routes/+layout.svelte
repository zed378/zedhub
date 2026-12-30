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
	<!-- The lockup of icon/4-lockup without its margin (ADR-225). -->
	<span class="name">
		<svg viewBox="10 10 196.74 44" role="img" aria-label={t('app.title')}>
			<path fill="currentColor" d="M10 10 L54 10 L54 21 L45.32 27.7 A14 14 0 0 0 23.34 21 L10 21 Z M54 54 L10 54 L10 43 L18.68 36.3 A14 14 0 0 0 40.66 43 L54 43 Z M66 47H89.66V42.39H72.5C73.59 41.1 74.68 39.83 75.7 38.54L89.5 21.23V17H66.52V21.61H83.09C82.05 22.8 81.04 24.01 80.07 25.19L66 42.77Z M102.16 47.48C107.13 47.48 111.08 44.6 111.89 40.44H107.13C106.55 42.25 104.84 43.48 102.28 43.48C98.86 43.48 96.89 41.16 96.77 37.7H112.15V36.31C112.15 29.79 108.08 25.26 101.96 25.26C96 25.26 91.79 29.93 91.79 36.39C91.79 42.83 95.78 47.48 102.16 47.48ZM96.81 34.19C97.15 31.15 99.1 29.28 102.04 29.28C104.98 29.28 106.95 31.15 107.28 34.19Z M123.56 47.42C126.34 47.42 128.68 46.21 130.01 43.76H130.05V47H135.04V17H129.97V28.76H129.93C128.56 26.42 126.28 25.32 123.52 25.32C118.07 25.32 114.36 29.81 114.36 36.35C114.36 42.97 118.01 47.42 123.56 47.42ZM124.75 43.17C121.61 43.17 119.5 40.76 119.5 36.35C119.5 31.96 121.61 29.52 124.75 29.52C128.07 29.52 130.25 32.22 130.25 36.35C130.25 40.5 128.07 43.17 124.75 43.17Z M144.38 34.98C144.38 31.36 146.38 29.77 149.03 29.77C151.75 29.77 153.32 31.4 153.32 34.52V47H158.42V33.71C158.42 28.26 155.28 25.32 150.83 25.32C147.97 25.32 145.83 26.54 144.38 28.86V17H139.31V47H144.38Z M170.26 47.42C173.19 47.42 175.35 46.13 176.8 43.74V47H181.79V25.74H176.7V37.76C176.7 41.38 174.72 42.97 172.05 42.97C169.33 42.97 167.76 41.34 167.76 38.22V25.74H162.68V39.03C162.68 44.48 165.81 47.42 170.26 47.42Z M197.54 47.42C203.09 47.42 206.74 42.97 206.74 36.35C206.74 29.81 203.03 25.32 197.56 25.32C194.8 25.32 192.54 26.42 191.17 28.76H191.13V17H186.06V47H191.05V43.76H191.09C192.42 46.21 194.76 47.42 197.54 47.42ZM196.35 43.17C193.03 43.17 190.85 40.5 190.85 36.35C190.85 32.22 193.03 29.52 196.35 29.52C199.49 29.52 201.6 31.96 201.6 36.35C201.6 40.76 199.49 43.17 196.35 43.17Z" />
			<circle class="hub" cx="32" cy="32" r="9" />
		</svg>
	</span>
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

	.name svg {
		display: block;
		height: 1.75rem;
	}

	/* The bar is dark in both themes. */
	.hub {
		fill: #8fd3b1;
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
