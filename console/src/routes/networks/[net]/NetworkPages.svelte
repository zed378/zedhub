<script lang="ts">
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import Loads from '#lib/components/Loads.svelte';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import { setNetwork } from '#lib/network.svelte.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	let { net, children }: { net: string; children: Snippet } = $props();
	const { t } = i18n;

	// svelte-ignore state_referenced_locally
	const network = setNetwork(new Loaded(() => manage.network(net)));
	const base = $derived(`/networks/${net}`);
	const start = $derived(page.url.pathname === base);
	const areas = $derived.by(() => {
		const { user } = session;
		const list: [string, Key, boolean][] = [
			['', 'network.settings', true],
			['/nodes', 'node.list', can(user, 'node:read', net, true)],
			['/keys', 'key.list', can(user, 'preauthkey:read', net)],
			['/tags', 'tag.list', can(user, 'policy:read', net)],
			['/policy', 'policy.title', can(user, 'policy:read', net)],
			['/routes', 'route.title', can(user, 'route:read', net)],
			['/dns', 'dns.title', true]
		];
		return list.filter(([, , show]) => show);
	});
</script>

<Loads from={network}>
	{#snippet children({ value })}
		<p class="crumbs">
			<a href="/networks">{t('network.list')}</a> /
			<a href={base}>{value.name}</a>
		</p>
		<nav aria-label={t('network.areas', { name: value.name })} class={{ start }}>
			{#each areas as [area, name] (area)}
				{const path = $derived(base + area)}
				<a href={path} aria-current={page.url.pathname === path ? 'page' : undefined}>{t(name)}</a>
			{/each}
		</nav>
		{@render pages()}
	{/snippet}
</Loads>
{#snippet pages()}{@render children()}{/snippet}

<style>
	nav {
		display: flex;
		flex-wrap: wrap;
		gap: 0 1.5rem;
		margin-bottom: 1.75rem;
		border-bottom: 1px solid var(--line);
	}

	nav a {
		display: flex;
		align-items: center;
		min-height: 2.75rem;
		color: var(--ink);
	}

	nav a[aria-current] {
		font-weight: 600;
		text-decoration-thickness: 3px;
	}

	/* On a phone the areas show once, on the first page of the network. */
	@media (max-width: 43.99rem) {
		nav:not(.start) {
			display: none;
		}
	}
</style>
