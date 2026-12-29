<script lang="ts" generics="T">
	import type { Snippet } from 'svelte';
	import Loads from '#lib/components/Loads.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Pages } from '#lib/loaded.svelte.ts';

	type Props = { from: Pages<T>; label: string; empty: string; key: (item: T) => string; row: Snippet<[T]> };

	let { from, label, empty, key, row }: Props = $props();
	const { t } = i18n;
</script>

<Loads {from}>
	{#snippet children(page)}
		{#if page.items.length === 0}
			<p>{empty}</p>
		{:else}
			<ul class="rows" aria-label={label}>
				{#each page.items as item (key(item))}<li>{@render row(item)}</li>{/each}
			</ul>
		{/if}
		{#if page.next !== undefined}
			<button type="button" onclick={from.more} aria-disabled={from.busy}
				>{from.busy ? t('manage.loading') : t('manage.more')}</button
			>
		{/if}
	{/snippet}
</Loads>
