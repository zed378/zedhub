<script lang="ts" generics="T">
	import type { Snippet } from 'svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Loaded } from '#lib/loaded.svelte.ts';

	type Props = { from: Loaded<T>; children: Snippet<[T]> };

	let { from, children }: Props = $props();
	const { t } = i18n;
</script>

<div aria-busy={from.busy}>
	{#if from.value !== undefined}
		{@render children(from.value)}
	{:else if from.error}
		<p class="notice problem" role="alert">
			{from.error.failure === 'not-found' ? t('manage.gone') : i18n.error(from.error)}
		</p>
		<button type="button" onclick={from.load}>{t('offline.retry')}</button>
	{:else}
		<p class="quiet" role="status">{t('manage.loading')}</p>
	{/if}
</div>
