<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import { page } from '$app/state';
	import { takeFocus } from '#lib/components/heading.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';

	const { t } = i18n;
	const missing = $derived(page.status === 404);
</script>

<Title text={missing ? t('missing.title') : t('broken.title')} />

{#if missing}
	<h1 {@attach takeFocus}>{t('missing.title')}</h1>
	<p>{t('missing.text')}</p>
	<p><a href="/">{t('missing.home')}</a></p>
{:else}
	<h1 {@attach takeFocus}>{t('broken.title')}</h1>
	<p>{t('broken.text')}</p>
	<button class="act" type="button" onclick={() => location.reload()}>{t('broken.reload')}</button>
{/if}
