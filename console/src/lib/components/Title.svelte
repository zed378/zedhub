<script lang="ts">
	import { i18n } from '#lib/i18n/index.svelte.ts';

	let { text }: { text: string } = $props();
</script>

<svelte:head><title>{text} | {i18n.t('app.title')}</title></svelte:head>
