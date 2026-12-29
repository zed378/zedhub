<script lang="ts">
	import Submit from '#lib/components/Submit.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';

	type Props = { codes: string[]; ondone: () => void };

	let { codes, ondone }: Props = $props();
	const { t } = i18n;

	let saved = $state(false);
	let missing = $state(false);

	function done(e: SubmitEvent) {
		e.preventDefault();
		missing = !saved;
		if (missing) return document.getElementById('saved')?.focus();
		ondone();
	}
</script>

<p>{t('saved.text')}</p>
<ul class="codes code-text" aria-label={t('saved.list')}>
	{#each codes as c (c)}<li>{c}</li>{/each}
</ul>
<form class="form" method="post" onsubmit={done} novalidate>
	<Tick id="saved" label={t('saved.check')} bind:checked={saved} error={missing ? t('saved.need') : undefined} />
	<Submit busy={false} label={t('saved.continue')} busyLabel={t('saved.continue')} />
</form>

<style>
	.codes {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr));
		gap: 0.5rem 2rem;
		max-width: 34rem;
		margin: 0 0 1.25rem;
		padding: 1rem 1.25rem;
		border: 1px solid var(--line);
		border-radius: 4px;
		background: var(--plate);
		list-style: none;
	}
</style>
