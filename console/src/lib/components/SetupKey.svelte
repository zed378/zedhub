<script lang="ts">
	import { i18n } from '#lib/i18n/index.svelte.ts';

	let { secret }: { secret: string } = $props();
	const { t } = i18n;
</script>

<dl class="facts">
	<dt>{t('setup.key')}</dt>
	<dd class="key code-text">{(secret.match(/.{1,4}/g) ?? []).join(' ')}</dd>
	<dt>{t('setup.settings')}</dt>
	<dd>{t('setup.settingsValue')}</dd>
</dl>

<style>
	.key {
		font-size: 1.2rem;
	}
</style>
