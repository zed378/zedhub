<script lang="ts">
	import Submit from '#lib/components/Submit.svelte';
	import Tick from '#lib/components/Tick.svelte';
	import { takeFocus } from '#lib/components/heading.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';

	type Props = { title: string; text: string; label: string; value: string; ondone: () => void };

	let { title, text, label, value, ondone }: Props = $props();
	const { t } = i18n;

	let saved = $state(false);
	let missing = $state(false);
	let copied = $state<'yes' | 'no' | undefined>();

	async function copy() {
		try {
			await navigator.clipboard.writeText(value);
			copied = 'yes';
		} catch {
			copied = 'no';
		}
	}

	function done(e: SubmitEvent) {
		e.preventDefault();
		missing = !saved;
		if (missing) return document.getElementById('secret-saved')?.focus();
		ondone();
	}
</script>

<form class="action" method="post" onsubmit={done} novalidate>
	<h2 {@attach takeFocus}>{title}</h2>
	<p>{text}</p>
	<dl class="facts">
		<dt>{label}</dt>
		<dd class="code-text secret">{value}</dd>
	</dl>
	<div class="actions copy">
		<button type="button" onclick={copy}>{t('secret.copy')}</button>
		<span role="status">{copied === undefined ? '' : t(copied === 'yes' ? 'secret.copied' : 'secret.notCopied')}</span>
	</div>
	<Tick id="secret-saved" label={t('secret.saved')} bind:checked={saved} error={missing ? t('secret.need') : undefined} />
	<Submit busy={false} label={t('secret.done')} busyLabel={t('secret.done')} />
</form>

<style>
	.secret {
		font-size: 1.1rem;
		font-weight: 600;
	}

	.copy {
		align-items: center;
		margin: 0 0 1rem;
	}
</style>
