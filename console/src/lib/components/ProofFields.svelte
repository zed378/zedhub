<script lang="ts">
	import Field from '#lib/components/Field.svelte';
	import type { Proof } from '#lib/api.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { session } from '#lib/session.svelte.ts';

	type Props = { proof: Proof; missing: Partial<Record<string, Key>>; onlyApp?: boolean };

	let { proof = $bindable(), missing, onlyApp = false }: Props = $props();
	const { t } = i18n;
</script>

<Field
	id="proof-password"
	label={t('proof.password')}
	type="password"
	bind:value={proof.password}
	autocomplete="current-password"
	required
	error={missing['proof-password'] && t(missing['proof-password'])}
/>
{#if session.user?.totpEnabled}
	<Field
		id="proof-code"
		label={onlyApp ? t('proof.appCode') : t('proof.code')}
		bind:value={proof.code}
		mono
		autocomplete="one-time-code"
		spellcheck={false}
		maxlength={64}
		required
		error={missing['proof-code'] && t(missing['proof-code'])}
	/>
{/if}
