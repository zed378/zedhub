<script lang="ts">
	import type { HTMLInputAttributes } from 'svelte/elements';

	type Props = {
		id: string;
		label: string;
		value: string;
		hint?: string;
		error?: string | undefined;
		mono?: boolean;
	} & Omit<HTMLInputAttributes, 'id' | 'value' | 'class'>;

	let { id, label, value = $bindable(), hint, error, mono = false, ...rest }: Props = $props();

	const describedBy = $derived(
		[error ? `${id}-error` : '', hint ? `${id}-hint` : ''].filter(Boolean).join(' ') || undefined
	);
</script>

<div class="field">
	<label for={id}>{label}</label>
	<input
		{...rest}
		{id}
		class={{ 'code-text': mono }}
		bind:value
		aria-invalid={error ? true : undefined}
		aria-describedby={describedBy}
	/>
	{#if hint}<p class="hint" id="{id}-hint">{hint}</p>{/if}
	{#if error}<p class="field-error" id="{id}-error">{error}</p>{/if}
</div>
