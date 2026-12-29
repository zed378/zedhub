<script lang="ts">
	type Props = {
		id: string;
		label: string;
		value: string;
		options: { value: string; text: string }[];
		hint?: string;
		error?: string | undefined;
		onchange?: () => void;
	};

	let { id, label, value = $bindable(), options, hint, error, onchange }: Props = $props();

	const describedBy = $derived(
		[error ? `${id}-error` : '', hint ? `${id}-hint` : ''].filter(Boolean).join(' ') || undefined
	);
</script>

<div class="field">
	<label for={id}>{label}</label>
	<select {id} bind:value {onchange} aria-invalid={error ? true : undefined} aria-describedby={describedBy}>
		{#each options as option (option.value)}<option value={option.value}>{option.text}</option>{/each}
	</select>
	{#if hint}<p class="hint" id="{id}-hint">{hint}</p>{/if}
	{#if error}<p class="field-error" id="{id}-error">{error}</p>{/if}
</div>
