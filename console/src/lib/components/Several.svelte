<script lang="ts">
	type Props = {
		id: string;
		label: string;
		hint?: string;
		options: { value: string; text: string }[];
		value: string[];
		error?: string | undefined;
		mono?: boolean;
	};

	let { id, label, hint, options, value = $bindable(), error, mono = false }: Props = $props();

	const describedBy = $derived(
		[error ? `${id}-error` : '', hint ? `${id}-hint` : ''].filter(Boolean).join(' ') || undefined
	);
</script>

<fieldset {id} tabindex="-1" aria-describedby={describedBy}>
	<legend>{label}</legend>
	{#if hint}<p class="hint" id="{id}-hint">{hint}</p>{/if}
	{#if error}<p class="field-error" id="{id}-error">{error}</p>{/if}
	<div class="options">
		{#each options as option (option.value)}
			<label class="tick">
				<input type="checkbox" value={option.value} bind:group={value} />
				<span class={{ 'code-text': mono }}>{option.text}</span>
			</label>
		{/each}
	</div>
</fieldset>

<style>
	fieldset {
		margin: 0 0 1.25rem;
		padding: 0;
		border: 0;
		min-width: 0;
	}

	legend {
		padding: 0;
		font-weight: 600;
	}

	.options {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(min(13rem, 100%), 1fr));
		column-gap: 1.5rem;
	}
</style>
