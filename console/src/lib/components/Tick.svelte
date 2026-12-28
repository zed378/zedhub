<script lang="ts">
	type Props = { id: string; label: string; checked: boolean; error?: string | undefined };

	let { id, label, checked = $bindable(), error }: Props = $props();
</script>

<div class="field">
	<label class="tick" for={id}>
		<input
			type="checkbox"
			{id}
			bind:checked
			aria-invalid={error ? true : undefined}
			aria-describedby={error ? `${id}-error` : undefined}
		/>
		<span>{label}</span>
	</label>
	{#if error}<p class="field-error" id="{id}-error">{error}</p>{/if}
</div>
