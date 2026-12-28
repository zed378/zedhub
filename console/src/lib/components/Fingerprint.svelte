<script lang="ts">
	type Props = { value: string; label: string };

	let { value, label }: Props = $props();

	const groups = $derived(value.split('-'));
</script>

<div class="plate" role="group" aria-label={label}>
	{#each groups as group, i (i)}
		<span>{group}</span>{#if i < groups.length - 1}<span class="off-screen">-</span>{/if}
	{/each}
</div>

<style>
	.plate {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 1px;
		max-width: 34rem;
		margin-bottom: 1.25rem;
		border: 1px solid var(--line);
		border-radius: 4px;
		background: var(--line);
		overflow: hidden;
	}

	.plate span:not(:global(.off-screen)) {
		padding: 0.7rem 0.25rem;
		background: var(--plate);
		font-family: var(--mono);
		font-size: clamp(1.35rem, 1rem + 1.6vw, 1.75rem);
		text-align: center;
	}

	@media (min-width: 34rem) {
		.plate {
			grid-template-columns: repeat(4, minmax(0, 1fr));
		}
	}
</style>
