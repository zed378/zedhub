<script lang="ts">
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import NetworkPages from './NetworkPages.svelte';

	let { children }: { children: Snippet } = $props();
	const net = $derived(page.params.net ?? '');
</script>

<!-- Another network starts from nothing, so that no row of the old one stays. -->
{#key net}
	<NetworkPages {net}>{@render children()}</NetworkPages>
{/key}
