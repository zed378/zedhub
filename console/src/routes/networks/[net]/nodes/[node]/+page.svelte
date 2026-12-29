<script lang="ts">
	import { page } from '$app/state';
	import NodePage from './NodePage.svelte';

	const node = $derived(page.params.node ?? '');
</script>

{#key node}<NodePage {node} />{/key}
