<script lang="ts">
	import { page } from '$app/state';
	import UserPage from './UserPage.svelte';

	const user = $derived(page.params.user ?? '');
</script>

{#key user}<UserPage {user} />{/key}
