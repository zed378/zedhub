<script lang="ts">
	type Props = { busy: boolean; label: string; busyLabel: string };

	let { busy, label, busyLabel }: Props = $props();
</script>

<!-- aria-disabled keeps the focus on the button while a request runs. The form
     ignores a second submission by itself. -->
<button class="act" type="submit" aria-disabled={busy}>{busy ? busyLabel : label}</button>
