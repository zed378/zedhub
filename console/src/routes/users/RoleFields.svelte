<script lang="ts">
	import Choice from '#lib/components/Choice.svelte';
	import type { Key } from '#lib/i18n/en.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { optionsOf } from '#lib/names.ts';
	import type { Names } from '#lib/names.ts';

	type Props = {
		role: string;
		network: string;
		roles: string[];
		networks: Names | undefined;
		optional?: boolean;
		missing: Key | undefined;
	};

	let { role = $bindable(), network = $bindable(), roles, networks, optional = false, missing }: Props = $props();
	const { t } = i18n;
</script>

{#if role !== 'owner'}
	<Choice
		id="role-network"
		label={t('review.network')}
		bind:value={network}
		options={[{ value: '', text: t('user.chooseNetwork') }, ...optionsOf(networks ?? new Map())]}
		error={missing && t(missing)}
	/>
{/if}
<Choice
	id="role-name"
	label={t('account.role')}
	bind:value={role}
	options={[
		...(optional ? [{ value: '', text: t('user.noRole') }] : []),
		...roles.map((r) => ({ value: r, text: i18n.role(r) }))
	]}
	hint={t('user.roleHint')}
/>
