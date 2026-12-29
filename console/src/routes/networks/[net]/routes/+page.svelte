<script lang="ts">
	import Title from '#lib/components/Title.svelte';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { nodeNames } from '#lib/names.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import Offers from './Offers.svelte';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const nodes = new Loaded(() => nodeNames(net));
</script>

<Title text={t('route.title')} />
<h1>{t('route.title')}</h1>
<p>{t('route.text')}</p>

<Offers {net} kind="routes" nodes={nodes.value} />
<Offers {net} kind="exits" nodes={nodes.value} />
