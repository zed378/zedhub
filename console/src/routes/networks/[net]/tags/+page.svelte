<script lang="ts">
	import Action from '#lib/components/Action.svelte';
	import Field from '#lib/components/Field.svelte';
	import Loads from '#lib/components/Loads.svelte';
	import Title from '#lib/components/Title.svelte';
	import { isTagName } from '#lib/forms.ts';
	import { ApiError } from '#lib/http.ts';
	import { i18n } from '#lib/i18n/index.svelte.ts';
	import type { Key } from '#lib/i18n/en.ts';
	import { Loaded } from '#lib/loaded.svelte.ts';
	import { manage } from '#lib/manage.ts';
	import type { Tag } from '#lib/manage.ts';
	import { networkOf } from '#lib/network.svelte.ts';
	import { outcome } from '#lib/outcome.svelte.ts';
	import { ReplayKey } from '#lib/replay.ts';
	import { can } from '#lib/rights.ts';
	import { session } from '#lib/session.svelte.ts';

	const { t } = i18n;
	const net = networkOf().value?.value.networkId ?? '';
	const list = new Loaded(() => manage.tags(net));
	const mayChange = $derived(can(session.user, 'node:tag', net));

	let open = $state.raw<{ what: 'add' | 'rename' | 'delete'; tag?: Tag } | undefined>();
	let name = $state('');
	let wrong = $state<Key | undefined>();
	let replay = new ReplayKey();

	function start(what: 'add' | 'rename' | 'delete', tag?: Tag) {
		name = tag?.name ?? '';
		wrong = undefined;
		replay = new ReplayKey();
		open = tag ? { what, tag } : { what };
	}

	function check() {
		wrong = isTagName(name.trim()) ? undefined : 'tag.needName';
		return wrong && 'tag-name';
	}

	/** The list has no versions, so the change reads the tag that the person saw. */
	async function change(csrf: string, seen: Tag, what: 'rename' | 'delete'): Promise<void> {
		const { value, etag } = await manage.tag(net, seen.tagId);
		if (value.name !== seen.name) throw new ApiError('precondition-failed');
		if (what === 'rename') await manage.renameTag(csrf, net, seen.tagId, etag, name.trim());
		else await manage.deleteTag(csrf, net, seen.tagId, etag);
	}

	function done(key: Key, tagName: string) {
		open = undefined;
		outcome.say(key, { name: tagName });
		void list.load();
	}
</script>

{#snippet nameField()}
	<Field
		id="tag-name"
		label={t('manage.name')}
		hint={t('tag.nameHint')}
		bind:value={name}
		mono
		autocomplete="off"
		autocapitalize="none"
		spellcheck={false}
		required
		error={wrong && t(wrong)}
	/>
{/snippet}

<Title text={t('tag.list')} />
<h1>{t('tag.list')}</h1>
<p>{t('tag.text')}</p>

{#if mayChange}
	<button type="button" aria-expanded={open?.what === 'add'} onclick={() => start('add')}>{t('tag.add')}</button>
	{#if open?.what === 'add'}
		<Action
			title={t('tag.add')}
			label={t('tag.create')}
			run={(csrf) => manage.createTag(csrf, replay.for(name.trim()), net, name.trim())}
			{check}
			ondone={(tag) => done('tag.created', tag.name)}
			oncancel={() => (open = undefined)}
			onstale={list.load}
			explain={{ conflict: 'tag.taken' }}
		>
			{@render nameField()}
		</Action>
	{/if}
{/if}

<section aria-label={t('tag.list')}>
	<Loads from={list}>
		{#snippet children(tags)}
			{#if tags.length === 0}
				<p>{t('tag.none')}</p>
			{:else}
				<ul class="rows" aria-label={t('tag.list')}>
					{#each tags as tag (tag.tagId)}
						<li>
							<h2 class="row code-text">{tag.name}</h2>
							<dl class="pairs">
								<div><dt>ID</dt><dd class="code-text">{tag.tagId}</dd></div>
							</dl>
							{#if mayChange}
								<div class="actions">
									<button
										type="button"
										aria-label={t('tag.renameOf', { name: tag.name })}
										aria-expanded={open?.what === 'rename' && open.tag?.tagId === tag.tagId}
										onclick={() => start('rename', tag)}>{t('manage.rename')}</button
									>
									<button
										type="button"
										aria-label={t('tag.deleteOf', { name: tag.name })}
										aria-expanded={open?.what === 'delete' && open.tag?.tagId === tag.tagId}
										onclick={() => start('delete', tag)}>{t('manage.delete')}</button
									>
								</div>
							{/if}
							{#if open?.tag?.tagId === tag.tagId}
								{const seen = $derived(open.tag)}
								{#if open.what === 'rename'}
									<Action
										title={t('tag.renameOf', { name: seen.name })}
										text={t('tag.renameText')}
										label={t('manage.save')}
										run={(csrf) => change(csrf, seen, 'rename')}
										{check}
										ondone={() => done('tag.renamed', name.trim())}
										oncancel={() => (open = undefined)}
										onstale={list.load}
										explain={{ conflict: 'tag.taken' }}
									>
										{@render nameField()}
									</Action>
								{:else}
									<Action
										title={t('tag.deleteOf', { name: seen.name })}
										text={t('tag.deleteText')}
										label={t('tag.deleteYes')}
										run={(csrf) => change(csrf, seen, 'delete')}
										ondone={() => done('tag.deleted', seen.name)}
										oncancel={() => (open = undefined)}
										onstale={list.load}
									/>
								{/if}
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		{/snippet}
	</Loads>
</section>
