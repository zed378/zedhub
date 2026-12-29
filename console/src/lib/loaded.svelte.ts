import { ApiError } from './http.ts';
import type { Page } from './manage.ts';
import { session } from './session.svelte.ts';

/** What the controller said last about one thing, or why there is no answer. */
export class Loaded<T> {
	value = $state.raw<T | undefined>();
	error = $state.raw<ApiError | undefined>();
	busy = $state(false);
	readonly #read: () => Promise<T>;
	#turn = 0;

	constructor(read: () => Promise<T>) {
		this.#read = read;
		void this.load();
	}

	load = (): Promise<void> => this.ask(this.#read, (v) => v);

	/** Only the last question counts. A failed one leaves nothing on the page that could be old. */
	protected async ask<R>(read: () => Promise<R>, take: (answer: R) => T): Promise<void> {
		const turn = ++this.#turn;
		this.busy = true;
		this.error = undefined;
		try {
			const out = await session.run(async () => ({ answer: await read() }));
			if (turn === this.#turn && out) this.value = take(out.answer);
		} catch (err) {
			if (turn !== this.#turn) return;
			this.value = undefined;
			this.error = err instanceof ApiError ? err : new ApiError('unexpected');
		} finally {
			if (turn === this.#turn) this.busy = false;
		}
	}
}

/** A list that comes in pages. */
export class Pages<T> extends Loaded<Page<T>> {
	readonly #page: (cursor?: string) => Promise<Page<T>>;

	constructor(page: (cursor?: string) => Promise<Page<T>>) {
		super(() => page());
		this.#page = page;
	}

	more = async (): Promise<void> => {
		const { value } = this;
		if (value?.next === undefined || this.busy) return;
		await this.ask(
			() => this.#page(value.next),
			(p) => ({ items: [...value.items, ...p.items], next: p.next })
		);
	};
}
