import type { Key } from './i18n/en.ts';

type Said = { key: Key; values: Record<string, string> };

/** The confirmed result of the last change. The layout shows it. */
class Outcome {
	said = $state.raw<Said | undefined>();
	#keep = false;

	say(key: Key, values: Record<string, string> = {}): void {
		this.said = { key, values };
	}

	/** Says it on the next page, for a change that leads there. */
	sayNext(key: Key, values: Record<string, string> = {}): void {
		this.say(key, values);
		this.#keep = true;
	}

	/** A new page or a new step starts without it. */
	clear(): void {
		if (!this.#keep) this.said = undefined;
		this.#keep = false;
	}
}

export const outcome = new Outcome();
