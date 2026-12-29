/**
 * Gives the same key for the same input. If the answer to a creation gets lost
 * and the person sends the form again, the controller makes nothing twice.
 */
export class ReplayKey {
	#input = '';
	#key = '';

	for(input: unknown): string {
		const text = JSON.stringify(input);
		if (this.#key === '' || text !== this.#input) {
			this.#input = text;
			this.#key = crypto.randomUUID();
		}
		return this.#key;
	}
}
