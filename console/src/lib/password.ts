// Without characters that look alike, because a person may have to type it.
const letters = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/** Makes a first password for another person: 24 characters, about 139 bits. */
export function makePassword(): string {
	const out: string[] = [];
	while (out.length < 24) {
		for (const b of crypto.getRandomValues(new Uint8Array(32))) {
			// Larger values would make the first letters more likely.
			if (b < 256 - (256 % letters.length) && out.length < 24) out.push(letters[b % letters.length] ?? '');
		}
	}
	return (out.join('').match(/.{6}/g) ?? []).join('-');
}
