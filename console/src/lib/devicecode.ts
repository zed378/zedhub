// The same rules as internal/joincode, so a typing mistake does not use up one
// of the few lookups per minute. The controller checks the code again.
const symbols = /^[2-9A-HJ-NP-Z]{8}$/;
const maxInput = 32;

/** Returns the code as XXXX-XXXX, or undefined for something else. */
export function normalizeDeviceCode(input: string): string | undefined {
	if (input.length > maxInput) return undefined;
	const plain = input.replaceAll(/[ -]/g, '').replaceAll(/[a-z]/g, (c) => c.toUpperCase());
	return symbols.test(plain) ? `${plain.slice(0, 4)}-${plain.slice(4)}` : undefined;
}
