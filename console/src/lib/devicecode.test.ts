import { expect, test } from 'vitest';
import { normalizeDeviceCode } from './devicecode.ts';

test.each(['K7QF-2M9X', 'k7qf2m9x', ' K7QF 2M9X ', 'k7-qf-2m-9x'])('accepts %j', (input) => {
	expect(normalizeDeviceCode(input)).toBe('K7QF-2M9X');
});

// The long s and the dotless i turn into S and I in upper case.
test.each(['', 'K7QF-2M9', 'K7QF-2M9XX', 'K0QF-2M9X', 'KIQF-2M9X', 'KOQF-2M9X', 'K1QF-2M9X', 'K7QF_2M9X', 'K7QF-2M9ſ', 'K7QF-2M9ı', 'K7QF-2M9X'.padEnd(33)])(
	'refuses %j',
	(input) => {
		expect(normalizeDeviceCode(input)).toBeUndefined();
	}
);
