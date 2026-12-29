import type { Proof } from './api.ts';
import type { Key } from './i18n/en.ts';
import type { User } from './types.ts';

/** The texts for wrong fields, by the ID of the field. */
export type Missing = Partial<Record<string, Key>>;

export const firstOf = (missing: Missing): string | undefined => Object.keys(missing)[0];

export function proofMissing(proof: Proof, user: User | null, onlyApp = false): Missing {
	const out: Missing = {};
	if (proof.password === '') out['proof-password'] = 'login.needPassword';
	const code = proof.code.replaceAll(/\s/g, '');
	if (user?.totpEnabled && (onlyApp ? !/^[0-9]{6}$/.test(code) : code === '')) {
		out['proof-code'] = onlyApp ? 'code.need' : 'proof.needCode';
	}
	return out;
}

// The same forms as in the controller, so that a typing error shows at the field.
export const isName = (s: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s);
export const isTagName = (s: string): boolean => /^[a-z][a-z0-9-]{0,31}$/.test(s);
export const isUsername = (s: string): boolean => /^[a-z0-9._@-]{3,64}$/.test(s);
export const isPort = (s: string): boolean => /^[0-9]{1,5}$/.test(s) && Number(s) >= 1 && Number(s) <= 65535;

/** Reads a number of days or hours, with a comma or a point. */
export function seconds(text: string, unit: number): number | undefined {
	if (!/^[0-9]{1,9}([.,][0-9]{1,6})?$/.test(text.trim())) return undefined;
	const out = Math.round(Number(text.trim().replace(',', '.')) * unit);
	return out > 0 ? out : undefined;
}

export const day = 86_400;
export const hour = 3_600;
