import { call } from './http.ts';
import { fields, list, readLogin, readMe, readResult, readReview, readSetup, text } from './types.ts';
import type { DeviceResult, DeviceReview, LoginResult, Setup, SignedIn } from './types.ts';

export { ApiError, failureOf } from './http.ts';
export type { Failure } from './http.ts';

// An account can have many roles, so its limit is higher (initial value, ADR-215).
const accountReply = 1024 * 1024;

/** The second proof of a person: a code from the app or a recovery code. */
export type Proof = { password: string; code: string };

/** Six digits come from the app. Everything else can only be a recovery code. */
function factor(code: string): Record<string, string> {
	const plain = code.replaceAll(/\s/g, '');
	if (plain === '') return {};
	return /^[0-9]{6}$/.test(plain) ? { code: plain } : { recoveryCode: code.trim() };
}

export const api = {
	me: (): Promise<SignedIn> => call({ method: 'GET', path: '/me', limit: accountReply, read: readMe }),

	login: (username: string, password: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/login', body: { username, password }, limit: accountReply, read: readLogin }),

	verifyCode: (code: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/totp', body: { code }, limit: accountReply, read: readLogin }),

	verifyRecoveryCode: (recoveryCode: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/totp', body: { recoveryCode }, limit: accountReply, read: readLogin }),

	startSetup: (): Promise<Setup> => call({ method: 'POST', path: '/auth/enroll', body: {}, read: readSetup }),

	finishSetup: (code: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/auth/enroll/confirm', body: { code }, limit: accountReply, read: readLogin }),

	logout: (csrf: string): Promise<void> => call({ method: 'POST', path: '/auth/logout', csrf, read: () => undefined }),

	findDevice: (csrf: string, userCode: string): Promise<DeviceReview> =>
		call({ method: 'POST', path: '/enrollments/lookup', csrf, body: { userCode }, read: readReview }),

	confirmDevice: (csrf: string, userCode: string, review: DeviceReview): Promise<DeviceResult> =>
		call({
			method: 'POST',
			path: '/enrollments/confirm',
			csrf,
			body: { userCode, machineFingerprint: review.machineFingerprint },
			read: (v) => readResult(v, review)
		}),

	changePassword: (csrf: string, proof: Proof, newPassword: string): Promise<void> =>
		call({
			method: 'POST',
			path: '/me/password',
			csrf,
			body: { currentPassword: proof.password, newPassword, ...factor(proof.code) },
			read: () => undefined
		}),

	startOwnSetup: (csrf: string, password: string): Promise<Setup> =>
		call({ method: 'POST', path: '/me/totp', csrf, body: { password }, read: readSetup }),

	finishOwnSetup: (csrf: string, code: string): Promise<LoginResult> =>
		call({ method: 'POST', path: '/me/totp/confirm', csrf, body: { code }, limit: accountReply, read: readLogin }),

	newRecoveryCodes: (csrf: string, proof: Proof): Promise<string[]> =>
		call({
			method: 'POST',
			path: '/me/recovery-codes',
			csrf,
			body: { password: proof.password, code: proof.code.replaceAll(/\s/g, '') },
			read: (v) => list(fields(v).recoveryCodes).map((code) => text({ code }, 'code'))
		}),

	/** What a person proves again for a change that outlives the session. */
	factor
};
