// Shapes of the management API that the console reads. Each reader checks what
// it needs and drops the rest, so a newer controller may add fields.

export type Role = { role: string; networkId?: string };

export type User = {
	userId: string;
	username: string;
	displayName: string;
	roles: Role[];
	totpRequired: boolean;
	totpEnabled: boolean;
	remainingRecoveryCodes: number;
};

export type SignedIn = { csrfToken: string; user: User };

export type LoginResult =
	| ({ status: 'authenticated'; recoveryCodes: string[] } & SignedIn)
	| { status: 'totp_required' }
	| { status: 'totp_enrollment_required' };

export type Setup = { secret: string };

export type DeviceReview = {
	requestId: string;
	networkId: string;
	networkName: string;
	purpose: 'enroll' | 'reauth';
	suggestedName: string;
	machineFingerprint: string;
	createdAt: Date;
	expiresAt: Date;
};

export type DeviceResult =
	| { state: 'active'; nodeId: string; networkId: string }
	| { state: 'awaitingApproval'; requestId: string; networkId: string; expiresAt: Date };

/** The reply does not have the shape that this console knows. */
export class ShapeError extends Error {
	constructor() {
		super('unexpected reply');
	}
}

type Fields = Record<string, unknown>;

function fields(v: unknown): Fields {
	if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new ShapeError();
	return v as Fields;
}

function text(o: Fields, key: string, empty = false): string {
	const v = o[key];
	if (typeof v !== 'string' || (!empty && v === '')) throw new ShapeError();
	return v;
}

function flag(o: Fields, key: string): boolean {
	const v = o[key];
	if (typeof v !== 'boolean') throw new ShapeError();
	return v;
}

function count(o: Fields, key: string): number {
	const v = o[key];
	if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) throw new ShapeError();
	return v;
}

function time(o: Fields, key: string): Date {
	const v = new Date(text(o, key));
	if (Number.isNaN(v.getTime())) throw new ShapeError();
	return v;
}

function list(v: unknown): unknown[] {
	if (!Array.isArray(v)) throw new ShapeError();
	return v;
}

function readUser(v: unknown): User {
	const o = fields(v);
	return {
		userId: text(o, 'userId'),
		username: text(o, 'username'),
		displayName: text(o, 'displayName', true),
		roles: list(o.roles).map((r) => {
			const role = fields(r);
			return role.networkId === undefined
				? { role: text(role, 'role') }
				: { role: text(role, 'role'), networkId: text(role, 'networkId') };
		}),
		totpRequired: flag(o, 'totpRequired'),
		totpEnabled: flag(o, 'totpEnabled'),
		remainingRecoveryCodes: count(o, 'remainingRecoveryCodes')
	};
}

export function readMe(v: unknown): SignedIn {
	return { csrfToken: text(fields(v), 'csrfToken'), user: readUser(v) };
}

export function readLogin(v: unknown): LoginResult {
	const o = fields(v);
	switch (o.status) {
		case 'authenticated':
			return {
				status: 'authenticated',
				csrfToken: text(o, 'csrfToken'),
				user: readUser(o.user),
				recoveryCodes: list(o.recoveryCodes ?? []).map((code) => text({ code }, 'code'))
			};
		case 'totp_required':
		case 'totp_enrollment_required':
			return { status: o.status };
		default:
			throw new ShapeError();
	}
}

export function readSetup(v: unknown): Setup {
	const secret = text(fields(v), 'secret');
	if (!/^[A-Z2-7]+$/.test(secret)) throw new ShapeError();
	return { secret };
}

export function readReview(v: unknown): DeviceReview {
	const o = fields(v);
	const purpose = o.purpose;
	const machineFingerprint = text(o, 'machineFingerprint');
	if (purpose !== 'enroll' && purpose !== 'reauth') throw new ShapeError();
	if (!/^[0-9a-f]{4}(-[0-9a-f]{4}){7}$/.test(machineFingerprint)) throw new ShapeError();
	return {
		requestId: text(o, 'requestId'),
		networkId: text(o, 'networkId'),
		networkName: text(o, 'networkName'),
		purpose,
		suggestedName: text(o, 'suggestedName', true),
		machineFingerprint,
		createdAt: time(o, 'createdAt'),
		expiresAt: time(o, 'expiresAt')
	};
}

/** Reads the result for one reviewed device and refuses one for anything else. */
export function readResult(v: unknown, review: DeviceReview): DeviceResult {
	const o = fields(v);
	const networkId = text(o, 'networkId');
	if (networkId !== review.networkId) throw new ShapeError();
	if (o.state === 'active') return { state: 'active', nodeId: text(o, 'nodeId'), networkId };
	if (o.state === 'awaitingApproval' && o.requestId === review.requestId) {
		return { state: 'awaitingApproval', requestId: review.requestId, networkId, expiresAt: time(o, 'expiresAt') };
	}
	throw new ShapeError();
}
