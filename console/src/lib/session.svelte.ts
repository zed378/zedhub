import { api, ApiError } from './api.ts';
import type { Failure } from './api.ts';
import type { SignedIn, User } from './types.ts';

/** One minute less than the idle limit of the controller (ADR-196, ADR-215). */
export const hideAfterMs = 29 * 60 * 1000;

export type Notice = 'ended' | 'signedOut' | 'passwordChanged';
export type Phase = 'loading' | 'signedOut' | 'signedIn' | 'hidden' | 'offline';

/**
 * Who is signed in, as the controller said last. Nothing here is stored, and
 * the controller checks every request by itself.
 */
export class Session {
	phase = $state<Phase>('loading');
	user = $state.raw<User | null>(null);
	/** Why the sign-in page shows. */
	notice = $state<Notice | null>(null);
	/** A refused action whose page went away with it. */
	refused = $state<Failure | null>(null);
	/** Grows when the account or its rights change, so that old views go away. */
	epoch = $state(0);

	#csrf = '';
	#lastReply = 0;
	#timer: ReturnType<typeof setTimeout> | undefined;
	#checks = 0;
	#tabs: BroadcastChannel | undefined;

	/** Starts listening to other tabs and to the page coming back. */
	start(): () => void {
		this.#tabs = new BroadcastChannel('zedhub-session');
		// The message has no content. Each tab asks the controller itself.
		this.#tabs.onmessage = () => void this.check();
		const restored = (e: PageTransitionEvent) => {
			if (e.persisted) void this.check();
		};
		// Timers stand still while a computer sleeps.
		const visible = () => {
			if (document.visibilityState === 'visible') this.#hideIfOld();
		};
		const left = () => {
			this.#checks++;
			this.#clear();
			this.phase = 'loading';
		};
		addEventListener('pageshow', restored);
		addEventListener('pagehide', left);
		document.addEventListener('visibilitychange', visible);
		return () => {
			removeEventListener('pageshow', restored);
			removeEventListener('pagehide', left);
			document.removeEventListener('visibilitychange', visible);
			clearTimeout(this.#timer);
			this.#tabs?.close();
		};
	}

	/** Asks the controller who is signed in. Shows nothing until it answers. */
	async check(): Promise<void> {
		const mine = ++this.#checks;
		const had = this.user !== null || this.phase === 'hidden';
		this.phase = 'loading';
		try {
			const me = await api.me();
			if (mine === this.#checks) this.#show(me);
		} catch (err) {
			if (mine !== this.#checks) return;
			if (err instanceof ApiError && err.failure === 'session-required') {
				this.end(had ? 'ended' : this.notice);
				return;
			}
			this.#clear();
			this.phase = 'offline';
		}
	}

	/** Takes over the result of a finished login. */
	adopt(signedIn: SignedIn): void {
		this.#checks++;
		this.#show(signedIn);
		this.#tabs?.postMessage(null);
	}

	/** Forgets the account in this tab. */
	end(notice: Notice | null): void {
		this.#checks++;
		this.#clear();
		this.notice = notice;
		this.refused = null;
		this.phase = 'signedOut';
	}

	/**
	 * Runs a request that needs the session. A reply for an account that is gone
	 * by then is dropped.
	 */
	async run<T>(request: (csrf: string) => Promise<T>): Promise<T | undefined> {
		const epoch = this.epoch;
		const current = () => epoch === this.epoch && this.phase === 'signedIn';
		try {
			const out = await request(this.#csrf);
			if (!current()) return undefined;
			this.#touch();
			return out;
		} catch (err) {
			if (!current()) return undefined;
			if (err instanceof ApiError) {
				if (err.failure === 'session-required') {
					this.end('ended');
					return undefined;
				}
				if (err.failure === 'csrf-rejected' || err.failure === 'forbidden') {
					// Another login or a role change replaced what this tab knows.
					await this.check();
					if (this.user !== null) this.refused = err.failure;
					return undefined;
				}
			}
			throw err;
		}
	}

	/** Ends the session. Throws if the controller did not confirm it. */
	async signOut(): Promise<void> {
		const csrf = this.#csrf;
		try {
			await api.logout(csrf);
		} catch (err) {
			if (!(err instanceof ApiError && err.failure === 'session-required')) throw err;
		}
		this.end('signedOut');
		this.#tabs?.postMessage(null);
	}

	/** The controller ended every session of the account with the old password. */
	passwordChanged(): void {
		this.end('passwordChanged');
		this.#tabs?.postMessage(null);
	}

	#show(next: SignedIn): void {
		const before = JSON.stringify([this.user?.userId, this.user?.roles, this.#csrf]);
		if (before !== JSON.stringify([next.user.userId, next.user.roles, next.csrfToken])) this.epoch++;
		this.user = next.user;
		this.#csrf = next.csrfToken;
		this.notice = null;
		this.phase = 'signedIn';
		this.#touch();
	}

	#clear(): void {
		if (this.user !== null) this.epoch++;
		this.user = null;
		this.#csrf = '';
		clearTimeout(this.#timer);
	}

	#touch(): void {
		this.#lastReply = Date.now();
		clearTimeout(this.#timer);
		this.#timer = setTimeout(() => this.#hideIfOld(), hideAfterMs);
	}

	#hideIfOld(): void {
		if (this.phase !== 'signedIn' || Date.now() - this.#lastReply < hideAfterMs) return;
		this.#clear();
		this.phase = 'hidden';
	}
}

export const session = new Session();
