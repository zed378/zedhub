import type { ApiError } from '../api.ts';
import { en } from './en.ts';
import type { Catalog, Key } from './en.ts';
import { id } from './id.ts';

export type Locale = 'en' | 'id';

const catalogs: Record<Locale, Catalog> = { en, id };

/** Picks the first language of the browser that the console has. */
export function matchLocale(languages: readonly string[]): Locale {
	for (const tag of languages) {
		const language = tag.toLowerCase().split('-')[0];
		if (language === 'en') return 'en';
		// Browsers used "in" for Indonesian before the code changed to "id".
		if (language === 'id' || language === 'in') return 'id';
	}
	return 'en';
}

export function format(text: string, values: Record<string, string> = {}): string {
	return text.replaceAll(/\{(\w+)\}/g, (whole, name: string) => values[name] ?? whole);
}

class I18n {
	// Not stored: the choice lasts as long as the page (ADR-215).
	locale = $state<Locale>('en');

	t = (key: Key, values?: Record<string, string>): string => format(catalogs[this.locale][key], values);

	role = (role: string): string => {
		const key = `role.${role}`;
		return key in en ? this.t(key as Key) : role;
	};

	time = (at: Date): string =>
		new Intl.DateTimeFormat(this.locale, { dateStyle: 'medium', timeStyle: 'short' }).format(at);

	wait = (seconds: number): string => {
		const minutes = seconds >= 90;
		return new Intl.NumberFormat(this.locale, {
			style: 'unit',
			unit: minutes ? 'minute' : 'second',
			unitDisplay: 'long'
		}).format(minutes ? Math.ceil(seconds / 60) : seconds);
	};

	/** A time span in days, or in hours if it is short. */
	duration = (seconds: number): string => {
		const days = seconds >= 172_800;
		return new Intl.NumberFormat(this.locale, {
			style: 'unit',
			unit: days ? 'day' : 'hour',
			unitDisplay: 'long',
			maximumFractionDigits: 1
		}).format(seconds / (days ? 86_400 : 3_600));
	};

	/** Explains a failure without any text from the controller. */
	error = (err: ApiError): string => {
		switch (err.failure) {
			case 'rate-limited':
				return err.retryAfter === undefined
					? this.t('error.rate-limited-soon')
					: this.t('error.rate-limited', { wait: this.wait(err.retryAfter) });
			case 'internal':
			case 'overloaded':
				return this.t('error.unavailable');
			case 'session-required':
				return this.t('login.ended');
			case 'not-found':
			case 'invalid-request':
			case 'totp-already-enabled':
			case 'fingerprint-mismatch':
				return this.t('error.conflict');
			case 'idempotency-mismatch':
			case 'invalid-query':
				return this.t('error.unexpected');
			default:
				return this.t(`error.${err.failure}`);
		}
	};
}

export const i18n = new I18n();
