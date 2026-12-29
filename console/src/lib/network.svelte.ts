import { createContext } from 'svelte';
import type { Loaded } from './loaded.svelte.ts';
import type { Network, Versioned } from './manage.ts';

/** The network of the address, for all pages below it. */
export const [networkOf, setNetwork] = createContext<Loaded<Versioned<Network>>>();
