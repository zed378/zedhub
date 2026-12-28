/** Moves the focus to the heading of a new step, so that it is read out. */
export function takeFocus(node: HTMLElement): void {
	node.tabIndex = -1;
	node.focus();
}
