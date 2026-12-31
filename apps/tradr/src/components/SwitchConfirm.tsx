import type { SignInUiState } from "../App.js";
import { useMessages } from "../i18n/language.js";

export type SwitchPending = Extract<
	SignInUiState,
	{ status: "confirm_switch" }
>;

export interface SwitchConfirmProps {
	pending: SwitchPending;
	onConfirm: () => void;
	onCancel: () => void;
}

export function SwitchConfirm({
	pending,
	onConfirm,
	onCancel,
}: SwitchConfirmProps) {
	const m = useMessages();
	const items: string[] = [];
	if (pending.links > 0) {
		items.push(m.switchAccount.links(pending.links));
	}
	if (pending.brokr) {
		items.push(m.switchAccount.brokr);
	}
	if (pending.knownDevices > 0) {
		items.push(m.switchAccount.knownDevices(pending.knownDevices));
	}
	return (
		<div className="stack">
			{items.length > 0 ? (
				<div>
					<p>{m.switchAccount.removes}</p>
					<ul>
						{items.map((item) => (
							<li key={item}>{item}</li>
						))}
					</ul>
				</div>
			) : (
				<p>{m.switchAccount.different}</p>
			)}
			<div className="inline-form">
				<button type="button" className="btn btn--danger" onClick={onConfirm}>
					{m.switchAccount.confirm}
				</button>
				<button type="button" className="btn btn--ghost" onClick={onCancel}>
					{m.switchAccount.keep}
				</button>
			</div>
		</div>
	);
}
