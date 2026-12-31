import type { Messages } from "../i18n/en.js";
import { useMessages } from "../i18n/language.js";

export interface HeaderProps {
	status: string;
	onOpenSettings: () => void;
}

function formatStatus(status: string, m: Messages): string {
	if (status === "signed_in") {
		return m.signIn.signedIn;
	}
	if (status === "signing_in") {
		return m.signIn.signingIn;
	}
	return m.signIn.signedOut;
}

export function Header({ status, onOpenSettings }: HeaderProps) {
	const m = useMessages();
	return (
		<header className="app-header">
			<div className="row">
				<h1 className="app-title">Tradr</h1>
				<span className="app-status">{formatStatus(status, m)}</span>
			</div>
			<button
				type="button"
				className="btn btn--icon"
				aria-label={m.settings.title}
				onClick={onOpenSettings}
			>
				⚙
			</button>
		</header>
	);
}
