import type { SignInUiState } from "../App.js";
import { useMessages } from "../i18n/language.js";
import { SwitchConfirm } from "./SwitchConfirm.js";

export interface SignInCardProps {
	signIn: SignInUiState;
	onSignIn: () => void;
	onConfirmSwitch: () => void;
	onCancelSwitch: () => void;
}

export function SignInCard({
	signIn,
	onSignIn,
	onConfirmSwitch,
	onCancelSwitch,
}: SignInCardProps) {
	const m = useMessages();
	return (
		<section className="card stack home-sign-in">
			<h2 className="card-title">{m.signIn.title}</h2>
			<p className="muted">{m.signIn.why}</p>
			{signIn.status === "confirm_switch" ? (
				<SwitchConfirm
					pending={signIn}
					onConfirm={onConfirmSwitch}
					onCancel={onCancelSwitch}
				/>
			) : (
				<div>
					<button
						type="button"
						className="btn btn--primary"
						onClick={onSignIn}
						disabled={signIn.status === "signing_in"}
					>
						{signIn.status === "signing_in"
							? m.signIn.signingIn
							: m.signIn.button}
					</button>
				</div>
			)}
			{signIn.status === "failed" && (
				<p className="error-text">
					{m.signIn.failed(m.errors.detail(signIn.message))}
				</p>
			)}
		</section>
	);
}
