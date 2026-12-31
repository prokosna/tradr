import type { SignInUiState } from "../App.js";
import { SwitchConfirm } from "../components/SwitchConfirm.js";
import { type LanguageChoice, useLanguage } from "../i18n/language.js";
import { Linking } from "../Linking.js";
import type { BrokrStatusDto } from "../types.js";
import { About } from "./About.js";
import { Advanced } from "./Advanced.js";
import { BrokrSettings } from "./BrokrSettings.js";
import { StaticPeers } from "./StaticPeers.js";

export interface SettingsProps {
	signIn: SignInUiState;
	onSignIn: () => void;
	onConfirmSwitch: () => void;
	onCancelSwitch: () => void;
	onBack: () => void;
	onBrokrStatusChange?: ((status: BrokrStatusDto) => void) | undefined;
}

export function Settings({
	signIn,
	onSignIn,
	onConfirmSwitch,
	onCancelSwitch,
	onBack,
	onBrokrStatusChange,
}: SettingsProps) {
	const { choice, setChoice, messages: m } = useLanguage();
	return (
		<div className="card stack">
			<div className="page-header">
				<button type="button" className="btn" onClick={onBack}>
					{m.common.back}
				</button>
				<h2>{m.settings.title}</h2>
			</div>

			<section className="settings-section">
				<h2>{m.settings.account}</h2>
				{signIn.status === "signed_in" && (
					<div className="stack">
						<p>
							{signIn.outcome.email
								? m.signIn.signedInAs(signIn.outcome.email)
								: m.signIn.signedInUnknown}
						</p>
						<div>
							<button type="button" className="btn" onClick={onSignIn}>
								{m.signIn.again}
							</button>
						</div>
					</div>
				)}
				{signIn.status === "signed_out" && (
					<div className="stack">
						<p>{m.signIn.signedOutSentence}</p>
						<div>
							<button type="button" className="btn" onClick={onSignIn}>
								{m.signIn.button}
							</button>
						</div>
					</div>
				)}
				{signIn.status === "signing_in" && <p>{m.signIn.signingInGoogle}</p>}
				{signIn.status === "confirm_switch" && (
					<SwitchConfirm
						pending={signIn}
						onConfirm={onConfirmSwitch}
						onCancel={onCancelSwitch}
					/>
				)}
				{signIn.status === "failed" && (
					<div className="stack">
						<p>{m.signIn.signedOutSentence}</p>
						<p className="error-text">
							{m.signIn.failed(m.errors.detail(signIn.message))}
						</p>
						<div>
							<button type="button" className="btn" onClick={onSignIn}>
								{m.signIn.retry}
							</button>
						</div>
					</div>
				)}
			</section>

			<section className="settings-section">
				<h2>{m.settings.links}</h2>
				<Linking />
			</section>

			<section className="settings-section">
				<h2>{m.settings.staticPeers}</h2>
				<StaticPeers />
			</section>

			<section className="settings-section">
				<h2>{m.settings.brokr}</h2>
				<BrokrSettings onStatusChange={onBrokrStatusChange} />
			</section>

			<section className="settings-section">
				<h2 id="language-heading">{m.settings.language}</h2>
				<select
					className="input"
					aria-labelledby="language-heading"
					value={choice}
					onChange={(e) => setChoice(e.target.value as LanguageChoice)}
				>
					<option value="system">{m.settings.languageSystem}</option>
					<option value="en">English</option>
					<option value="ja">日本語</option>
				</select>
			</section>

			<section className="settings-section">
				<h2>{m.settings.about}</h2>
				<About />
			</section>

			<section className="settings-section">
				<details>
					<summary>{m.settings.advanced}</summary>
					<Advanced signedIn={signIn.status === "signed_in"} />
				</details>
			</section>
		</div>
	);
}
