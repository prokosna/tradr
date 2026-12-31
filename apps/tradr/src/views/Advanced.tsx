import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { useMessages } from "../i18n/language.js";
import type {
	AttestationBundle,
	DeviceIdentitySnapshot,
	VerifiedPeer,
} from "../types.js";

type IdentityLoadState =
	| { status: "loading" }
	| { status: "loaded"; snapshot: DeviceIdentitySnapshot }
	| { status: "error"; message: string };

type BundleLoadState =
	| { status: "idle" }
	| { status: "loading" }
	| { status: "loaded"; bundle: AttestationBundle }
	| { status: "error"; message: string };

type PeerVerifyState =
	| { status: "idle" }
	| { status: "verifying" }
	| { status: "verified"; peer: VerifiedPeer }
	| { status: "error"; message: string };

export interface AdvancedProps {
	signedIn?: boolean;
}

export function Advanced({ signedIn = false }: AdvancedProps) {
	const m = useMessages();
	const [identity, setIdentity] = useState<IdentityLoadState>({
		status: "loading",
	});
	const [bundle, setBundle] = useState<BundleLoadState>({ status: "idle" });
	const [peerInput, setPeerInput] = useState("");
	const [peerVerify, setPeerVerify] = useState<PeerVerifyState>({
		status: "idle",
	});

	useEffect(() => {
		invoke<DeviceIdentitySnapshot>("plugin:tradr|device_identity").then(
			(snapshot) => setIdentity({ status: "loaded", snapshot }),
			(error) => setIdentity({ status: "error", message: String(error) }),
		);
	}, []);

	const showBundle = () => {
		setBundle({ status: "loading" });
		invoke<AttestationBundle>("plugin:tradr|attestation_bundle").then(
			(loadedBundle) => setBundle({ status: "loaded", bundle: loadedBundle }),
			(error) => setBundle({ status: "error", message: String(error) }),
		);
	};

	const verifyPeer = () => {
		setPeerVerify({ status: "verifying" });
		invoke<VerifiedPeer>("plugin:tradr|verify_peer_attestation", {
			bundle: peerInput,
		}).then(
			(peer) => setPeerVerify({ status: "verified", peer }),
			(error) => setPeerVerify({ status: "error", message: String(error) }),
		);
	};

	return (
		<div className="stack">
			{identity.status === "loading" && <p>{m.advanced.loading}</p>}
			{identity.status === "error" && (
				<p className="error-text">
					{m.advanced.keyStoreFailed(identity.message)}
				</p>
			)}
			{identity.status === "loaded" && (
				<p>
					{m.advanced.identity(
						identity.snapshot.device_id,
						identity.snapshot.reason
							? `${identity.snapshot.backing} (${identity.snapshot.reason})`
							: identity.snapshot.backing,
						identity.snapshot.storage,
					)}
				</p>
			)}

			{signedIn && (
				<div className="stack">
					<h3>{m.advanced.attestation}</h3>
					<p>{m.advanced.attestationHelp}</p>
					<div>
						<button type="button" className="btn" onClick={showBundle}>
							{m.advanced.show}
						</button>
					</div>
					{bundle.status === "loading" && <p>{m.common.loading}</p>}
					{bundle.status === "error" && (
						<p className="error-text">
							{m.advanced.bundleFailed(m.errors.detail(bundle.message))}
						</p>
					)}
					{bundle.status === "loaded" && (
						<textarea
							className="input"
							readOnly
							rows={6}
							cols={80}
							value={JSON.stringify(bundle.bundle)}
						/>
					)}
				</div>
			)}

			<div className="stack">
				<h3>{m.advanced.verifyTitle}</h3>
				<textarea
					className="input"
					rows={6}
					cols={80}
					placeholder={m.advanced.verifyPlaceholder}
					value={peerInput}
					onChange={(event) => setPeerInput(event.target.value)}
				/>
				<div>
					<button
						type="button"
						className="btn"
						onClick={verifyPeer}
						disabled={peerVerify.status === "verifying"}
					>
						{m.advanced.verify}
					</button>
				</div>
				{peerVerify.status === "verifying" && <p>{m.advanced.verifying}</p>}
				{peerVerify.status === "error" && (
					<p className="error-text">
						{m.advanced.verifyFailed(peerVerify.message)}
					</p>
				)}
				{peerVerify.status === "verified" && (
					<p>
						{m.advanced.verified(peerVerify.peer.account, peerVerify.peer.tier)}
					</p>
				)}
			</div>
		</div>
	);
}
