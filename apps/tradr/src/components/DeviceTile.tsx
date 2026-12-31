import { useState } from "react";
import type { Messages } from "../i18n/en.js";
import { useMessages } from "../i18n/language.js";
import type { PeerInfo, TransferProgressPayload } from "../types.js";

export type PeerSendStatus =
	| { status: "idle" }
	| { status: "waiting" }
	| {
			status: "sending";
			fileName: string;
			progress: TransferProgressPayload | null;
	  }
	| { status: "sent" }
	| { status: "failed"; error: string };

export interface DeviceTileProps {
	peer: PeerInfo;
	isOffline?: boolean | undefined;
	brokrConfigured?: boolean | undefined;
	hasWaitingFiles: boolean;
	sendState?: PeerSendStatus | undefined;
	onTap: (peer: PeerInfo) => void;
	onOpenFolder: (peerKey: string) => void;
	onForget?: ((deviceId: string) => Promise<void>) | undefined;
}

function formatDeviceSource(sources: string[], m: Messages): string {
	if (sources.length === 0) return "";
	if (sources.includes("mdns")) {
		return m.devices.onThisNetwork;
	}
	return m.devices.byAddress;
}

export function DeviceTile({
	peer,
	isOffline,
	brokrConfigured,
	hasWaitingFiles,
	sendState,
	onTap,
	onOpenFolder,
	onForget,
}: DeviceTileProps) {
	const m = useMessages();
	const [menuOpen, setMenuOpen] = useState(false);
	const [confirmingForget, setConfirmingForget] = useState(false);
	const [forgetError, setForgetError] = useState<string | undefined>(undefined);
	const canForget = Boolean(isOffline && onForget);

	const handleConfirmForget = () => {
		if (!onForget) return;
		onForget(peer.key).catch((e: unknown) => {
			setForgetError(String(e));
			setConfirmingForget(false);
		});
	};

	const name = peer.display_name || m.common.unnamedDevice;
	const initial = (name[0] || "?").toUpperCase();
	const sourceText = formatDeviceSource(peer.sources, m);

	const isBusy =
		sendState?.status === "sending" || sendState?.status === "waiting";
	const isTappable = isOffline
		? Boolean(brokrConfigured && hasWaitingFiles)
		: true;

	const handleClick = () => {
		if (!isTappable) return;
		onTap(peer);
	};

	const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
		if (!isTappable) return;
		if (e.key === "Enter" || e.key === " ") {
			e.preventDefault();
			onTap(peer);
		}
	};

	const percent =
		sendState?.status === "sending" &&
		sendState.progress &&
		sendState.progress.total_bytes > 0
			? Math.round(
					(sendState.progress.bytes_transferred /
						sendState.progress.total_bytes) *
						100,
				)
			: 0;

	const tileClasses = [
		"device-tile",
		isOffline ? "device-tile--offline" : "",
		!isTappable ? "device-tile--not-tappable" : "",
		isBusy ? "device-tile--busy" : "",
		hasWaitingFiles && (!isOffline || brokrConfigured)
			? "device-tile--target"
			: "",
	]
		.filter(Boolean)
		.join(" ");

	return (
		// A tile that cannot be tapped is not a button at all; marking it a
		// disabled one would disable the menu button inside it too.
		// biome-ignore lint/a11y/noStaticElementInteractions: the handlers ignore taps on a tile that is not a button
		<div
			className={tileClasses}
			role={isTappable ? "button" : undefined}
			tabIndex={isTappable ? 0 : undefined}
			data-device-key={peer.key}
			onClick={handleClick}
			onKeyDown={handleKeyDown}
		>
			<span className="avatar">{initial}</span>

			<div className="device-tile-info">
				<span className="device-tile-name">{name}</span>

				{sendState?.status === "sending" ? (
					<div className="stack">
						<span className="small muted">
							{sendState.progress?.status === "preparing"
								? m.devices.preparing(sendState.fileName)
								: m.devices.sending(sendState.fileName)}
							{sendState.progress && sendState.progress.total_bytes > 0
								? ` · ${percent}%`
								: ""}
						</span>
						{sendState.progress && sendState.progress.total_bytes > 0 && (
							<div className="progress">
								<progress
									className="progress-bar"
									value={sendState.progress?.bytes_transferred ?? 0}
									max={sendState.progress?.total_bytes || 1}
								/>
							</div>
						)}
					</div>
				) : sendState?.status === "waiting" ? (
					<span className="small muted">{m.devices.waiting}</span>
				) : sendState?.status === "sent" ? (
					<span className="small success-text">
						{isOffline ? m.devices.willDeliver : m.devices.sent}
					</span>
				) : sendState?.status === "failed" ? (
					<div className="stack">
						<span className="small error-text">
							{isOffline
								? m.devices.handOverFailed
								: m.devices.sendFailed(name)}
						</span>
						<span className="small muted">
							{m.errors.detail(sendState.error)}
						</span>
					</div>
				) : isOffline ? (
					<span className="small muted device-tile-source">
						{brokrConfigured ? m.devices.offline : m.devices.offlineNoBrokr}
					</span>
				) : (
					sourceText.length > 0 && (
						<span className="small muted device-tile-source">{sourceText}</span>
					)
				)}
			</div>

			{hasWaitingFiles && (!isOffline || brokrConfigured) && (
				<span className="device-tile-affordance">
					{isOffline ? m.devices.sendLater : m.devices.send}
				</span>
			)}

			{canForget &&
				(confirmingForget ? (
					// biome-ignore lint/a11y/noStaticElementInteractions: stops taps inside the confirmation from reaching the tile
					// biome-ignore lint/a11y/useKeyWithClickEvents: the buttons inside handle the keyboard
					<div
						className="inline-form device-tile-confirm"
						onClick={(e) => e.stopPropagation()}
					>
						<span className="small">{m.devices.forgetPrompt}</span>
						<button
							type="button"
							className="btn btn--danger"
							onClick={handleConfirmForget}
						>
							{m.devices.forgetConfirm}
						</button>
						<button
							type="button"
							className="btn btn--ghost"
							onClick={() => setConfirmingForget(false)}
						>
							{m.common.cancel}
						</button>
					</div>
				) : (
					<div className="device-tile-menu">
						<button
							type="button"
							className="btn btn--ghost"
							aria-label={m.devices.actions}
							aria-expanded={menuOpen}
							onClick={(e) => {
								e.stopPropagation();
								setMenuOpen(!menuOpen);
							}}
						>
							⋯
						</button>
						{menuOpen && (
							<button
								type="button"
								className="btn btn--ghost device-tile-menu-item"
								onClick={(e) => {
									e.stopPropagation();
									setMenuOpen(false);
									setForgetError(undefined);
									setConfirmingForget(true);
								}}
							>
								{m.devices.forget}
							</button>
						)}
					</div>
				))}

			{forgetError !== undefined && (
				<span className="small error-text device-tile-error">
					{m.devices.forgetFailed(m.errors.detail(forgetError))}
				</span>
			)}

			{!isOffline && (
				<button
					type="button"
					className="btn btn--ghost"
					onClick={(e) => {
						e.stopPropagation();
						onOpenFolder(peer.key);
					}}
				>
					{m.devices.openFolder}
				</button>
			)}
		</div>
	);
}
