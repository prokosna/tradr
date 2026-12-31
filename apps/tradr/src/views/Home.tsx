import type { SignInUiState } from "../App.js";
import { DeliveriesCard } from "../components/DeliveriesCard.js";
import { DeviceTile, type PeerSendStatus } from "../components/DeviceTile.js";
import { ReceivedCard } from "../components/ReceivedCard.js";
import {
	type ActiveSendInfo,
	SendCard,
	type SendError,
	type StagedFile,
} from "../components/SendCard.js";
import { SignInCard } from "../components/SignInCard.js";
import { useMessages } from "../i18n/language.js";
import { signedInNow } from "../signInState.js";
import type {
	DeliveryDto,
	KnownDeviceDto,
	PeerInfo,
	ReceivedRow,
	TransferProgressPayload,
} from "../types.js";

export interface HomeProps {
	signIn: SignInUiState;
	onSignIn: () => void;
	onConfirmSwitch: () => void;
	onCancelSwitch: () => void;
	peers: PeerInfo[];
	offlineDevices: KnownDeviceDto[];
	brokrConfigured: boolean;
	deliveries: DeliveryDto[];
	hasLoadedPeersOnce: boolean;
	waitingFiles: StagedFile[];
	isSending: boolean;
	activeSend: ActiveSendInfo | null;
	progress: TransferProgressPayload | null;
	sendError: SendError | null;
	peerSendStates: Record<string, PeerSendStatus>;
	receivedRows: ReceivedRow[];
	receivedError: string | null;
	onReloadReceived: () => void;
	onSelectFiles: () => void;
	onClearWaitingFiles: () => void;
	onTileTap: (peer: PeerInfo) => void;
	onOpenFolder: (peerKey: string) => void;
	onForgetDevice: (deviceId: string) => Promise<void>;
	isRefreshing: boolean;
	refreshError: string | null;
	onRefresh: () => void;
}

export function Home({
	signIn,
	onSignIn,
	onConfirmSwitch,
	onCancelSwitch,
	peers,
	offlineDevices,
	brokrConfigured,
	deliveries,
	hasLoadedPeersOnce,
	waitingFiles,
	isSending,
	activeSend,
	progress,
	sendError,
	peerSendStates,
	receivedRows,
	receivedError,
	onReloadReceived,
	onSelectFiles,
	onClearWaitingFiles,
	onTileTap,
	onOpenFolder,
	onForgetDevice,
	isRefreshing,
	refreshError,
	onRefresh,
}: HomeProps) {
	const m = useMessages();
	const showSignIn = !signedInNow(signIn);
	const devicesTitle =
		waitingFiles.length > 0 ? m.devices.sendTo : m.devices.title;
	const hasNoDevices = peers.length === 0 && offlineDevices.length === 0;

	return (
		<div className="app-main--split">
			{showSignIn && (
				<SignInCard
					signIn={signIn}
					onSignIn={onSignIn}
					onConfirmSwitch={onConfirmSwitch}
					onCancelSwitch={onCancelSwitch}
				/>
			)}

			<section
				className={`card stack home-devices ${showSignIn ? "dimmed" : ""}`}
			>
				<div className="card-header">
					<h2 className="card-title">{devicesTitle}</h2>
					{!showSignIn && (
						<button
							type="button"
							className="btn btn--ghost"
							onClick={onRefresh}
							disabled={isRefreshing}
						>
							{isRefreshing ? m.devices.checking : m.devices.refresh}
						</button>
					)}
				</div>

				{refreshError ? (
					<div>
						<p className="small error-text">{m.devices.refreshFailed}</p>
						<p className="small muted">{m.errors.detail(refreshError)}</p>
					</div>
				) : null}

				{showSignIn ? (
					<p className="muted">{m.devices.afterSignIn}</p>
				) : hasNoDevices ? (
					!hasLoadedPeersOnce ? (
						<p className="muted">{m.devices.looking}</p>
					) : (
						<div className="stack">
							<p className="muted">{m.devices.none}</p>
							<div>
								<button
									type="button"
									className="btn btn--ghost"
									onClick={() => {
										window.location.hash = "#/settings";
									}}
								>
									{m.devices.addByAddress}
								</button>
							</div>
						</div>
					)
				) : (
					<div className="list">
						{peers.map((peer) => (
							<DeviceTile
								key={peer.key}
								peer={peer}
								hasWaitingFiles={waitingFiles.length > 0}
								sendState={peerSendStates[peer.key]}
								onTap={onTileTap}
								onOpenFolder={onOpenFolder}
							/>
						))}
						{offlineDevices.map((device) => {
							const offlinePeer: PeerInfo = {
								device_id: device.device_id,
								key: device.device_id,
								display_name: device.display_name,
								addresses: [],
								capabilities: 0,
								sources: [],
							};
							return (
								<DeviceTile
									key={device.device_id}
									peer={offlinePeer}
									isOffline={true}
									brokrConfigured={brokrConfigured}
									hasWaitingFiles={waitingFiles.length > 0}
									sendState={peerSendStates[device.device_id]}
									onTap={onTileTap}
									onOpenFolder={onOpenFolder}
									onForget={onForgetDevice}
								/>
							);
						})}
					</div>
				)}
			</section>

			<div className="column">
				<SendCard
					files={waitingFiles}
					isSending={isSending}
					activeSend={activeSend}
					progress={progress}
					error={sendError}
					onSelectFiles={onSelectFiles}
					onClear={onClearWaitingFiles}
				/>

				<ReceivedCard
					items={receivedRows}
					error={receivedError}
					peers={peers}
					onReload={onReloadReceived}
				/>

				<DeliveriesCard deliveries={deliveries} />
			</div>
		</div>
	);
}
