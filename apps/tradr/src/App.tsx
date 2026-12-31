/// <reference types="vite/client" />
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import { useCallback, useEffect, useRef, useState } from "react";
import type { PeerSendStatus } from "./components/DeviceTile.js";
import { Header } from "./components/Header.js";
import type {
	ActiveSendInfo,
	SendError,
	StagedFile,
} from "./components/SendCard.js";
import { LanguageProvider, useMessages } from "./i18n/language.js";
import { signedInNow } from "./signInState.js";
import { subscribe } from "./subscribe.js";
import type {
	BrokrStatusDto,
	DeliveryDto,
	KnownDeviceDto,
	PeerInfo,
	ReceivedRow,
	SharedFilePayload,
	SignInOutcome,
	SignInResult,
	TransferProgressPayload,
} from "./types.js";
import { Folder } from "./views/Folder.js";
import { Home } from "./views/Home.js";
import { Settings } from "./views/Settings.js";

function payloadsToStagedFiles(files: SharedFilePayload[]): {
	staged: StagedFile[];
	refused: string[];
} {
	const staged: StagedFile[] = [];
	const refused: string[] = [];
	for (const file of files) {
		if (file.adoptedId !== null || file.cachePath !== null) {
			staged.push({
				name: file.name,
				size: file.size,
				cachePath: file.cachePath,
				adoptedId: file.adoptedId,
			});
		} else {
			refused.push(file.name);
		}
	}
	return { staged, refused };
}

export type SignInUiState =
	| { status: "signed_out" }
	| { status: "signing_in" }
	| { status: "signed_in"; outcome: SignInOutcome }
	| {
			status: "confirm_switch";
			links: number;
			knownDevices: number;
			brokr: boolean;
			previous: SignInOutcome | null;
	  }
	| { status: "failed"; message: string };

export type Route =
	| { view: "home" }
	| { view: "settings" }
	| { view: "folder"; peerKey: string };

export function parseRoute(hash: string): Route {
	const h = hash.startsWith("#") ? hash.slice(1) : hash;
	if (h === "/settings") {
		return { view: "settings" };
	}
	if (h.startsWith("/folder/")) {
		const rawKey = h.slice("/folder/".length);
		return { view: "folder", peerKey: decodeURIComponent(rawKey) };
	}
	return { view: "home" };
}

interface SendJob extends ActiveSendInfo {
	isDeferred?: boolean;
	deviceId?: string;
}

// Matches mDNS's verify timeout before instances are evicted (docs/03).
const MDNS_VERIFY_TIMEOUT_MS = 10_000;

/** The app, in the reader's language. */
export function App() {
	return (
		<LanguageProvider>
			<Shell />
		</LanguageProvider>
	);
}

function Shell() {
	const m = useMessages();
	// Read when an event arrives, so a language change does not resubscribe.
	const messagesRef = useRef(m);
	messagesRef.current = m;
	const [route, setRoute] = useState<Route>(() =>
		typeof window !== "undefined"
			? parseRoute(window.location.hash)
			: { view: "home" },
	);
	const [signIn, setSignIn] = useState<SignInUiState>({ status: "signed_out" });

	const [peers, setPeers] = useState<PeerInfo[]>([]);
	const [, setPeerListError] = useState<string | null>(null);
	const [hasLoadedPeersOnce, setHasLoadedPeersOnce] = useState(false);
	const [waitingFiles, setWaitingFiles] = useState<StagedFile[]>([]);
	const [activeSend, setActiveSend] = useState<ActiveSendInfo | null>(null);
	const [peerSendStates, setPeerSendStates] = useState<
		Record<string, PeerSendStatus>
	>({});
	const [sendError, setSendError] = useState<SendError | null>(null);
	const [progress, setProgress] = useState<TransferProgressPayload | null>(
		null,
	);
	const [isDragging, setIsDragging] = useState(false);
	const [receivedRows, setReceivedRows] = useState<ReceivedRow[]>([]);
	const [receivedError, setReceivedError] = useState<string | null>(null);

	const [knownDevices, setKnownDevices] = useState<KnownDeviceDto[]>([]);
	const [, setKnownDevicesError] = useState<string | null>(null);
	const [brokrStatus, setBrokrStatus] = useState<BrokrStatusDto | null>(null);
	const [, setBrokrStatusError] = useState<string | null>(null);
	const [deliveries, setDeliveries] = useState<DeliveryDto[]>([]);
	const [, setDeliveriesError] = useState<string | null>(null);
	const [isRefreshing, setIsRefreshing] = useState(false);
	const [refreshError, setRefreshError] = useState<string | null>(null);
	const refreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	const peerIds = new Set(
		peers.map((p) => p.device_id).filter((id) => id && id.length > 0),
	);
	for (const p of peers) {
		if (p.key) peerIds.add(p.key);
	}
	const offlineDevices = knownDevices.filter(
		(kd) => !peerIds.has(kd.device_id),
	);

	const sendQueueRef = useRef<SendJob[]>([]);
	const isSendingRef = useRef(false);
	const activeSendRef = useRef<ActiveSendInfo | null>(null);
	activeSendRef.current = activeSend;
	const peersRef = useRef<PeerInfo[]>(peers);
	peersRef.current = peers;
	const knownDevicesRef = useRef<KnownDeviceDto[]>(knownDevices);
	knownDevicesRef.current = knownDevices;
	const offlineDevicesRef = useRef<KnownDeviceDto[]>(offlineDevices);
	offlineDevicesRef.current = offlineDevices;
	const brokrStatusRef = useRef<BrokrStatusDto | null>(brokrStatus);
	brokrStatusRef.current = brokrStatus;

	const refreshDeliveriesRef = useRef<() => void>(() => {});

	const pumpRef = useRef<() => void>(() => {});

	const pump = useCallback(() => {
		if (isSendingRef.current) return;
		const nextJob = sendQueueRef.current.shift();
		if (!nextJob) {
			activeSendRef.current = null;
			setActiveSend(null);
			setProgress(null);
			return;
		}

		isSendingRef.current = true;
		activeSendRef.current = nextJob;
		setActiveSend(nextJob);
		setProgress(null);
		setPeerSendStates((prev) => {
			const updated = { ...prev };
			updated[nextJob.peerKey] = {
				status: "sending",
				fileName: nextJob.files[0]?.name ?? messagesRef.current.common.file,
				progress: null,
			};
			for (const queued of sendQueueRef.current) {
				if (queued.peerKey !== nextJob.peerKey) {
					updated[queued.peerKey] = { status: "waiting" };
				}
			}
			return updated;
		});

		const paths = nextJob.files
			.filter((f) => f.cachePath !== null)
			.map((f) => f.cachePath as string);
		const adoptedIds = nextJob.files
			.filter((f) => f.adoptedId !== null)
			.map((f) => f.adoptedId as string);

		if (nextJob.isDeferred) {
			invoke<DeliveryDto>("plugin:tradr|send_deferred", {
				deviceId: nextJob.deviceId ?? nextJob.peerKey,
				files: paths,
				adoptedIds: adoptedIds,
			})
				.then(() => {
					setWaitingFiles([]);
					setSendError(null);
					setPeerSendStates((prev) => ({
						...prev,
						[nextJob.peerKey]: { status: "sent" },
					}));
					refreshDeliveriesRef.current();
					setTimeout(() => {
						setPeerSendStates((prev) => {
							if (prev[nextJob.peerKey]?.status === "sent") {
								const copy = { ...prev };
								delete copy[nextJob.peerKey];
								return copy;
							}
							return prev;
						});
					}, 4000);
				})
				.catch((e) => {
					const msg = String(e);
					setSendError(msg);
					setPeerSendStates((prev) => ({
						...prev,
						[nextJob.peerKey]: { status: "failed", error: msg },
					}));
				})
				.finally(() => {
					isSendingRef.current = false;
					pumpRef.current();
				});
		} else {
			invoke<string[]>("plugin:tradr|send_files", {
				peerId: nextJob.peerKey,
				files: paths,
				adoptedIds: adoptedIds,
			})
				.then(() => {
					// Clears waiting files and displays sent check for 4 seconds on success.
					setWaitingFiles([]);
					setSendError(null);
					setPeerSendStates((prev) => ({
						...prev,
						[nextJob.peerKey]: { status: "sent" },
					}));
					setTimeout(() => {
						setPeerSendStates((prev) => {
							if (prev[nextJob.peerKey]?.status === "sent") {
								const copy = { ...prev };
								delete copy[nextJob.peerKey];
								return copy;
							}
							return prev;
						});
					}, 4000);
				})
				.catch((e) => {
					// Preserves waiting files for retry and reports error on failure.
					const msg = String(e);
					setSendError(msg);
					setPeerSendStates((prev) => ({
						...prev,
						[nextJob.peerKey]: { status: "failed", error: msg },
					}));
				})
				.finally(() => {
					isSendingRef.current = false;
					pumpRef.current();
				});
		}
	}, []);

	pumpRef.current = pump;

	useEffect(() => {
		const handleHashChange = () => {
			setRoute(parseRoute(window.location.hash));
		};
		window.addEventListener("hashchange", handleHashChange);
		return () => window.removeEventListener("hashchange", handleHashChange);
	}, []);

	const refreshDeliveries = useCallback(() => {
		invoke<DeliveryDto[]>("plugin:tradr|list_deliveries")
			.then((list) => {
				setDeliveries(list);
			})
			.catch((e) => {
				setDeliveriesError(String(e));
			});
	}, []);
	refreshDeliveriesRef.current = refreshDeliveries;

	useEffect(() => {
		refreshDeliveries();
		const interval = setInterval(refreshDeliveries, 60000);
		return () => clearInterval(interval);
	}, [refreshDeliveries]);

	const refreshBrokrStatus = useCallback(() => {
		invoke<BrokrStatusDto>("plugin:tradr|brokr_status")
			.then((status) => {
				setBrokrStatus(status);
			})
			.catch((e) => {
				setBrokrStatusError(String(e));
			});
	}, []);

	const refreshKnownDevices = useCallback(() => {
		invoke<KnownDeviceDto[]>("plugin:tradr|list_known_devices")
			.then((devices) => {
				setKnownDevices(devices);
			})
			.catch((e) => {
				setKnownDevicesError(String(e));
			});
	}, []);

	const handleForgetDevice = useCallback(
		async (deviceId: string) => {
			await invoke("plugin:tradr|forget_known_device", { deviceId });
			refreshKnownDevices();
		},
		[refreshKnownDevices],
	);

	useEffect(() => {
		refreshBrokrStatus();
		refreshKnownDevices();
	}, [refreshBrokrStatus, refreshKnownDevices]);

	const refreshPeers = useCallback(() => {
		invoke<PeerInfo[]>("plugin:tradr|get_peers")
			.then((list) => {
				setPeerListError(null);
				setPeers(list);
				setHasLoadedPeersOnce(true);
			})
			.catch((e) => {
				setPeerListError(String(e));
				setHasLoadedPeersOnce(true);
			});
		refreshKnownDevices();
	}, [refreshKnownDevices]);

	useEffect(() => {
		refreshPeers();
		const interval = setInterval(refreshPeers, 2000);
		return () => clearInterval(interval);
	}, [refreshPeers]);

	const handleRefresh = useCallback(() => {
		setIsRefreshing(true);
		refreshPeers();
		if (refreshTimerRef.current !== null) {
			clearTimeout(refreshTimerRef.current);
		}
		refreshTimerRef.current = setTimeout(() => {
			setIsRefreshing(false);
			refreshTimerRef.current = null;
		}, MDNS_VERIFY_TIMEOUT_MS);

		invoke<number>("plugin:tradr|refresh_peers")
			.then(() => {
				setRefreshError(null);
			})
			.catch((e) => {
				if (refreshTimerRef.current !== null) {
					clearTimeout(refreshTimerRef.current);
					refreshTimerRef.current = null;
				}
				setIsRefreshing(false);
				setRefreshError(String(e));
			});
	}, [refreshPeers]);

	useEffect(() => {
		return () => {
			if (refreshTimerRef.current !== null) {
				clearTimeout(refreshTimerRef.current);
			}
		};
	}, []);

	const refreshReceivedHistory = useCallback(() => {
		invoke<ReceivedRow[]>("plugin:tradr|received_history")
			.then((rows) => {
				setReceivedRows(rows);
				setReceivedError(null);
			})
			.catch((e) => {
				setReceivedError(String(e));
			});
	}, []);

	useEffect(() => {
		refreshReceivedHistory();
	}, [refreshReceivedHistory]);

	useEffect(() => {
		const handleVisibilityChange = () => {
			if (
				document.visibilityState === "visible" &&
				brokrStatusRef.current?.configured
			) {
				invoke<void>("plugin:tradr|collect_brokr_now").catch((e) => {
					setBrokrStatusError(String(e));
				});
			}
		};
		document.addEventListener("visibilitychange", handleVisibilityChange);
		return () => {
			document.removeEventListener("visibilitychange", handleVisibilityChange);
		};
	}, []);

	const enqueueSend = useCallback(
		(
			peerKey: string,
			filesToSend: StagedFile[],
			isDeferred?: boolean,
			deviceId?: string,
		) => {
			if (filesToSend.length === 0) return;

			const unnamed = messagesRef.current.common.unnamedDevice;
			let targetName = unnamed;
			const peer = peersRef.current.find((p) => p.key === peerKey);
			if (peer) {
				targetName = peer.display_name || unnamed;
			} else {
				const known = knownDevicesRef.current.find(
					(d) => d.device_id === peerKey,
				);
				if (known) {
					targetName = known.display_name || unnamed;
				}
			}

			const isDeferredSend =
				isDeferred ??
				offlineDevicesRef.current.some((d) => d.device_id === peerKey);

			if (isDeferredSend && !brokrStatusRef.current?.configured) {
				return;
			}

			const job: SendJob = {
				peerKey,
				targetName,
				files: [...filesToSend],
				isDeferred: isDeferredSend,
				deviceId: deviceId ?? peerKey,
			};

			sendQueueRef.current.push(job);
			if (isSendingRef.current) {
				setPeerSendStates((prev) => {
					if (prev[peerKey]?.status === "sending") {
						return prev;
					}
					return {
						...prev,
						[peerKey]: { status: "waiting" },
					};
				});
			}
			pumpRef.current();
		},
		[],
	);

	useEffect(() => {
		// Restores an active sign-in session across webview reloads.
		invoke<SignInOutcome | null>("plugin:tradr|sign_in_status").then(
			(outcome) => {
				if (outcome) {
					setSignIn({ status: "signed_in", outcome });
				}
			},
		);

		const unlistens: (() => void)[] = [];

		// Subscribes to transfer progress emitted by the composition root.
		unlistens.push(
			subscribe(
				listen<TransferProgressPayload>("transfer-progress", (event) => {
					setProgress(event.payload);
					const current = activeSendRef.current;
					if (current) {
						const fileName =
							event.payload.rel_path ||
							current.files[0]?.name ||
							messagesRef.current.common.file;
						setPeerSendStates((prev) => {
							if (prev[current.peerKey]?.status === "sending") {
								return {
									...prev,
									[current.peerKey]: {
										status: "sending",
										fileName,
										progress: event.payload,
									},
								};
							}
							return prev;
						});
					}
				}),
			),
		);

		// Subscribes to kept sign-in restoration emitted after startup.
		unlistens.push(
			subscribe(
				listen<SignInOutcome>("sign-in-restored", (event) => {
					setSignIn({ status: "signed_in", outcome: event.payload });
				}),
			),
		);

		// A share can start the app, so its files wait in the core until they are asked for.
		const takeSharedFiles = async () => {
			const files = await invoke<SharedFilePayload[]>(
				"plugin:tradr|take_shared_files",
			);
			if (files.length === 0) {
				return;
			}
			const { staged, refused } = payloadsToStagedFiles(files);
			setSendError(refused.length > 0 ? { unreadable: refused } : null);
			if (staged.length > 0) {
				setWaitingFiles(staged);
			}
		};
		unlistens.push(
			subscribe(
				listen("share-intent", takeSharedFiles).then((unlisten) => {
					takeSharedFiles();
					return unlisten;
				}),
			),
		);

		// Subscribes to files received emitted by the transfer listener.
		unlistens.push(
			subscribe(
				listen("files-received", () => {
					refreshReceivedHistory();
				}),
			),
		);

		// Subscribes to native window drag-and-drop events from Tauri.
		try {
			unlistens.push(
				subscribe(
					getCurrentWebview()
						// biome-ignore lint/suspicious/noExplicitAny: Event type not strongly typed by Tauri here
						.onDragDropEvent((event: any) => {
							if (
								event.payload.type === "enter" ||
								event.payload.type === "over"
							) {
								setIsDragging(true);
							} else if (event.payload.type === "drop") {
								setIsDragging(false);
								const paths: string[] = event.payload.paths ?? [];
								if (paths.length > 0) {
									const staged: StagedFile[] = paths.map((path) => ({
										name: path.split(/[/\\]/).pop() || path,
										cachePath: path,
										adoptedId: null,
									}));
									const pos = event.payload.position;
									let targetPeerKey: string | null = null;
									if (
										pos &&
										typeof pos.x === "number" &&
										typeof pos.y === "number"
									) {
										const dpr = window.devicePixelRatio || 1;
										const clientX = pos.x / dpr;
										const clientY = pos.y / dpr;
										const el = document.elementFromPoint(clientX, clientY);
										const tile = el?.closest("[data-device-key]");
										if (tile) {
											targetPeerKey = tile.getAttribute("data-device-key");
										}
									}
									if (targetPeerKey) {
										enqueueSend(targetPeerKey, staged);
									} else {
										setWaitingFiles(staged);
									}
								}
							} else {
								setIsDragging(false);
							}
						}),
				),
			);
		} catch {
			// Fallback remains active when running in standard browser environments.
		}

		return () => {
			for (const unlisten of unlistens) {
				unlisten();
			}
		};
	}, [enqueueSend, refreshReceivedHistory]);

	const applySignInResult = (result: SignInResult) => {
		if (result.kind === "signed_in") {
			setSignIn({ status: "signed_in", outcome: result.outcome });
		} else {
			// The previous account stays signed in until the switch is confirmed.
			invoke<SignInOutcome | null>("plugin:tradr|sign_in_status").then(
				(previous) =>
					setSignIn({
						status: "confirm_switch",
						links: result.links,
						knownDevices: result.known_devices,
						brokr: result.brokr,
						previous,
					}),
				(error) => setSignIn({ status: "failed", message: String(error) }),
			);
		}
	};

	const startSignIn = () => {
		setSignIn({ status: "signing_in" });
		invoke<SignInResult>("plugin:tradr|sign_in").then(
			applySignInResult,
			(error) => setSignIn({ status: "failed", message: String(error) }),
		);
	};

	const confirmSwitch = () => {
		setSignIn({ status: "signing_in" });
		invoke<SignInResult>("plugin:tradr|confirm_account_switch").then(
			applySignInResult,
			(error) => setSignIn({ status: "failed", message: String(error) }),
		);
	};

	const cancelSwitch = () => {
		invoke<null>("plugin:tradr|cancel_account_switch")
			.then(() => invoke<SignInOutcome | null>("plugin:tradr|sign_in_status"))
			.then(
				(outcome) =>
					setSignIn(
						outcome
							? { status: "signed_in", outcome }
							: { status: "signed_out" },
					),
				(error) => setSignIn({ status: "failed", message: String(error) }),
			);
	};

	const handleSelectFiles = async () => {
		try {
			const picked = await invoke<SharedFilePayload[] | null>(
				"plugin:tradr|pick_files_to_send",
			);
			if (picked === null) {
				const selected = await open({
					multiple: true,
				});
				setSendError(null);
				if (Array.isArray(selected) && selected.length > 0) {
					const staged: StagedFile[] = selected.map((p) => ({
						name: p.split(/[/\\]/).pop() || p,
						cachePath: p,
						adoptedId: null,
					}));
					setWaitingFiles(staged);
				}
			} else if (picked.length > 0) {
				const { staged, refused } = payloadsToStagedFiles(picked);
				if (refused.length > 0) {
					setSendError({ unreadable: refused });
				} else {
					setSendError(null);
				}
				if (staged.length > 0) {
					setWaitingFiles(staged);
				}
			}
		} catch (e) {
			setSendError(String(e));
		}
	};

	const handleHtmlDrop = (event: React.DragEvent<HTMLDivElement>) => {
		event.preventDefault();
		setIsDragging(false);
		const files = Array.from(event.dataTransfer.files);
		if (files.length > 0) {
			const staged: StagedFile[] = files.map((f) => ({
				name: f.name,
				size: f.size,
				cachePath: null,
				adoptedId: null,
			}));
			const target = event.target as HTMLElement | null;
			const tile =
				target?.closest("[data-device-key]") ??
				document
					.elementFromPoint(event.clientX, event.clientY)
					?.closest("[data-device-key]");
			const targetPeerKey = tile?.getAttribute("data-device-key");
			if (targetPeerKey) {
				enqueueSend(targetPeerKey, staged);
			} else {
				setWaitingFiles(staged);
			}
		}
	};

	const handleTileTap = (peer: PeerInfo) => {
		const isOffline = offlineDevicesRef.current.some(
			(d) => d.device_id === peer.key,
		);
		if (isOffline) {
			if (waitingFiles.length > 0 && brokrStatusRef.current?.configured) {
				enqueueSend(peer.key, waitingFiles, true, peer.device_id);
			}
			return;
		}
		if (waitingFiles.length > 0) {
			enqueueSend(peer.key, waitingFiles);
		} else {
			window.location.hash = `#/folder/${encodeURIComponent(peer.key)}`;
		}
	};

	const handleOpenFolder = (peerKey: string) => {
		window.location.hash = `#/folder/${encodeURIComponent(peerKey)}`;
	};

	const handleClearWaitingFiles = () => {
		setWaitingFiles([]);
	};

	const currentFolderPeer =
		route.view === "folder" ? peers.find((p) => p.key === route.peerKey) : null;
	const folderPeerName =
		currentFolderPeer?.display_name ||
		(route.view === "folder" ? route.peerKey : "") ||
		m.common.unnamedDevice;

	return (
		// biome-ignore lint/a11y/noStaticElementInteractions: Window shell accepts file drop across the view
		<div
			className="app"
			onDragOver={(e) => {
				e.preventDefault();
				setIsDragging(true);
			}}
			onDragLeave={() => setIsDragging(false)}
			onDrop={handleHtmlDrop}
		>
			{isDragging && (
				<div className="overlay">
					<h2>{m.common.dropToSend}</h2>
				</div>
			)}

			<Header
				status={signedInNow(signIn) ? "signed_in" : signIn.status}
				onOpenSettings={() => {
					window.location.hash = "#/settings";
				}}
			/>

			<main className="app-main">
				{route.view === "settings" ? (
					<Settings
						signIn={signIn}
						onSignIn={startSignIn}
						onConfirmSwitch={confirmSwitch}
						onCancelSwitch={cancelSwitch}
						onBack={() => {
							window.location.hash = "#/";
							refreshBrokrStatus();
						}}
						onBrokrStatusChange={setBrokrStatus}
					/>
				) : route.view === "folder" ? (
					<Folder
						peerKey={route.peerKey}
						peerName={folderPeerName}
						onBack={() => {
							window.location.hash = "#/";
						}}
					/>
				) : (
					<Home
						signIn={signIn}
						onSignIn={startSignIn}
						onConfirmSwitch={confirmSwitch}
						onCancelSwitch={cancelSwitch}
						peers={peers}
						offlineDevices={offlineDevices}
						brokrConfigured={Boolean(brokrStatus?.configured)}
						deliveries={deliveries}
						hasLoadedPeersOnce={hasLoadedPeersOnce}
						waitingFiles={waitingFiles}
						isSending={activeSend !== null}
						activeSend={activeSend}
						progress={progress}
						sendError={sendError}
						peerSendStates={peerSendStates}
						receivedRows={receivedRows}
						receivedError={receivedError}
						onReloadReceived={refreshReceivedHistory}
						onSelectFiles={handleSelectFiles}
						onClearWaitingFiles={handleClearWaitingFiles}
						onTileTap={handleTileTap}
						onOpenFolder={handleOpenFolder}
						onForgetDevice={handleForgetDevice}
						isRefreshing={isRefreshing}
						refreshError={refreshError}
						onRefresh={handleRefresh}
					/>
				)}
			</main>
		</div>
	);
}
