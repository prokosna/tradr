import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import type { Messages } from "../i18n/en.js";
import { useLanguage } from "../i18n/language.js";
import type { PeerInfo, ReceivedRow } from "../types.js";

/** Props for the received files history card. */
export interface ReceivedCardProps {
	items: ReceivedRow[];
	error: string | null;
	peers: PeerInfo[];
	onReload: () => void;
}

type FolderLoadState =
	| { status: "loading" }
	| { status: "loaded"; path: string | null | undefined }
	| { status: "error"; message: string };

function formatMeta(
	row: ReceivedRow,
	peers: PeerInfo[],
	m: Messages,
	locale: string,
): string {
	const peer = peers.find((p) => p.device_id === row.device_id);
	const deviceName =
		row.device_name || peer?.display_name || m.received.anotherDevice;

	const receivedDate = new Date(row.received_at * 1000);
	const now = new Date();
	const isSameDay =
		receivedDate.getFullYear() === now.getFullYear() &&
		receivedDate.getMonth() === now.getMonth() &&
		receivedDate.getDate() === now.getDate();

	const whenStr = isSameDay
		? receivedDate.toLocaleTimeString(locale, {
				hour: "numeric",
				minute: "2-digit",
			})
		: receivedDate.toLocaleDateString(locale);

	return row.how === "downloaded"
		? m.received.downloadedFrom(deviceName, whenStr)
		: m.received.sentFrom(deviceName, whenStr);
}

const ACTION_DEFS = [
	{ key: "open", cmd: "plugin:tradr|open_received" },
	{
		key: "reveal",
		cmd: "plugin:tradr|reveal_received",
	},
	{ key: "share", cmd: "plugin:tradr|share_received" },
] as const;

/** Renders arrived files history and folder destination. */
export function ReceivedCard({
	items,
	error,
	peers,
	onReload,
}: ReceivedCardProps) {
	const { messages: m, locale } = useLanguage();
	const [folder, setFolder] = useState<FolderLoadState>({
		status: "loading",
	});
	const [showAll, setShowAll] = useState(false);
	const [confirmingClear, setConfirmingClear] = useState(false);
	const [clearError, setClearError] = useState<string | null>(null);
	const [isClearing, setIsClearing] = useState(false);
	const [actions, setActions] = useState<string[]>([]);
	const [actionsError, setActionsError] = useState<string | null>(null);
	const [pendingRowIds, setPendingRowIds] = useState<Record<number, boolean>>(
		{},
	);
	const [rowErrors, setRowErrors] = useState<Record<number, string>>({});

	useEffect(() => {
		invoke<string[]>("plugin:tradr|received_actions").then(
			(offered) => {
				setActions(Array.isArray(offered) ? offered : []);
				setActionsError(null);
			},
			(err) => {
				setActions([]);
				const message =
					typeof err === "string"
						? err
						: err instanceof Error
							? err.message
							: String(err);
				setActionsError(message);
			},
		);
	}, []);

	useEffect(() => {
		invoke<string | null | undefined>("plugin:tradr|receive_folder").then(
			(path) => setFolder({ status: "loaded", path }),
			(folderError) =>
				setFolder({ status: "error", message: String(folderError) }),
		);
	}, []);

	const handleStartClear = () => {
		setClearError(null);
		setConfirmingClear(true);
	};

	const handleCancelClear = () => {
		setConfirmingClear(false);
		setClearError(null);
	};

	const handleConfirmClear = async () => {
		setClearError(null);
		setIsClearing(true);
		try {
			await invoke("plugin:tradr|clear_received_history");
			setConfirmingClear(false);
			onReload();
		} catch (err) {
			setClearError(String(err));
		} finally {
			setIsClearing(false);
		}
	};

	const handleRowAction = async (rowId: number, cmd: string) => {
		setRowErrors((prev) => {
			if (!prev[rowId]) {
				return prev;
			}
			const next = { ...prev };
			delete next[rowId];
			return next;
		});
		setPendingRowIds((prev) => ({ ...prev, [rowId]: true }));
		try {
			await invoke(cmd, { id: rowId });
		} catch (err) {
			const message =
				typeof err === "string"
					? err
					: err instanceof Error
						? err.message
						: String(err);
			setRowErrors((prev) => ({ ...prev, [rowId]: message }));
		} finally {
			setPendingRowIds((prev) => {
				const next = { ...prev };
				delete next[rowId];
				return next;
			});
		}
	};

	const canClear = items.length > 0 || error !== null;
	const visibleItems = showAll ? items : items.slice(0, 50);
	const offeredActions = ACTION_DEFS.filter((def) => actions.includes(def.key));

	return (
		<section className="card stack home-received">
			<div className="card-header">
				<h2 className="card-title">{m.received.title}</h2>
				{canClear ? (
					confirmingClear ? (
						<div className="inline-form file-delete-confirm">
							<span className="file-delete-prompt">
								{m.received.clearPrompt}
							</span>
							<button
								type="button"
								className="btn btn--danger"
								onClick={handleConfirmClear}
								disabled={isClearing}
							>
								{m.common.clear}
							</button>
							<button
								type="button"
								className="btn btn--ghost"
								onClick={handleCancelClear}
								disabled={isClearing}
							>
								{m.common.cancel}
							</button>
						</div>
					) : (
						<button
							type="button"
							className="btn btn--ghost"
							onClick={handleStartClear}
							disabled={isClearing}
						>
							{m.common.clear}
						</button>
					)
				) : null}
			</div>

			{folder.status === "loaded" && folder.path ? (
				<p className="muted received-folder">
					{m.received.savedIn(folder.path)}
				</p>
			) : null}
			{folder.status === "error" ? (
				<p className="error-text received-folder">
					{m.received.folderUnknown(folder.message)}
				</p>
			) : null}

			{clearError ? (
				<p className="error-text">{m.received.clearFailed(clearError)}</p>
			) : null}

			{error ? (
				<p className="error-text">{m.received.listUnreadable(error)}</p>
			) : items.length === 0 ? (
				<p className="muted">{m.received.empty}</p>
			) : (
				<>
					{actionsError ? (
						<p className="error-text">
							{m.received.actionsUnknown(actionsError)}
						</p>
					) : null}
					<ul className="list">
						{visibleItems.map((item) => {
							const name = item.path.split(/[/\\]/).pop() || item.path;
							const isPending = Boolean(pendingRowIds[item.id]);
							return (
								<li key={item.id} className="file-row">
									<div className="file-row-content">
										<span className="file-icon">📄</span>
										<div className="file-details">
											<span className="file-name">{name}</span>
											<span className="file-meta muted">
												{formatMeta(item, peers, m, locale)}
											</span>
										</div>
										{offeredActions.length > 0 ? (
											<div className="file-actions">
												{offeredActions.map((action) => (
													<button
														key={action.key}
														type="button"
														className="btn btn--ghost"
														onClick={() => handleRowAction(item.id, action.cmd)}
														disabled={isPending}
														aria-label={m.received.actionOn(
															m.received[action.key],
															name,
														)}
													>
														{m.received[action.key]}
													</button>
												))}
											</div>
										) : null}
									</div>
									{rowErrors[item.id] ? (
										<p className="error-text">
											{m.errors.alone(rowErrors[item.id] ?? "")}
										</p>
									) : null}
								</li>
							);
						})}
					</ul>
					{items.length > 50 && !showAll ? (
						<div>
							<button
								type="button"
								className="btn btn--ghost"
								onClick={() => setShowAll(true)}
							>
								{m.received.showAll(items.length)}
							</button>
						</div>
					) : null}
				</>
			)}
		</section>
	);
}
