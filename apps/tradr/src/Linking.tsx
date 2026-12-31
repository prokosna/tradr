import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { QRCodeSVG } from "qrcode.react";
import {
	type ChangeEvent,
	useCallback,
	useEffect,
	useRef,
	useState,
} from "react";
import type { Messages } from "./i18n/en.js";
import { useLanguage, useMessages } from "./i18n/language.js";
import type {
	LinkDto,
	LinkInviteDto,
	LinkInvitePreviewDto,
	LinkProposalDto,
	LinkReplyDto,
} from "./types.js";

type InviteState =
	| { status: "idle" }
	| { status: "loading" }
	| { status: "loaded"; invite: LinkInviteDto }
	| { status: "error"; message: string };

type ProposalState =
	| { status: "idle" }
	| { status: "loading" }
	| { status: "loaded"; proposal: LinkProposalDto }
	| { status: "answering"; proposal: LinkProposalDto }
	| { status: "error"; message: string };

type LinksState =
	| { status: "loading" }
	| { status: "loaded"; links: LinkDto[] }
	| { status: "error"; message: string };

type RemoveState =
	| { status: "idle" }
	| { status: "removing"; linkId: string }
	| { status: "error"; message: string };

type ReplyState =
	| { status: "idle" }
	| { status: "previewing" }
	| { status: "previewed"; blob: string; preview: LinkInvitePreviewDto }
	| { status: "replying"; blob: string; preview: LinkInvitePreviewDto }
	| { status: "done"; outcome: LinkReplyDto }
	| { status: "error"; message: string };

function declineReasonText(reason: string | null, m: Messages): string {
	switch (reason) {
		case "invite-expired":
			return m.linking.declinedExpired;
		case "verification-failed":
			return m.linking.declinedUnverified;
		default:
			return m.linking.declined;
	}
}

const WORD_SLOTS = [
	"w0",
	"w1",
	"w2",
	"w3",
	"w4",
	"w5",
	"w6",
	"w7",
	"w8",
	"w9",
	"w10",
	"w11",
];

function TwelveWords({ words }: { words: string[] }) {
	return (
		<div className="words">
			{WORD_SLOTS.map((slot, i) => (
				<span key={slot}>{words[i] || ""}</span>
			))}
		</div>
	);
}

function LinkReplier({ onLinked }: { onLinked: () => void }) {
	const m = useMessages();
	const [state, setState] = useState<ReplyState>({ status: "idle" });
	const [blobText, setBlobText] = useState("");

	const handleBlobChange = useCallback(
		(e: ChangeEvent<HTMLTextAreaElement>) => {
			setBlobText(e.target.value);
			// The preview must never stand beside changed text (docs/11).
			setState((prev) => (prev.status === "idle" ? prev : { status: "idle" }));
		},
		[],
	);

	const handleCheckInvite = useCallback(() => {
		const blob = blobText;
		setState({ status: "previewing" });
		invoke<LinkInvitePreviewDto>("plugin:tradr|preview_link_invite", {
			blob,
		})
			.then((preview) => {
				setState({ status: "previewed", blob, preview });
			})
			.catch((e) => {
				setState({ status: "error", message: String(e) });
			});
	}, [blobText]);

	const handleSendReply = useCallback(() => {
		if (state.status !== "previewed") return;
		const { blob, preview } = state;
		setState({ status: "replying", blob, preview });
		// The reply must carry the blob the pause previewed, never the
		// textarea's current value -- that is the whole of DCR-078 (docs/11).
		invoke<LinkReplyDto>("plugin:tradr|reply_to_link_invite", { blob })
			.then((outcome) => {
				setState({ status: "done", outcome });
				if (outcome.linked) {
					onLinked();
				}
			})
			.catch((e) => {
				setState({ status: "error", message: String(e) });
			});
	}, [state, onLinked]);

	const pause =
		state.status === "previewed" || state.status === "replying"
			? state.preview
			: null;

	return (
		<div className="stack">
			<h3>{m.linking.joinTitle}</h3>
			<label className="field">
				<span className="small">{m.linking.pasteCode}</span>
				<textarea
					rows={4}
					className="input"
					placeholder={m.linking.pasteCode}
					value={blobText}
					onChange={handleBlobChange}
					disabled={
						state.status === "previewing" || state.status === "replying"
					}
				/>
			</label>
			<div>
				<button
					type="button"
					className="btn"
					onClick={handleCheckInvite}
					disabled={
						blobText.trim().length === 0 ||
						state.status === "previewing" ||
						state.status === "replying"
					}
				>
					{state.status === "previewing"
						? m.linking.checking
						: m.linking.checkCode}
				</button>
			</div>
			{pause && (
				<div className="stack">
					<p className="small muted">{m.linking.wordsOtherScreen}</p>
					<TwelveWords words={pause.peer_fingerprint} />
					{pause.expired && (
						<p className="error-text">{m.linking.looksExpired}</p>
					)}
					{state.status === "previewed" && (
						<div>
							<button
								type="button"
								className="btn btn--primary"
								onClick={handleSendReply}
							>
								{m.linking.linkAccounts}
							</button>
						</div>
					)}
					{state.status === "replying" && (
						<p className="muted">{m.linking.linking}</p>
					)}
				</div>
			)}
			{state.status === "done" && (
				<div className="stack">
					{state.outcome.linked ? (
						<p className="success-text">{m.linking.linked}</p>
					) : (
						<p className="error-text">
							{declineReasonText(state.outcome.decline_reason, m)}
						</p>
					)}
				</div>
			)}
			{state.status === "error" && (
				<p className="error-text">{m.errors.alone(state.message)}</p>
			)}
		</div>
	);
}

export function Linking() {
	const { messages: m, locale } = useLanguage();
	const [inviteState, setInviteState] = useState<InviteState>({
		status: "idle",
	});
	const [copyStatus, setCopyStatus] = useState<"idle" | "copied">("idle");
	const [copyFailed, setCopyFailed] = useState(false);
	const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	const [proposalState, setProposalState] = useState<ProposalState>({
		status: "idle",
	});
	const [linksState, setLinksState] = useState<LinksState>({
		status: "loading",
	});
	const [removeState, setRemoveState] = useState<RemoveState>({
		status: "idle",
	});
	const [toggleErrors, setToggleErrors] = useState<Record<string, string>>({});

	useEffect(() => {
		return () => {
			if (copyTimerRef.current) {
				clearTimeout(copyTimerRef.current);
			}
		};
	}, []);

	const fetchLinks = useCallback(() => {
		invoke<LinkDto[]>("plugin:tradr|list_links")
			.then((links) => {
				setLinksState({ status: "loaded", links });
			})
			.catch((e) => {
				setLinksState({ status: "error", message: String(e) });
			});
	}, []);

	useEffect(() => {
		let unlistenProposal: UnlistenFn | undefined;
		let cancelled = false;

		listen<LinkProposalDto>("link-proposal", (event) => {
			// The exchange already took the invite out of the window.
			setInviteState({ status: "idle" });
			setProposalState({ status: "loaded", proposal: event.payload });
		}).then((unlisten) => {
			if (cancelled) {
				unlisten();
			} else {
				unlistenProposal = unlisten;
			}
		});

		invoke<LinkProposalDto | null>("plugin:tradr|pending_link_proposal")
			.then((pending) => {
				if (cancelled) return;
				if (pending) {
					// The exchange already took the invite out of the window.
					setInviteState({ status: "idle" });
					setProposalState({ status: "loaded", proposal: pending });
				}
			})
			.catch((e) => {
				if (cancelled) return;
				setProposalState({ status: "error", message: String(e) });
			});

		fetchLinks();

		return () => {
			cancelled = true;
			if (unlistenProposal) {
				unlistenProposal();
			}
		};
	}, [fetchLinks]);

	const handleOpenInvite = useCallback(() => {
		setInviteState({ status: "loading" });
		setCopyStatus("idle");
		setCopyFailed(false);
		invoke<LinkInviteDto>("plugin:tradr|open_link_invite")
			.then((invite) => {
				setInviteState({ status: "loaded", invite });
			})
			.catch((e) => {
				setInviteState({ status: "error", message: String(e) });
			});
	}, []);

	const handleCopyCode = useCallback(() => {
		if (inviteState.status !== "loaded") return;
		setCopyFailed(false);
		if (!navigator.clipboard?.writeText) {
			setCopyFailed(true);
			return;
		}
		try {
			navigator.clipboard
				.writeText(inviteState.invite.blob)
				.then(() => {
					setCopyStatus("copied");
					if (copyTimerRef.current) {
						clearTimeout(copyTimerRef.current);
					}
					copyTimerRef.current = setTimeout(() => {
						setCopyStatus("idle");
					}, 2000);
				})
				.catch(() => {
					setCopyFailed(true);
				});
		} catch {
			setCopyFailed(true);
		}
	}, [inviteState]);

	const handleApprove = useCallback(() => {
		if (proposalState.status !== "loaded") {
			return;
		}
		const { proposal } = proposalState;
		setProposalState({ status: "answering", proposal });
		invoke("plugin:tradr|approve_link", { linkId: proposal.link_id })
			.then(() => {
				setProposalState({ status: "idle" });
				fetchLinks();
			})
			.catch((e) => {
				setProposalState({ status: "error", message: String(e) });
			});
	}, [fetchLinks, proposalState]);

	const handleDecline = useCallback(() => {
		if (proposalState.status !== "loaded") {
			return;
		}
		const { proposal } = proposalState;
		setProposalState({ status: "answering", proposal });
		invoke("plugin:tradr|decline_link", { linkId: proposal.link_id })
			.then(() => {
				setProposalState({ status: "idle" });
			})
			.catch((e) => {
				setProposalState({ status: "error", message: String(e) });
			});
	}, [proposalState]);

	const handleRemove = useCallback(
		(linkId: string) => {
			setRemoveState({ status: "removing", linkId });
			invoke("plugin:tradr|remove_link", { linkId })
				.then(() => {
					setRemoveState({ status: "idle" });
					fetchLinks();
				})
				.catch((e) => {
					setRemoveState({ status: "error", message: String(e) });
				});
		},
		[fetchLinks],
	);

	const handleFullAccessToggle = useCallback(
		(linkId: string, allowed: boolean) => {
			setToggleErrors((prev) => {
				const next = { ...prev };
				delete next[linkId];
				return next;
			});
			invoke("plugin:tradr|set_link_full_access", { linkId, allowed })
				.then(() => {
					fetchLinks();
				})
				.catch((e) => {
					setToggleErrors((prev) => ({
						...prev,
						[linkId]: String(e),
					}));
				});
		},
		[fetchLinks],
	);

	return (
		<div className="stack">
			<div className="stack">
				<div>
					<button
						type="button"
						className="btn btn--primary"
						onClick={handleOpenInvite}
						disabled={inviteState.status === "loading"}
					>
						{inviteState.status === "loading"
							? m.linking.inviting
							: m.linking.invite}
					</button>
				</div>
				{inviteState.status === "error" && (
					<p className="error-text">{m.errors.alone(inviteState.message)}</p>
				)}
				{inviteState.status === "loaded" && (
					<div className="stack">
						<div className="qr">
							{inviteState.invite.blob.length <= 2953 ? (
								// docs/11: QR byte mode holds 2953 bytes at error-correction level L.
								<QRCodeSVG
									value={inviteState.invite.blob}
									level="L"
									size={320}
								/>
							) : (
								<p className="muted">{m.linking.tooLargeForQr}</p>
							)}
						</div>
						<p className="muted">{m.linking.scanOrCopy}</p>
						<div className="code-box">
							<textarea
								readOnly
								rows={4}
								className="input"
								value={inviteState.invite.blob}
							/>
							<div>
								<button type="button" className="btn" onClick={handleCopyCode}>
									{copyStatus === "copied"
										? m.common.copied
										: m.linking.copyCode}
								</button>
							</div>
							{copyFailed && (
								<p className="error-text">{m.linking.copyFailed}</p>
							)}
						</div>
						<div className="stack">
							<p className="small muted">{m.linking.wordsOther}</p>
							<TwelveWords words={inviteState.invite.fingerprint} />
						</div>
						<p className="small muted">{m.linking.inviteOnce}</p>
					</div>
				)}
			</div>

			<LinkReplier onLinked={fetchLinks} />

			{(proposalState.status === "loaded" ||
				proposalState.status === "answering") && (
				<div className="card stack">
					<h3 className="card-title">
						{m.linking.proposal(
							proposalState.proposal.peer_label || m.linking.anotherAccount,
						)}
					</h3>
					<div className="stack">
						<p className="small muted">{m.linking.wordsTheirs}</p>
						<TwelveWords words={proposalState.proposal.peer_fingerprint} />
					</div>
					<div className="row">
						<button
							type="button"
							className="btn btn--primary"
							onClick={handleApprove}
							disabled={proposalState.status === "answering"}
						>
							{proposalState.status === "answering"
								? m.linking.linking
								: m.linking.link}
						</button>
						<button
							type="button"
							className="btn btn--ghost"
							onClick={handleDecline}
							disabled={proposalState.status === "answering"}
						>
							{proposalState.status === "answering"
								? m.linking.declining
								: m.linking.decline}
						</button>
					</div>
				</div>
			)}
			{proposalState.status === "error" && (
				<p className="error-text">{m.errors.alone(proposalState.message)}</p>
			)}

			<div className="stack">
				{removeState.status === "error" && (
					<p className="error-text">{m.errors.alone(removeState.message)}</p>
				)}
				{linksState.status === "loading" && (
					<p className="muted">{m.linking.loading}</p>
				)}
				{linksState.status === "error" && (
					<p className="error-text">{m.errors.alone(linksState.message)}</p>
				)}
				{linksState.status === "loaded" &&
					(linksState.links.length === 0 ? (
						<p className="muted">{m.linking.none}</p>
					) : (
						<div className="list">
							{linksState.links.map((link) => {
								const isRemoving =
									removeState.status === "removing" &&
									removeState.linkId === link.link_id;
								const toggleError = toggleErrors[link.link_id];
								return (
									<div key={link.link_id} className="link-item">
										<div className="row">
											<strong>
												{link.peer_label || m.linking.linkedAccount}
											</strong>
											<span className="small muted">
												{m.linking.linkedOn(
													link.created_at
														? new Date(
																link.created_at * 1000,
															).toLocaleDateString(locale)
														: "-",
												)}
											</span>
										</div>
										<div>
											<label className="row small">
												<input
													type="checkbox"
													checked={link.full_access}
													onChange={(e) =>
														handleFullAccessToggle(
															link.link_id,
															e.target.checked,
														)
													}
												/>
												{m.linking.fullAccess}
											</label>
											{toggleError && (
												<p className="error-text small">
													{m.errors.alone(toggleError)}
												</p>
											)}
										</div>
										<div className="row">
											<button
												type="button"
												className="btn btn--ghost btn--danger"
												onClick={() => handleRemove(link.link_id)}
												disabled={isRemoving}
											>
												{isRemoving ? m.common.removing : m.common.remove}
											</button>
											<span className="small muted">{m.linking.noRecall}</span>
										</div>
									</div>
								);
							})}
						</div>
					))}
			</div>
		</div>
	);
}
