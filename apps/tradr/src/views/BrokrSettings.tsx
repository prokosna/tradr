import { invoke } from "@tauri-apps/api/core";
import { useCallback, useEffect, useRef, useState } from "react";
import { useLanguage } from "../i18n/language.js";
import type { BrokrStatusDto } from "../types.js";

export interface BrokrSettingsProps {
	onStatusChange?: ((status: BrokrStatusDto) => void) | undefined;
}

export function BrokrSettings({ onStatusChange }: BrokrSettingsProps) {
	const { messages: m, locale } = useLanguage();
	const [status, setStatus] = useState<BrokrStatusDto | null>(null);
	const [link, setLink] = useState("");
	const [url, setUrl] = useState("");
	const [joinToken, setJoinToken] = useState("");
	const [shownLink, setShownLink] = useState<string | null>(null);
	const [copyState, setCopyState] = useState<"idle" | "copied">("idle");
	const [copyError, setCopyError] = useState<string | null>(null);
	const [actionError, setActionError] = useState<string | null>(null);
	const [isBusy, setIsBusy] = useState(false);
	const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

	useEffect(() => {
		return () => {
			if (copyTimerRef.current) {
				clearTimeout(copyTimerRef.current);
			}
		};
	}, []);

	const loadStatus = useCallback(() => {
		invoke<BrokrStatusDto>("plugin:tradr|brokr_status")
			.then((s) => {
				setStatus(s);
				onStatusChange?.(s);
			})
			.catch((e) => {
				setActionError(String(e));
			});
	}, [onStatusChange]);

	useEffect(() => {
		loadStatus();
	}, [loadStatus]);

	const handleConnect = async () => {
		const trimmedLink = link.trim();
		if (trimmedLink) {
			setIsBusy(true);
			setActionError(null);
			try {
				const updated = await invoke<BrokrStatusDto>(
					"plugin:tradr|connect_brokr_link",
					{ link: trimmedLink },
				);
				setStatus(updated);
				onStatusChange?.(updated);
				setLink("");
			} catch (e) {
				setActionError(String(e));
			} finally {
				setIsBusy(false);
			}
			return;
		}

		if (!url.trim() || !joinToken.trim()) return;
		setIsBusy(true);
		setActionError(null);
		try {
			const updated = await invoke<BrokrStatusDto>("plugin:tradr|set_brokr", {
				url: url.trim(),
				joinToken: joinToken.trim(),
			});
			setStatus(updated);
			onStatusChange?.(updated);
			setJoinToken("");
		} catch (e) {
			setActionError(String(e));
		} finally {
			setIsBusy(false);
		}
	};

	const handleToggleLink = async () => {
		if (shownLink !== null) {
			setShownLink(null);
			setCopyState("idle");
			setCopyError(null);
			if (copyTimerRef.current) {
				clearTimeout(copyTimerRef.current);
			}
			return;
		}
		setIsBusy(true);
		setActionError(null);
		try {
			const fetched = await invoke<string>("plugin:tradr|brokr_link");
			setShownLink(fetched);
			setCopyState("idle");
			setCopyError(null);
		} catch (e) {
			setActionError(String(e));
			setShownLink(null);
		} finally {
			setIsBusy(false);
		}
	};

	const handleCopyLink = () => {
		if (!shownLink) return;
		setCopyError(null);
		if (!navigator.clipboard?.writeText) {
			setCopyError(m.brokr.copyFailed);
			return;
		}
		try {
			navigator.clipboard
				.writeText(shownLink)
				.then(() => {
					setCopyState("copied");
					if (copyTimerRef.current) {
						clearTimeout(copyTimerRef.current);
					}
					copyTimerRef.current = setTimeout(() => {
						setCopyState("idle");
					}, 2000);
				})
				.catch(() => {
					setCopyError(m.brokr.copyFailed);
				});
		} catch {
			setCopyError(m.brokr.copyFailed);
		}
	};

	const handleCheckNow = async () => {
		setIsBusy(true);
		setActionError(null);
		try {
			await invoke<void>("plugin:tradr|collect_brokr_now");
			const updated = await invoke<BrokrStatusDto>("plugin:tradr|brokr_status");
			setStatus(updated);
			onStatusChange?.(updated);
		} catch (e) {
			setActionError(String(e));
		} finally {
			setIsBusy(false);
		}
	};

	const handleDisconnect = async () => {
		setIsBusy(true);
		setActionError(null);
		try {
			await invoke<void>("plugin:tradr|clear_brokr");
			const updated: BrokrStatusDto = {
				configured: false,
				url: null,
				last_pass: null,
				delivered: 0,
				refused: 0,
				last_error: null,
			};
			setStatus(updated);
			onStatusChange?.(updated);
			setShownLink(null);
			setCopyState("idle");
			setCopyError(null);
			if (copyTimerRef.current) {
				clearTimeout(copyTimerRef.current);
			}
		} catch (e) {
			setActionError(String(e));
		} finally {
			setIsBusy(false);
		}
	};

	const lastCheckedText =
		status?.last_pass !== null && status?.last_pass !== undefined
			? m.brokr.lastChecked(
					new Date(status.last_pass * 1000).toLocaleTimeString(locale, {
						hour: "numeric",
						minute: "2-digit",
					}),
				)
			: m.brokr.notChecked;

	return (
		<div className="stack">
			<p className="muted">{m.brokr.help}</p>

			{!status?.configured ? (
				<div className="stack">
					<label className="field">
						<span className="small">{m.brokr.link}</span>
						<input
							type="password"
							className="input"
							value={link}
							onChange={(e) => setLink(e.target.value)}
							placeholder="tradr://brokr?url=...&token=..."
						/>
					</label>
					<div>
						<button
							type="button"
							className="btn btn--primary"
							onClick={handleConnect}
							disabled={isBusy}
						>
							{m.brokr.connect}
						</button>
					</div>
					<details className="brokr-manual">
						<summary>{m.brokr.manual}</summary>
						<div className="stack">
							<label className="field">
								<span className="small">{m.brokr.address}</span>
								<input
									type="text"
									className="input"
									value={url}
									onChange={(e) => setUrl(e.target.value)}
									placeholder="http://192.168.1.50:8080"
								/>
							</label>
							<label className="field">
								<span className="small">{m.brokr.joinToken}</span>
								<input
									type="password"
									className="input"
									value={joinToken}
									onChange={(e) => setJoinToken(e.target.value)}
								/>
							</label>
						</div>
					</details>
				</div>
			) : (
				<div className="stack">
					<div className="row brokr-settings-row">
						<div className="stack">
							<strong>{status.url}</strong>
							<span className="muted small">{lastCheckedText}</span>
						</div>
						<div className="row">
							<button
								type="button"
								className="btn"
								onClick={handleCheckNow}
								disabled={isBusy}
							>
								{m.brokr.checkNow}
							</button>
							<button
								type="button"
								className="btn"
								onClick={handleDisconnect}
								disabled={isBusy}
							>
								{m.brokr.disconnect}
							</button>
							<button
								type="button"
								className="btn"
								onClick={handleToggleLink}
								disabled={isBusy}
							>
								{shownLink !== null ? m.brokr.hideLink : m.brokr.showLink}
							</button>
						</div>
					</div>

					{shownLink !== null && (
						<div className="stack">
							<div className="brokr-link-row">
								<input
									type="text"
									readOnly
									className="input"
									aria-label={m.brokr.link}
									value={shownLink}
								/>
								<button type="button" className="btn" onClick={handleCopyLink}>
									{copyState === "copied" ? m.common.copied : m.brokr.copy}
								</button>
							</div>
							{copyError && <p className="error-text">{copyError}</p>}
							<p className="small muted">{m.brokr.linkWarning}</p>
						</div>
					)}

					{status.refused > 0 && (
						<p className="small muted">{m.brokr.refused(status.refused)}</p>
					)}

					{status.last_error && (
						<div className="stack">
							<p className="error-text">{m.brokr.checkFailed}</p>
							<p className="small muted">
								{m.errors.detail(status.last_error)}
							</p>
						</div>
					)}
				</div>
			)}

			{actionError && (
				<p className="error-text">{m.errors.alone(actionError)}</p>
			)}
		</div>
	);
}
