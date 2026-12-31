import { useMessages } from "../i18n/language.js";
import type { TransferProgressPayload } from "../types.js";

export interface StagedFile {
	name: string;
	size?: number;
	cachePath: string | null;
	adoptedId: string | null;
}

export interface ActiveSendInfo {
	peerKey: string;
	targetName: string;
	files: StagedFile[];
}

/** What a command answered, or the files that could not be read. */
export type SendError = string | { unreadable: string[] };

export interface SendCardProps {
	files: StagedFile[];
	isSending: boolean;
	activeSend: ActiveSendInfo | null;
	progress: TransferProgressPayload | null;
	error: SendError | null;
	onSelectFiles: () => void;
	onClear: () => void;
}

function formatBytes(bytes: number): string {
	if (bytes === 0) return "0 B";
	const k = 1024;
	const sizes = ["B", "KiB", "MiB", "GiB"];
	const i = Math.floor(Math.log(bytes) / Math.log(k));
	const formatted = (bytes / k ** i).toFixed(1);
	return `${formatted} ${sizes[i]}`;
}

export function SendCard({
	files,
	isSending,
	activeSend,
	progress,
	error,
	onSelectFiles,
	onClear,
}: SendCardProps) {
	const m = useMessages();
	const hasWaiting = files.length > 0;

	return (
		<section className="card stack home-send">
			<h2 className="card-title">{m.send.title}</h2>

			{!hasWaiting && !isSending ? (
				<div className="dropzone">
					<p className="muted">{m.send.drop}</p>
					<button
						type="button"
						className="btn btn--primary"
						onClick={onSelectFiles}
					>
						{m.send.select}
					</button>
				</div>
			) : (
				<div className="stack">
					<div className="chips">
						{files.map((file) => {
							const key =
								file.adoptedId !== null
									? `adopted-${file.adoptedId}`
									: (file.cachePath ?? file.name);
							return (
								<span key={key} className="chip">
									<span className="chip-name">{file.name}</span>
									{file.size !== undefined && file.size > 0 && (
										<span className="chip-size muted">
											{formatBytes(file.size)}
										</span>
									)}
								</span>
							);
						})}
					</div>

					<div className="row">
						<span>{m.send.fileCount(files.length)}</span>
						<button
							type="button"
							className="btn btn--ghost"
							onClick={onClear}
							disabled={isSending}
						>
							{m.common.clear}
						</button>
					</div>

					{isSending && activeSend ? (
						<div className="stack">
							<p>
								{progress?.status === "preparing"
									? m.send.preparing(activeSend.targetName)
									: m.send.sending(activeSend.targetName)}
							</p>
							{progress && (
								<div className="stack">
									<span className="small muted">
										{progress.rel_path} ·{" "}
										{progress.total_bytes > 0
											? Math.round(
													(progress.bytes_transferred / progress.total_bytes) *
														100,
												)
											: 0}
										%
									</span>
									<div className="progress">
										<progress
											className="progress-bar"
											value={progress.bytes_transferred}
											max={progress.total_bytes || 1}
										/>
									</div>
								</div>
							)}
						</div>
					) : (
						<p className="muted">{m.send.choose}</p>
					)}
				</div>
			)}

			{error && (
				<div className="stack">
					<p className="error-text">{m.send.failed}</p>
					<p className="small muted">
						{typeof error === "string"
							? m.errors.detail(error)
							: m.common.unreadableFiles(error.unreadable.join(", "))}
					</p>
				</div>
			)}
		</section>
	);
}
