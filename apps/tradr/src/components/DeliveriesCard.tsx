import type { Messages } from "../i18n/en.js";
import { useLanguage } from "../i18n/language.js";
import type { DeliveryDto } from "../types.js";

export interface DeliveriesCardProps {
	deliveries: DeliveryDto[];
}

function formatDeliveryState(
	delivery: DeliveryDto,
	m: Messages,
	locale: string,
): string {
	if (delivery.state === "waiting") {
		return m.deliveries.waiting;
	}
	if (delivery.state === "expired") {
		return m.deliveries.expired;
	}
	if (delivery.state === "delivered") {
		const timestamp = delivery.collected_at ?? delivery.sent_at * 1000;
		const dateStr = new Date(timestamp).toLocaleDateString(locale);
		return m.deliveries.delivered(dateStr);
	}
	return delivery.state;
}

function formatFileNames(names: string[], m: Messages): string {
	if (names.length === 0) return m.common.file;
	const firstName = names[0]?.split(/[/\\]/).pop() || names[0] || m.common.file;
	const extra = names.length - 1;
	return extra > 0 ? m.deliveries.andMore(firstName, extra) : firstName;
}

export function DeliveriesCard({ deliveries }: DeliveriesCardProps) {
	const { messages: m, locale } = useLanguage();
	if (deliveries.length === 0) {
		return null;
	}

	const sorted = [...deliveries].sort((a, b) => b.sent_at - a.sent_at);

	return (
		<section className="card stack home-deliveries">
			<h2 className="card-title">{m.deliveries.title}</h2>
			<ul className="list">
				{sorted.map((delivery) => {
					const fileName = formatFileNames(delivery.names, m);
					const recipient = delivery.recipient_name || m.deliveries.aDevice;
					const stateText = formatDeliveryState(delivery, m, locale);

					return (
						<li key={delivery.id} className="file-row">
							<div className="file-row-content">
								<span className="file-icon">📦</span>
								<div className="file-details">
									<span className="file-name">{fileName}</span>
									<span className="file-meta muted">
										{m.deliveries.to(recipient, stateText)}
									</span>
								</div>
							</div>
						</li>
					);
				})}
			</ul>
		</section>
	);
}
