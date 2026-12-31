import crypto from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { finished } from "node:stream/promises";
import fastify, { type FastifyInstance } from "fastify";
import {
	constantTimeEqual,
	deriveDeviceId,
	hashSessionToken,
	isHex,
	parseP256PublicKey,
	verifyChallengeSignature,
} from "./crypto.js";
import {
	areDevicesRelated,
	CHALLENGE_TTL_MS,
	consumeChallenge,
	createChallenge,
	createSession,
	getDelivery,
	getInboxDeliveries,
	getOutboxDeliveries,
	getSenderPendingCount,
	getWaitingDeliveriesTotalSize,
	initDatabase,
	insertDelivery,
	markDeliveryCollected,
	removeOrphanFiles,
	resolveSession,
	sweepDeliveries,
	upsertDevice,
} from "./db.js";

const ENVELOPE_HEADER_BYTES = 106;
const TAG_BYTES = 32;
const MAX_LINK_TAGS = 1000;

export interface BrokrServerConfig {
	host?: string;
	port?: number;
	db?: DatabaseSync;
	dbPath?: string;
	dataDir?: string;
	joinToken: string;
	clock?: () => number;
	deliveryTtlDays?: number;
	deliveryMaxBytes?: number;
	storageMaxBytes?: number;
	maxPendingPerSender?: number;
}

interface Reservation {
	senderDeviceId: string;
	recipientDeviceId: string;
	size: number;
}

interface Refusal {
	status: number;
	message: string;
}

export function buildServer(config: BrokrServerConfig): FastifyInstance {
	let db: DatabaseSync;
	let shouldCloseDb = false;

	if (config.db) {
		db = config.db;
	} else if (config.dbPath) {
		db = new DatabaseSync(config.dbPath);
		shouldCloseDb = true;
	} else if (config.dataDir) {
		db = new DatabaseSync(path.join(config.dataDir, "brokr.db"));
		shouldCloseDb = true;
	} else {
		db = new DatabaseSync(":memory:");
		shouldCloseDb = true;
	}

	const { accountSalt } = initDatabase(db);
	const clock = config.clock ?? Date.now;

	const deliveryTtlDays = config.deliveryTtlDays ?? 30;
	const deliveryMaxBytes = config.deliveryMaxBytes ?? 100 * 1024 * 1024;
	const storageMaxBytes = config.storageMaxBytes ?? 1024 * 1024 * 1024;
	const maxPendingPerSender = config.maxPendingPerSender ?? 100;

	let dataDir: string;
	let shouldCleanupDataDir = false;
	if (config.dataDir) {
		dataDir = config.dataDir;
	} else if (process.env.BROKR_DATA_DIR) {
		dataDir = process.env.BROKR_DATA_DIR;
	} else {
		dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "brokr-data-"));
		shouldCleanupDataDir = true;
	}
	const deliveriesDir = path.join(dataDir, "deliveries");
	fs.mkdirSync(deliveriesDir, { recursive: true });

	sweepDeliveries(db, dataDir, clock());
	removeOrphanFiles(db, dataDir);

	const sweepInterval = setInterval(
		() => {
			sweepDeliveries(db, dataDir, clock());
		},
		60 * 60 * 1000,
	);
	sweepInterval.unref();

	const app = fastify({ logger: false });

	app.addHook("onClose", () => {
		clearInterval(sweepInterval);
		if (shouldCloseDb) {
			db.close();
		}
		if (shouldCleanupDataDir) {
			fs.rmSync(dataDir, { recursive: true, force: true });
		}
	});

	app.addContentTypeParser(
		"application/octet-stream",
		(_request, payload, done) => {
			done(null, payload);
		},
	);

	const requireCallerDeviceId = (
		authHeader: string | undefined,
	): string | null => {
		if (!authHeader) {
			return null;
		}
		return resolveSession(db, authHeader, clock());
	};

	// Uploads accepted and not in the database yet, counted against the same limits: the
	// database alone would let any number of them pass the check together.
	let reservedBytes = 0;
	const reservedCounts = new Map<string, number>();

	const release = (reservation: Reservation): void => {
		reservedBytes -= reservation.size;
		const left = (reservedCounts.get(reservation.senderDeviceId) ?? 0) - 1;
		if (left > 0) {
			reservedCounts.set(reservation.senderDeviceId, left);
		} else {
			reservedCounts.delete(reservation.senderDeviceId);
		}
	};

	// Checks an envelope header against the caller and the limits, and reserves its size.
	const reserve = (
		header: Buffer,
		callerDeviceId: string,
	): Reservation | Refusal => {
		if (header.readUInt8(0) !== 1) {
			return { status: 400, message: "Unsupported envelope version" };
		}
		const recipientDeviceId = header.subarray(1, 17).toString("hex");
		const senderDeviceId = header.subarray(17, 33).toString("hex");
		if (senderDeviceId !== callerDeviceId.toLowerCase()) {
			return {
				status: 400,
				message: "Sender device ID does not match session",
			};
		}
		const totalLen = header.readBigUInt64BE(98);
		if (
			totalLen > BigInt(deliveryMaxBytes) ||
			totalLen < BigInt(ENVELOPE_HEADER_BYTES)
		) {
			return { status: 400, message: "Delivery exceeds maximum allowed size" };
		}
		const { allowed, recipientExists } = areDevicesRelated(
			db,
			senderDeviceId,
			recipientDeviceId,
		);
		if (!recipientExists || !allowed) {
			return {
				status: 403,
				message: "Recipient is not eligible for delivery",
			};
		}
		const size = Number(totalLen);
		if (
			getWaitingDeliveriesTotalSize(db) + reservedBytes + size >
			storageMaxBytes
		) {
			return { status: 413, message: "Storage limit exceeded" };
		}
		const uploading = reservedCounts.get(senderDeviceId) ?? 0;
		if (
			getSenderPendingCount(db, senderDeviceId) + uploading >=
			maxPendingPerSender
		) {
			return { status: 429, message: "Sender pending limit reached" };
		}
		reservedBytes += size;
		reservedCounts.set(senderDeviceId, uploading + 1);
		return { senderDeviceId, recipientDeviceId, size };
	};

	// Streams one envelope to `filePath`, created only once its header is accepted. A
	// reservation comes back still held, for the caller to release.
	const receiveDelivery = async (
		body: AsyncIterable<Buffer>,
		callerDeviceId: string,
		filePath: string,
	): Promise<Reservation | Refusal> => {
		let reservation: Reservation | null = null;
		let file: fs.WriteStream | null = null;
		let pending: Buffer[] = [];
		let received = 0;
		let refusal: Refusal | null = null;
		let writeFailed = false;
		try {
			for await (const chunk of body) {
				received += chunk.length;
				pending.push(chunk);
				if (!reservation) {
					if (received < ENVELOPE_HEADER_BYTES) {
						continue;
					}
					const checked = reserve(Buffer.concat(pending), callerDeviceId);
					if ("status" in checked) {
						refusal = checked;
						break;
					}
					reservation = checked;
					file = fs.createWriteStream(filePath);
					// Without a listener, a disk that fails between two chunks ends the process.
					file.on("error", () => {
						writeFailed = true;
					});
					await once(file, "open");
				}
				if (received > reservation.size) {
					refusal = { status: 400, message: "Body length exceeds total_len" };
					break;
				}
				const writing = pending;
				pending = [];
				for (const part of writing) {
					if (writeFailed) {
						throw new Error("delivery file is not writable");
					}
					// Reading on before the disk catches up would hold the whole body in memory.
					if (file && !file.write(part)) {
						await once(file, "drain");
					}
				}
			}
			if (!refusal && received !== reservation?.size) {
				refusal = {
					status: 400,
					message: "Body length does not match total_len",
				};
			}
			if (!refusal && file) {
				file.end();
				// Rejects for a write that failed after the last chunk, however early it did.
				await finished(file);
			}
		} catch (err) {
			refusal = writeFailed
				? { status: 500, message: "Failed to write delivery file" }
				: { status: 400, message: `Stream read error: ${String(err)}` };
		}
		if (!refusal && reservation) {
			return reservation;
		}
		if (file && !file.closed) {
			const closing = file;
			await new Promise<void>((resolve) => {
				closing.once("close", () => resolve());
				closing.destroy();
			});
		}
		if (reservation) {
			release(reservation);
		}
		return refusal ?? { status: 400, message: "Empty delivery" };
	};

	app.get("/v1/health", async (_request, reply) => {
		return reply.status(200).send({ ok: true });
	});

	app.get("/v1/info", async (_request, reply) => {
		return reply.status(200).send({
			version: 1,
			account_salt: accountSalt,
			delivery_ttl_days: deliveryTtlDays,
			delivery_max_bytes: deliveryMaxBytes,
			storage_max_bytes: storageMaxBytes,
		});
	});

	app.post("/v1/challenge", async (_request, reply) => {
		const nonce = crypto.randomBytes(32).toString("hex");
		createChallenge(db, nonce, clock());
		return reply.status(200).send({ nonce });
	});

	app.post("/v1/register", async (request, reply) => {
		const body = request.body;
		if (!body || typeof body !== "object") {
			return reply.status(400).send({ error: "Malformed body" });
		}

		const {
			device_id,
			identity_pub,
			join_token,
			account_tag,
			link_tags,
			nonce,
			signature,
		} = body as Record<string, unknown>;

		if (
			typeof device_id !== "string" ||
			typeof identity_pub !== "string" ||
			typeof join_token !== "string" ||
			typeof account_tag !== "string" ||
			!Array.isArray(link_tags) ||
			typeof nonce !== "string" ||
			typeof signature !== "string"
		) {
			return reply.status(400).send({ error: "Malformed field" });
		}

		if (link_tags.length > MAX_LINK_TAGS) {
			return reply.status(400).send({ error: "Too many link tags" });
		}
		for (const tag of link_tags) {
			if (typeof tag !== "string" || !isHex(tag, TAG_BYTES)) {
				return reply.status(400).send({ error: "Malformed link tag" });
			}
		}

		if (
			!isHex(device_id, 16) ||
			!isHex(identity_pub, 65) ||
			!isHex(account_tag, TAG_BYTES) ||
			!isHex(nonce, 32) ||
			!isHex(signature, 64)
		) {
			return reply.status(400).send({ error: "Malformed field" });
		}

		const keyObject = parseP256PublicKey(identity_pub);
		if (!keyObject) {
			return reply.status(400).send({ error: "Invalid identity_pub" });
		}

		const expectedDeviceId = deriveDeviceId(identity_pub);
		if (device_id.toLowerCase() !== expectedDeviceId.toLowerCase()) {
			return reply.status(400).send({ error: "Device ID mismatch" });
		}

		if (!constantTimeEqual(join_token, config.joinToken)) {
			return reply.status(401).send({ error: "Unauthorized" });
		}

		const now = clock();
		const challenge = consumeChallenge(db, nonce);
		if (!challenge) {
			return reply.status(401).send({ error: "Unknown or reused nonce" });
		}

		if (now - challenge.createdAt > CHALLENGE_TTL_MS) {
			return reply.status(401).send({ error: "Expired nonce" });
		}

		if (!verifyChallengeSignature(keyObject, nonce, signature)) {
			return reply.status(401).send({ error: "Invalid signature" });
		}

		upsertDevice(db, {
			deviceId: device_id.toLowerCase(),
			identityPub: identity_pub.toLowerCase(),
			accountTag: account_tag.toLowerCase(),
			linkTags: link_tags.map((t) => (t as string).toLowerCase()),
			now,
		});

		const session = crypto.randomBytes(32).toString("hex");
		const tokenHash = hashSessionToken(session);
		const expiresAt = now + 30 * 24 * 60 * 60 * 1000;
		createSession(db, tokenHash, device_id.toLowerCase(), now, expiresAt);

		return reply.status(200).send({ session });
	});

	app.put("/v1/deliveries", async (request, reply) => {
		const callerDeviceId = requireCallerDeviceId(request.headers.authorization);
		if (!callerDeviceId) {
			return reply.status(401).send({ error: "Unauthorized" });
		}

		const contentType = request.headers["content-type"];
		if (!contentType?.toLowerCase().startsWith("application/octet-stream")) {
			return reply
				.status(400)
				.send({ error: "Expected application/octet-stream" });
		}

		const deliveryId = crypto.randomBytes(16).toString("hex");
		const filePath = path.join(deliveriesDir, deliveryId);
		const result = await receiveDelivery(
			request.body as AsyncIterable<Buffer>,
			callerDeviceId,
			filePath,
		);
		if ("status" in result) {
			fs.rmSync(filePath, { force: true });
			// The rest of the body is never read, so the connection ends with this answer.
			reply.raw.once("finish", () => request.raw.destroy());
			return reply
				.status(result.status)
				.header("connection", "close")
				.send({ error: result.message });
		}

		try {
			const now = clock();
			insertDelivery(db, {
				id: deliveryId,
				senderDeviceId: result.senderDeviceId,
				recipientDeviceId: result.recipientDeviceId,
				size: result.size,
				uploadedAt: now,
				expiresAt: now + deliveryTtlDays * 24 * 60 * 60 * 1000,
			});
		} catch (err) {
			fs.rmSync(filePath, { force: true });
			throw err;
		} finally {
			release(result);
		}

		return reply.status(200).send({ id: deliveryId });
	});

	app.get("/v1/deliveries/inbox", async (request, reply) => {
		const callerDeviceId = requireCallerDeviceId(request.headers.authorization);
		if (!callerDeviceId) {
			return reply.status(401).send({ error: "Unauthorized" });
		}

		const items = getInboxDeliveries(db, callerDeviceId, clock());
		return reply.status(200).send(items);
	});

	app.get<{ Params: { id: string } }>(
		"/v1/deliveries/:id",
		async (request, reply) => {
			const callerDeviceId = requireCallerDeviceId(
				request.headers.authorization,
			);
			if (!callerDeviceId) {
				return reply.status(401).send({ error: "Unauthorized" });
			}

			const { id } = request.params;
			const delivery = getDelivery(db, id);
			if (
				!delivery ||
				delivery.recipient_device_id.toLowerCase() !==
					callerDeviceId.toLowerCase() ||
				delivery.collected_at !== null ||
				delivery.expired_at !== null ||
				delivery.expires_at <= clock()
			) {
				return reply.status(404).send({ error: "Not found" });
			}

			const filePath = path.join(deliveriesDir, id);
			if (!fs.existsSync(filePath)) {
				return reply.status(404).send({ error: "Not found" });
			}

			const stream = fs.createReadStream(filePath);
			return reply
				.status(200)
				.header("content-type", "application/octet-stream")
				.header("content-length", delivery.size)
				.send(stream);
		},
	);

	app.delete<{ Params: { id: string } }>(
		"/v1/deliveries/:id",
		async (request, reply) => {
			const callerDeviceId = requireCallerDeviceId(
				request.headers.authorization,
			);
			if (!callerDeviceId) {
				return reply.status(401).send({ error: "Unauthorized" });
			}

			const { id } = request.params;
			const delivery = getDelivery(db, id);
			if (
				!delivery ||
				delivery.recipient_device_id.toLowerCase() !==
					callerDeviceId.toLowerCase() ||
				(delivery.collected_at === null &&
					(delivery.expired_at !== null || delivery.expires_at <= clock()))
			) {
				return reply.status(404).send({ error: "Not found" });
			}

			const filePath = path.join(deliveriesDir, id);
			fs.rmSync(filePath, { force: true });
			markDeliveryCollected(db, id, clock());

			return reply.status(200).send({ ok: true });
		},
	);

	app.get("/v1/deliveries/outbox", async (request, reply) => {
		const callerDeviceId = requireCallerDeviceId(request.headers.authorization);
		if (!callerDeviceId) {
			return reply.status(401).send({ error: "Unauthorized" });
		}

		const items = getOutboxDeliveries(db, callerDeviceId, clock());
		return reply.status(200).send(items);
	});

	return app;
}

export { resolveSession, sweepDeliveries };
