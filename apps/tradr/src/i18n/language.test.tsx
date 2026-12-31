/// <reference types="vite/client" />
import { mockIPC } from "@tauri-apps/api/mocks";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App.js";
import { fixtureCommands } from "../preview/fixtures.js";
import { en } from "./en.js";
import { ja, KNOWN_ANSWERS } from "./ja.js";
import { LANGUAGE_STORAGE_KEY, resolveLanguage } from "./language.js";

type Leaf = string | ((...args: (string | number)[]) => string);

function leaves(node: object, prefix = ""): Map<string, Leaf> {
	const found = new Map<string, Leaf>();
	for (const [key, value] of Object.entries(node)) {
		if (typeof value === "object") {
			for (const [k, v] of leaves(value, `${prefix}${key}.`)) found.set(k, v);
		} else {
			found.set(`${prefix}${key}`, value as Leaf);
		}
	}
	return found;
}

describe("resolveLanguage", () => {
	it.each([
		["system", ["en-GB", "ja"], "en", "en-GB"],
		["system", ["ja-JP", "en"], "ja", "ja-JP"],
		["system", ["fr-FR", "ja-JP", "en"], "ja", "ja-JP"],
		["system", ["fr-FR"], "en", "en"],
		["system", [], "en", "en"],
		["ja", ["en-US"], "ja", "ja"],
		["en", ["ja-JP", "en-AU"], "en", "en-AU"],
	] as const)("%s with %j", (choice, preferred, language, locale) => {
		expect(resolveLanguage(choice, preferred)).toEqual({ language, locale });
	});
});

describe("dictionaries", () => {
	it("say something in Japanese wherever English does, about the same things", () => {
		const japanese = leaves(ja);
		for (const [key, english] of leaves(en)) {
			const translated = japanese.get(key);
			if (typeof english === "string") {
				expect(translated, key).toBeTruthy();
				continue;
			}
			const args = Array.from(
				{ length: english.length },
				(_, i) => 7001 + i * 111,
			);
			const spoken = String(english(...args));
			const said = String((translated as typeof english)(...args));
			for (const arg of args) {
				expect(spoken, key).toContain(String(arg));
				expect(said, key).toContain(String(arg));
			}
		}
	});

	it("knows only answers that Rust or Kotlin still gives", () => {
		const sources = Object.values(
			import.meta.glob<string>(
				"../../../../crates/*/{src,android/src}/**/*.{rs,kt}",
				{
					query: "?raw",
					import: "default",
					eager: true,
				},
			),
		).join("\n");
		expect(sources.length).toBeGreaterThan(0);
		for (const answer of Object.keys(KNOWN_ANSWERS)) {
			expect(sources, answer).toContain(`"${answer}"`);
		}
	});

	it("keeps an unknown answer readable instead of dropping it", () => {
		expect(ja.errors.alone("disk on fire")).toContain("disk on fire");
		expect(ja.errors.detail("disk on fire")).toBe("disk on fire");
		expect(ja.errors.alone("toString")).toContain("toString");
	});
});

describe("the app's language", () => {
	let emitted: unknown[];

	beforeEach(() => {
		emitted = [];
		mockIPC((cmd, payload) => {
			if (cmd === "plugin:event|emit") {
				emitted.push(payload);
			}
			return fixtureCommands[cmd]?.(payload) ?? null;
		});
	});

	afterEach(() => {
		window.localStorage.clear();
		window.location.hash = "";
		vi.restoreAllMocks();
	});

	it("follows the device until the person picks one, and remembers the pick", async () => {
		vi.spyOn(navigator, "languages", "get").mockReturnValue(["ja-JP", "en"]);
		window.location.hash = "#/settings";
		const first = render(<App />);

		await screen.findByRole("heading", { name: ja.settings.title });
		expect(document.documentElement.lang).toBe("ja");
		await waitFor(() =>
			expect(emitted).toContainEqual({ event: "ui-language", payload: "ja" }),
		);

		fireEvent.change(
			screen.getByRole("combobox", { name: ja.settings.language }),
			{ target: { value: "en" } },
		);
		await screen.findByRole("heading", { name: en.settings.title });
		expect(document.documentElement.lang).toBe("en");
		expect(emitted).toContainEqual({ event: "ui-language", payload: "en" });
		first.unmount();

		render(<App />);
		await screen.findByRole("heading", { name: en.settings.title });

		fireEvent.change(
			screen.getByRole("combobox", { name: en.settings.language }),
			{ target: { value: "system" } },
		);
		await screen.findByRole("heading", { name: ja.settings.title });
		expect(window.localStorage.getItem(LANGUAGE_STORAGE_KEY)).toBeNull();
	});
});
