import { emit } from "@tauri-apps/api/event";
import {
	createContext,
	type ReactNode,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useState,
} from "react";
import { en, type Messages } from "./en.js";
import { ja } from "./ja.js";

export type Language = "en" | "ja";
export type LanguageChoice = Language | "system";

export const LANGUAGE_STORAGE_KEY = "tradr.language";

const DICTIONARIES: Record<Language, Messages> = { en, ja };

function languageOf(tag: string): Language | undefined {
	const primary = tag.toLowerCase().split("-")[0];
	return primary === "en" || primary === "ja" ? primary : undefined;
}

/** Picks the language, and the tag dates are written with, in the reader's order. */
export function resolveLanguage(
	choice: LanguageChoice,
	preferred: readonly string[],
): { language: Language; locale: string } {
	for (const tag of preferred) {
		const language = languageOf(tag);
		if (language && (choice === "system" || choice === language)) {
			return { language, locale: tag };
		}
	}
	const language = choice === "system" ? "en" : choice;
	return { language, locale: language };
}

function storedChoice(): LanguageChoice {
	const stored = window.localStorage.getItem(LANGUAGE_STORAGE_KEY);
	return stored === "en" || stored === "ja" ? stored : "system";
}

interface LanguageContextValue {
	choice: LanguageChoice;
	setChoice: (choice: LanguageChoice) => void;
	locale: string;
	messages: Messages;
}

const LanguageContext = createContext<LanguageContextValue>({
	choice: "system",
	setChoice: () => {},
	locale: "en",
	messages: en,
});

/** Provides the language to everything below, and tells the tray about it. */
export function LanguageProvider({ children }: { children: ReactNode }) {
	const [choice, setChoiceState] = useState<LanguageChoice>(storedChoice);
	const [preferred, setPreferred] = useState<readonly string[]>(
		() => navigator.languages,
	);
	const { language, locale } = resolveLanguage(choice, preferred);

	useEffect(() => {
		const onChange = () => setPreferred(navigator.languages);
		window.addEventListener("languagechange", onChange);
		return () => window.removeEventListener("languagechange", onChange);
	}, []);

	useEffect(() => {
		document.documentElement.lang = language;
		emit("ui-language", language);
	}, [language]);

	const setChoice = useCallback((next: LanguageChoice) => {
		if (next === "system") {
			window.localStorage.removeItem(LANGUAGE_STORAGE_KEY);
		} else {
			window.localStorage.setItem(LANGUAGE_STORAGE_KEY, next);
		}
		setChoiceState(next);
	}, []);

	const value = useMemo(
		() => ({ choice, setChoice, locale, messages: DICTIONARIES[language] }),
		[choice, setChoice, locale, language],
	);
	return (
		<LanguageContext.Provider value={value}>
			{children}
		</LanguageContext.Provider>
	);
}

export function useLanguage(): LanguageContextValue {
	return useContext(LanguageContext);
}

export function useMessages(): Messages {
	return useContext(LanguageContext).messages;
}
