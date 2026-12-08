import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { WebglAddon } from "@xterm/addon-webgl";
import { Terminal, type ITheme } from "@xterm/xterm";
import { ChevronDown, ChevronUp, X } from "lucide-react";
import { memo, useEffect, useRef, useState } from "react";
import { decodeBase64Bytes, terminalResize, terminalWrite } from "../api";
import type { BastionSettings } from "../types";
import { Button } from "./ui";

export const TERMINAL_THEMES: Record<string, ITheme> = {
  graphite: {
    background: "#0e1014",
    foreground: "#e8ecf4",
    cursor: "#4c8bf5",
    cursorAccent: "#0e1014",
    selectionBackground: "rgba(76, 139, 245, 0.30)",
    black: "#1b1f27",
    red: "#ef6b73",
    green: "#45d08a",
    yellow: "#f0b756",
    blue: "#5c9cf5",
    magenta: "#c297ff",
    cyan: "#56d4dd",
    white: "#d5dce6",
    brightBlack: "#5b6475",
    brightRed: "#f78c93",
    brightGreen: "#6be0a4",
    brightYellow: "#f5cb7d",
    brightBlue: "#82b4fa",
    brightMagenta: "#d5b8ff",
    brightCyan: "#7fe3eb",
    brightWhite: "#ffffff",
  },
  porcelain: {
    background: "#fbfcfe",
    foreground: "#171c26",
    cursor: "#2563eb",
    cursorAccent: "#ffffff",
    selectionBackground: "rgba(37, 99, 235, 0.22)",
    black: "#1f2937",
    red: "#dc2626",
    green: "#15803d",
    yellow: "#b45309",
    blue: "#2563eb",
    magenta: "#7c3aed",
    cyan: "#0e7490",
    white: "#e5e7eb",
    brightBlack: "#6b7280",
    brightRed: "#ef4444",
    brightGreen: "#16a34a",
    brightYellow: "#d97706",
    brightBlue: "#3b82f6",
    brightMagenta: "#8b5cf6",
    brightCyan: "#0891b2",
    brightWhite: "#ffffff",
  },
  "tokyo-night": {
    background: "#131622",
    foreground: "#c0caf5",
    cursor: "#7aa2f7",
    cursorAccent: "#131622",
    selectionBackground: "rgba(122, 162, 247, 0.28)",
    black: "#15161e",
    red: "#f7768e",
    green: "#9ece6a",
    yellow: "#e0af68",
    blue: "#7aa2f7",
    magenta: "#bb9af7",
    cyan: "#7dcfff",
    white: "#a9b1d6",
    brightBlack: "#414868",
    brightRed: "#f7768e",
    brightGreen: "#9ece6a",
    brightYellow: "#e0af68",
    brightBlue: "#7aa2f7",
    brightMagenta: "#bb9af7",
    brightCyan: "#7dcfff",
    brightWhite: "#c0caf5",
  },
  nord: {
    background: "#242933",
    foreground: "#e5e9f0",
    cursor: "#88c0d0",
    cursorAccent: "#242933",
    selectionBackground: "rgba(136, 192, 208, 0.28)",
    black: "#3b4252",
    red: "#bf616a",
    green: "#a3be8c",
    yellow: "#ebcb8b",
    blue: "#81a1c1",
    magenta: "#b48ead",
    cyan: "#88c0d0",
    white: "#e5e9f0",
    brightBlack: "#4c566a",
    brightRed: "#d0727a",
    brightGreen: "#b5d19d",
    brightYellow: "#f2d69f",
    brightBlue: "#93b4d4",
    brightMagenta: "#c59fc0",
    brightCyan: "#8fbcbb",
    brightWhite: "#eceff4",
  },
};

export interface TerminalController {
  writeBase64: (b64: string) => void;
  focus: () => void;
  openSearch: () => void;
  clear: () => void;
}

interface TerminalPaneProps {
  sessionId: string;
  settings: BastionSettings;
  visible: boolean;
  focusedSplit?: boolean;
  onFocus?: () => void;
  registerController: (sessionId: string, ctrl: TerminalController | null) => void;
  pendingChunks?: string[];
  onFlushedPending: (sessionId: string) => void;
}

const EMPTY_CHUNKS: string[] = [];

export const TerminalPane = memo(function TerminalPane({
  sessionId,
  settings,
  visible,
  focusedSplit,
  onFocus,
  registerController,
  pendingChunks = EMPTY_CHUNKS,
  onFlushedPending,
}: TerminalPaneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const webglRef = useRef<WebglAddon | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const lastSizeRef = useRef<{ cols: number; rows: number }>({ cols: 0, rows: 0 });
  const resizeTimerRef = useRef<number | null>(null);
  const rafFitRef = useRef<number | null>(null);

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");

  const termTheme =
    TERMINAL_THEMES[settings.terminal_theme] ??
    (settings.theme === "light" ? TERMINAL_THEMES.porcelain : TERMINAL_THEMES.graphite);

  const scheduleFit = useRef<(forceSync?: boolean) => void>(() => {});

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new Terminal({
      fontSize: settings.terminal_font_size || 13,
      fontFamily: settings.terminal_font_family || "JetBrains Mono, SF Mono, Menlo, monospace",
      cursorStyle:
        settings.cursor_style === "block" || settings.cursor_style === "underline"
          ? settings.cursor_style
          : "bar",
      cursorBlink: true,
      scrollback: 6000,
      allowProposedApi: true,
      macOptionIsMeta: true,
      theme: termTheme,
    });

    const fit = new FitAddon();
    const search = new SearchAddon();
    const links = new WebLinksAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    term.loadAddon(links);
    term.open(el);

    termRef.current = term;
    fitRef.current = fit;
    searchRef.current = search;

    const doFit = (forceSync = false) => {
      rafFitRef.current = null;
      if (!el.offsetWidth || !el.offsetHeight) return;
      try {
        fit.fit();
        const { cols, rows } = term;
        if (!forceSync && cols === lastSizeRef.current.cols && rows === lastSizeRef.current.rows) {
          return;
        }
        lastSizeRef.current = { cols, rows };
        if (resizeTimerRef.current) window.clearTimeout(resizeTimerRef.current);
        resizeTimerRef.current = window.setTimeout(() => {
          resizeTimerRef.current = null;
          void terminalResize(sessionId, cols, rows);
        }, forceSync ? 0 : 40);
      } catch {
        // Ignore transient layout measurements
      }
    };

    const requestFit = (forceSync = false) => {
      if (rafFitRef.current !== null) {
        if (!forceSync) return;
        cancelAnimationFrame(rafFitRef.current);
      }
      rafFitRef.current = requestAnimationFrame(() => doFit(forceSync));
    };
    scheduleFit.current = requestFit;
    requestFit(true);

    let fontsDisposed = false;
    if (document.fonts && typeof document.fonts.ready?.then === "function") {
      void document.fonts.ready.then(() => {
        if (!fontsDisposed) requestFit(true);
      });
    }

    const dataDisp = term.onData((data) => {
      void terminalWrite(sessionId, data);
    });

    const keyHandler = (ev: KeyboardEvent): boolean => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "f") {
        ev.preventDefault();
        setSearchOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 20);
        return false;
      }
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        return false;
      }
      return true;
    };
    term.attachCustomKeyEventHandler(keyHandler);

    const ro = new ResizeObserver(() => {
      requestFit();
    });
    ro.observe(el);

    registerController(sessionId, {
      writeBase64: (b64: string) => {
        try {
          term.write(decodeBase64Bytes(b64));
        } catch {
          // Ignore malformed chunk
        }
      },
      focus: () => term.focus(),
      openSearch: () => {
        setSearchOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 20);
      },
      clear: () => term.clear(),
    });

    return () => {
      fontsDisposed = true;
      registerController(sessionId, null);
      if (rafFitRef.current !== null) cancelAnimationFrame(rafFitRef.current);
      if (resizeTimerRef.current !== null) window.clearTimeout(resizeTimerRef.current);
      ro.disconnect();
      dataDisp.dispose();
      try {
        webglRef.current?.dispose();
      } catch {
        // Ignore
      }
      webglRef.current = null;
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      searchRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId]);

  // Visible-only WebGL lifecycle prevents exhausting WebKit's WebGL context limit across many tabs
  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    if (visible) {
      if (!webglRef.current) {
        try {
          const webgl = new WebglAddon();
          webgl.onContextLoss(() => {
            try {
              webgl.dispose();
            } catch {
              // Ignore
            }
            if (webglRef.current === webgl) webglRef.current = null;
          });
          term.loadAddon(webgl);
          webglRef.current = webgl;
        } catch {
          // Automatic fallback to standard DOM/Canvas renderer
        }
      }
      scheduleFit.current(true);
      requestAnimationFrame(() => termRef.current?.focus());
    } else if (webglRef.current) {
      try {
        webglRef.current.dispose();
      } catch {
        // Ignore
      }
      webglRef.current = null;
    }
  }, [visible, sessionId]);

  useEffect(() => {
    const term = termRef.current;
    if (!term || pendingChunks.length === 0) return;
    for (const chunk of pendingChunks) {
      try {
        term.write(decodeBase64Bytes(chunk));
      } catch {
        // Ignore
      }
    }
    onFlushedPending(sessionId);
  }, [pendingChunks, sessionId, onFlushedPending]);

  useEffect(() => {
    const term = termRef.current;
    if (!term) return;
    term.options.theme = termTheme;
    term.options.fontSize = settings.terminal_font_size || 13;
    term.options.fontFamily =
      settings.terminal_font_family || "JetBrains Mono, SF Mono, Menlo, monospace";
    term.options.cursorStyle =
      settings.cursor_style === "block" || settings.cursor_style === "underline"
        ? settings.cursor_style
        : "bar";
    scheduleFit.current();
  }, [
    sessionId,
    settings.terminal_font_size,
    settings.terminal_font_family,
    settings.cursor_style,
    termTheme,
  ]);

  const runSearch = (dir: "next" | "prev") => {
    if (!searchQuery.trim()) return;
    if (dir === "next") searchRef.current?.findNext(searchQuery);
    else searchRef.current?.findPrevious(searchQuery);
  };

  return (
    <div
      className={`terminal-host${focusedSplit ? " focused-split" : ""}`}
      style={{ background: termTheme.background }}
      onMouseDown={() => onFocus?.()}
      data-testid={`terminal-pane-${sessionId}`}
    >
      {searchOpen && (
        <div className="term-search-bar" data-testid="terminal-search-bar">
          <input
            ref={searchInputRef}
            value={searchQuery}
            placeholder="查找"
            onChange={(e) => {
              setSearchQuery(e.target.value);
              if (e.target.value) searchRef.current?.findNext(e.target.value);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                runSearch(e.shiftKey ? "prev" : "next");
              } else if (e.key === "Escape") {
                setSearchOpen(false);
                termRef.current?.focus();
              }
            }}
          />
          <Button variant="ghost" size="icon" title="上一项" onClick={() => runSearch("prev")}>
            <ChevronUp size={14} />
          </Button>
          <Button variant="ghost" size="icon" title="下一项" onClick={() => runSearch("next")}>
            <ChevronDown size={14} />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            title="关闭"
            onClick={() => {
              setSearchOpen(false);
              termRef.current?.focus();
            }}
          >
            <X size={14} />
          </Button>
        </div>
      )}
      <div ref={containerRef} className="xterm-mount" />
    </div>
  );
});
