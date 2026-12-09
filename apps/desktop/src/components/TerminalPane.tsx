import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { WebglAddon } from "@xterm/addon-webgl";
import { Terminal, type ITheme } from "@xterm/xterm";
import { ChevronDown, ChevronUp, ClipboardPaste, Copy, Eraser, FolderOpen, Search, X } from "lucide-react";
import { memo, useEffect, useRef, useState } from "react";
import { decodeBase64Bytes, openExternalUrl, terminalResize, terminalWrite } from "../api";
import type { BastionSettings } from "../types";
import { Button } from "./ui";

const DEFAULT_MONO_STACK =
  '"JetBrainsMono Nerd Font Mono", "JetBrainsMono Nerd Font", "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace';

function resolveTerminalFontFamily(raw?: string | null): string {
  const trimmed = (raw ?? "").trim();
  if (
    !trimmed ||
    trimmed === "SF Mono, Menlo, Monaco, monospace" ||
    trimmed === "JetBrains Mono, SF Mono, Menlo, monospace" ||
    trimmed === '"JetBrainsMono Nerd Font", "JetBrains Mono", ui-monospace, "SF Mono", Menlo, monospace'
  ) {
    return DEFAULT_MONO_STACK;
  }
  if (trimmed.includes("SF Mono") && !trimmed.includes("ui-monospace")) {
    return `ui-monospace, ${trimmed}`;
  }
  return trimmed;
}

export const TERMINAL_THEMES: Record<string, ITheme> = {
  graphite: {
    background: "#0a0b0e",
    foreground: "#eceef2",
    cursor: "#0a84ff",
    cursorAccent: "#0a0b0e",
    selectionBackground: "rgba(10, 132, 255, 0.28)",
    black: "#18181b",
    red: "#ff5f57",
    green: "#30d158",
    yellow: "#ffd60a",
    blue: "#409cff",
    magenta: "#bf5af2",
    cyan: "#64d2ff",
    white: "#d4d4d8",
    brightBlack: "#63636e",
    brightRed: "#ff7b74",
    brightGreen: "#52de75",
    brightYellow: "#ffe047",
    brightBlue: "#6cb5ff",
    brightMagenta: "#d282f7",
    brightCyan: "#8be0ff",
    brightWhite: "#ffffff",
  },
  porcelain: {
    background: "#ffffff",
    foreground: "#141416",
    cursor: "#007aff",
    cursorAccent: "#ffffff",
    selectionBackground: "rgba(0, 122, 255, 0.20)",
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
    background: "#1a1b26",
    foreground: "#c0caf5",
    cursor: "#c0caf5",
    cursorAccent: "#1a1b26",
    selectionBackground: "#283464",
    selectionForeground: "#c0caf5",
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
  writeInput: (data: string) => void;
  focus: () => void;
  openSearch: () => void;
  clear: () => void;
}

interface TerminalPaneProps {
  sessionId: string;
  settings: BastionSettings;
  visible: boolean;
  focusedSplit?: boolean;
  broadcastActive?: boolean;
  onFocus?: () => void;
  onUserInput?: () => void;
  onBroadcastInput?: (data: string) => void;
  onOpenSftp?: () => void;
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
  broadcastActive,
  onFocus,
  onUserInput,
  onBroadcastInput,
  onOpenSftp,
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
  const writeQueueRef = useRef<string>("");
  const writeInFlightRef = useRef<boolean>(false);
  const enqueueWriteRef = useRef<(data: string, mirror?: boolean) => void>(() => {});
  const onUserInputRef = useRef(onUserInput);
  onUserInputRef.current = onUserInput;
  const onBroadcastInputRef = useRef(onBroadcastInput);
  onBroadcastInputRef.current = onBroadcastInput;

  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; hasSelection: boolean } | null>(
    null,
  );

  const termTheme =
    TERMINAL_THEMES[settings.terminal_theme] ??
    (settings.theme === "light" ? TERMINAL_THEMES.porcelain : TERMINAL_THEMES["tokyo-night"]);

  const scheduleFit = useRef<(forceSync?: boolean) => void>(() => {});

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new Terminal({
      fontSize: settings.terminal_font_size || 14,
      fontFamily: resolveTerminalFontFamily(settings.terminal_font_family),
      fontWeight: "400",
      fontWeightBold: "600",
      lineHeight: settings.terminal_line_height || 1.32,
      letterSpacing: 0,
      cursorStyle:
        settings.cursor_style === "block" || settings.cursor_style === "underline"
          ? settings.cursor_style
          : "bar",
      cursorBlink: settings.cursor_blink ?? false,
      scrollback: 6000,
      smoothScrollDuration: 0,
      scrollOnUserInput: true,
      drawBoldTextInBrightColors: true,
      allowProposedApi: true,
      macOptionIsMeta: true,
      theme: termTheme,
    });

    const fit = new FitAddon();
    const search = new SearchAddon();
    const links = new WebLinksAddon((_ev, uri) => {
      void openExternalUrl(uri);
    });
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

    let disposed = false;
    writeQueueRef.current = "";
    writeInFlightRef.current = false;

    const flushWriteQueue = () => {
      if (disposed || writeInFlightRef.current || !writeQueueRef.current) return;
      const batch = writeQueueRef.current;
      writeQueueRef.current = "";
      writeInFlightRef.current = true;
      void terminalWrite(sessionId, batch).finally(() => {
        writeInFlightRef.current = false;
        if (!disposed && writeQueueRef.current) {
          flushWriteQueue();
        }
      });
    };

    const enqueueWrite = (data: string, mirror = true) => {
      if (!data || disposed) return;
      onUserInputRef.current?.();
      writeQueueRef.current += data;
      flushWriteQueue();
      if (mirror) onBroadcastInputRef.current?.(data);
    };
    enqueueWriteRef.current = enqueueWrite;

    const dataDisp = term.onData((data) => {
      enqueueWrite(data);
    });

    const keyHandler = (ev: KeyboardEvent): boolean => {
      if (ev.type !== "keydown") return true;
      if (ev.isComposing) return true;

      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "f") {
        ev.preventDefault();
        setSearchOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 20);
        return false;
      }
      // Let global macOS app shortcuts bubble to window handler instead of being swallowed by xterm
      if (ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        const k = ev.key.toLowerCase();
        if (
          k === "k" ||
          k === "t" ||
          k === "w" ||
          k === "d" ||
          k === "," ||
          k === "=" ||
          k === "+" ||
          k === "-" ||
          k === "0" ||
          (k >= "1" && k <= "9")
        ) {
          return false;
        }
      }

      // Keep Tab & Shift+Tab strictly inside xterm for shell completion (never leak to DOM focus)
      if (ev.key === "Tab" && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        return true;
      }

      // Native macOS terminal editing shortcuts (matches iTerm2 / Ghostty / Terminal.app)
      if (ev.metaKey && !ev.ctrlKey && !ev.altKey) {
        if (ev.key === "Backspace") {
          ev.preventDefault();
          enqueueWrite("\x15");
          return false;
        }
        if (ev.key === "Delete") {
          ev.preventDefault();
          enqueueWrite("\x0b");
          return false;
        }
        if (ev.key === "ArrowLeft") {
          ev.preventDefault();
          enqueueWrite("\x01");
          return false;
        }
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          enqueueWrite("\x05");
          return false;
        }
        if (ev.key.toLowerCase() === "c" && term.hasSelection()) {
          const selected = term.getSelection();
          if (selected) {
            void navigator.clipboard?.writeText(selected).catch(() => {});
            term.clearSelection();
          }
          ev.preventDefault();
          return false;
        }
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
      writeInput: (data: string) => {
        enqueueWrite(data, false);
      },
      focus: () => term.focus(),
      openSearch: () => {
        setSearchOpen(true);
        setTimeout(() => searchInputRef.current?.focus(), 20);
      },
      clear: () => term.clear(),
    });

    return () => {
      disposed = true;
      fontsDisposed = true;
      writeQueueRef.current = "";
      writeInFlightRef.current = false;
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
    term.options.fontSize = settings.terminal_font_size || 14;
    term.options.fontFamily = resolveTerminalFontFamily(settings.terminal_font_family);
    term.options.lineHeight = settings.terminal_line_height || 1.32;
    term.options.cursorStyle =
      settings.cursor_style === "block" || settings.cursor_style === "underline"
        ? settings.cursor_style
        : "bar";
    term.options.cursorBlink = settings.cursor_blink ?? false;
    scheduleFit.current();
  }, [
    sessionId,
    settings.terminal_font_size,
    settings.terminal_font_family,
    settings.terminal_line_height,
    settings.cursor_style,
    settings.cursor_blink,
    termTheme,
  ]);

  useEffect(() => {
    if (!ctxMenu) return;
    const dismiss = () => setCtxMenu(null);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setCtxMenu(null);
      }
    };
    window.addEventListener("mousedown", dismiss);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("mousedown", dismiss);
      window.removeEventListener("keydown", onKey, true);
    };
  }, [ctxMenu]);

  const handleCopySelection = () => {
    const term = termRef.current;
    if (!term) return;
    const sel = term.getSelection();
    if (sel) {
      void navigator.clipboard?.writeText(sel).catch(() => {});
      term.clearSelection();
    }
    setCtxMenu(null);
    term.focus();
  };

  const handlePasteClipboard = async () => {
    setCtxMenu(null);
    try {
      const text = await navigator.clipboard?.readText();
      if (text) enqueueWriteRef.current(text);
    } catch {
      // Clipboard read may be unavailable in non-secure contexts
    }
    termRef.current?.focus();
  };

  const runSearch = (dir: "next" | "prev") => {
    if (!searchQuery.trim()) return;
    if (dir === "next") searchRef.current?.findNext(searchQuery);
    else searchRef.current?.findPrevious(searchQuery);
  };

  return (
    <div
      className={`terminal-host${focusedSplit ? " focused-split" : ""}${broadcastActive ? " broadcast-active" : ""}`}
      style={{ background: termTheme.background }}
      onMouseDown={(e) => {
        onFocus?.();
        const target = e.target as HTMLElement | null;
        if (!target?.closest(".term-search-bar") && !target?.closest(".ctx-menu")) {
          setCtxMenu(null);
          requestAnimationFrame(() => termRef.current?.focus());
        }
      }}
      onContextMenu={(e) => {
        const target = e.target as HTMLElement | null;
        if (target?.closest(".term-search-bar")) return;
        e.preventDefault();
        const menuW = 168;
        const menuH = onOpenSftp ? 184 : 150;
        const x = Math.min(e.clientX, window.innerWidth - menuW - 8);
        const y = Math.min(e.clientY, window.innerHeight - menuH - 8);
        setCtxMenu({
          x: Math.max(8, x),
          y: Math.max(8, y),
          hasSelection: Boolean(termRef.current?.hasSelection()),
        });
      }}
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
      {ctxMenu && (
        <div
          className="ctx-menu"
          data-testid="terminal-context-menu"
          style={{ left: ctxMenu.x, top: ctxMenu.y }}
          onMouseDown={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            className="ctx-menu-item"
            disabled={!ctxMenu.hasSelection}
            onClick={handleCopySelection}
          >
            <span className="ctx-menu-label">
              <Copy size={13} />
              <span>拷贝</span>
            </span>
            <span className="ctx-menu-kbd mono">⌘C</span>
          </button>
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => void handlePasteClipboard()}
          >
            <span className="ctx-menu-label">
              <ClipboardPaste size={13} />
              <span>粘贴</span>
            </span>
            <span className="ctx-menu-kbd mono">⌘V</span>
          </button>
          <div className="ctx-menu-sep" />
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              setCtxMenu(null);
              setSearchOpen(true);
              setTimeout(() => searchInputRef.current?.focus(), 20);
            }}
          >
            <span className="ctx-menu-label">
              <Search size={13} />
              <span>查找</span>
            </span>
            <span className="ctx-menu-kbd mono">⌘F</span>
          </button>
          <button
            type="button"
            className="ctx-menu-item"
            onClick={() => {
              setCtxMenu(null);
              termRef.current?.clear();
              termRef.current?.focus();
            }}
          >
            <span className="ctx-menu-label">
              <Eraser size={13} />
              <span>清屏</span>
            </span>
          </button>
          {onOpenSftp && (
            <>
              <div className="ctx-menu-sep" />
              <button
                type="button"
                className="ctx-menu-item"
                onClick={() => {
                  setCtxMenu(null);
                  onOpenSftp();
                }}
              >
                <span className="ctx-menu-label">
                  <FolderOpen size={13} />
                  <span>打开 SFTP</span>
                </span>
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
});
