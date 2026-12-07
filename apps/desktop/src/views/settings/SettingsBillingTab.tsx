import { useEffect, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { MacToggle } from "../../components/ui/MacToggle";
import { SegmentedControl } from "../../components/ui/SegmentedControl";
import type { CageConfig, ModelPricingOverrideInput } from "../../types";

interface Props {
  config: CageConfig;
  onSaveConfig: (next: CageConfig) => void;
  onUpsertModelPricing: (entry: ModelPricingOverrideInput) => Promise<boolean | void>;
  onDeleteModelPricing: (modelPattern: string) => Promise<void>;
}

function NumericDraftInput({
  value,
  min = 0,
  allowZero = false,
  step = "0.1",
  width = 84,
  onCommit,
}: {
  value: number;
  min?: number;
  allowZero?: boolean;
  step?: string;
  width?: number;
  onCommit: (next: number) => void;
}) {
  const [draft, setDraft] = useState(String(value));
  const [focused, setFocused] = useState(false);

  useEffect(() => {
    if (!focused) {
      setDraft(String(value));
    }
  }, [value, focused]);

  const commit = (raw: string) => {
    const v = parseFloat(raw);
    const valid = !Number.isNaN(v) && Number.isFinite(v) && (allowZero ? v >= min : v > min);
    if (valid) {
      if (v !== value) {
        onCommit(v);
      }
      setDraft(String(v));
    } else {
      setDraft(String(value));
    }
  };

  return (
    <input
      type="number"
      step={step}
      className="mac-input mono"
      style={{ width, textAlign: "right" }}
      value={draft}
      onFocus={() => setFocused(true)}
      onChange={(e) => {
        const raw = e.target.value;
        setDraft(raw);
        const v = parseFloat(raw);
        if (
          !Number.isNaN(v) &&
          Number.isFinite(v) &&
          (allowZero ? v >= min : v > min) &&
          v !== value
        ) {
          onCommit(v);
        }
      }}
      onBlur={() => {
        setFocused(false);
        commit(draft);
      }}
      onKeyDown={(e) => {
        if (e.nativeEvent.isComposing || e.keyCode === 229) return;
        if (e.key === "Enter") {
          (e.currentTarget as HTMLInputElement).blur();
        }
      }}
    />
  );
}

export function SettingsBillingTab({
  config,
  onSaveConfig,
  onUpsertModelPricing,
  onDeleteModelPricing,
}: Props) {
  const [showPricingForm, setShowPricingForm] = useState(false);
  const [pricingPattern, setPricingPattern] = useState("");
  const [pricingInput, setPricingInput] = useState("");
  const [pricingOutput, setPricingOutput] = useState("");
  const [pricingCacheRead, setPricingCacheRead] = useState("");
  const [pricingCacheWrite, setPricingCacheWrite] = useState("");
  const [confirmDeletePricing, setConfirmDeletePricing] = useState<string | null>(null);
  const [deletingPricingPattern, setDeletingPricingPattern] = useState<string | null>(null);
  const [savingPricing, setSavingPricing] = useState(false);

  const pricingOverrides = config.custom_model_pricing ?? [];
  const effFx = config.fx_rate * config.group_multiplier;
  const isCny = config.currency !== "USD";

  return (
    <div className="settings-stack">
      <div>
        <div className="group-caption">账单与预算</div>
        <div className="inset-group">
          <div className="list-row">
            <div style={{ fontWeight: 500 }}>显示货币</div>
            <SegmentedControl
              value={config.currency === "USD" ? "USD" : "CNY"}
              onChange={(cur) => onSaveConfig({ ...config, currency: cur })}
              options={[
                { value: "CNY", label: "¥ 人民币" },
                { value: "USD", label: "$ 美元" },
              ]}
            />
          </div>

          <div className="list-row" style={{ flexWrap: "wrap" }}>
            <div>
              <div style={{ fontWeight: 500 }}>充值汇率</div>
              <div className="muted mono" style={{ fontSize: 11.5 }}>
                ¥{effFx.toFixed(2)} / $1 · {((effFx / 7.25) * 10).toFixed(1)} 折
              </div>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              {[7.25, 2.0, 1.0, 0.5].map((preset) => (
                <button
                  key={preset}
                  className={`btn sm ${Math.abs(config.fx_rate - preset) < 0.01 ? "primary" : "ghost"}`}
                  onClick={() => onSaveConfig({ ...config, fx_rate: preset })}
                >
                  {preset}
                </button>
              ))}
              <NumericDraftInput
                step="0.05"
                width={72}
                value={config.fx_rate}
                onCommit={(v) => onSaveConfig({ ...config, fx_rate: v })}
              />
            </div>
          </div>

          <div className="list-row">
            <div style={{ fontWeight: 500 }}>分组倍率</div>
            <NumericDraftInput
              step="0.1"
              width={84}
              value={config.group_multiplier}
              onCommit={(v) => onSaveConfig({ ...config, group_multiplier: v })}
            />
          </div>

          <div className="list-row" title="开启后将 Prompt Cache 读取按全价输入计费">
            <div style={{ fontWeight: 500 }}>忽略缓存折扣</div>
            <MacToggle
              checked={config.disable_cache_discount}
              onChange={(v) => onSaveConfig({ ...config, disable_cache_discount: v })}
              ariaLabel="忽略缓存折扣"
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>每月预算</div>
              {isCny && (
                <div className="muted mono" style={{ fontSize: 11.5 }}>
                  ≈ ¥{(config.monthly_budget_usd * effFx).toFixed(0)}
                </div>
              )}
            </div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span className="muted mono">$</span>
              <NumericDraftInput
                step="1"
                width={84}
                min={0}
                allowZero
                value={config.monthly_budget_usd}
                onCommit={(v) => onSaveConfig({ ...config, monthly_budget_usd: v })}
              />
            </div>
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>5 小时窗口上限</div>
              {isCny && (
                <div className="muted mono" style={{ fontSize: 11.5 }}>
                  ≈ ¥{(config.block_limit_usd * effFx).toFixed(0)}
                </div>
              )}
            </div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span className="muted mono">$</span>
              <NumericDraftInput
                step="1"
                width={84}
                min={0}
                allowZero
                value={config.block_limit_usd}
                onCommit={(v) => onSaveConfig({ ...config, block_limit_usd: v })}
              />
            </div>
          </div>

          <div className="list-row">
            <div style={{ fontWeight: 500 }}>预算超限熔断</div>
            <SegmentedControl
              value={config.budget_guard_mode ?? "off"}
              onChange={(mode) => onSaveConfig({ ...config, budget_guard_mode: mode })}
              options={[
                { value: "off", label: "关闭" },
                { value: "warn", label: "软提醒" },
                { value: "block", label: "阻断" },
              ]}
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>单会话提醒阈值</div>
              {isCny && (
                <div className="muted mono" style={{ fontSize: 11.5 }}>
                  ≈ ¥{((config.session_cost_warn_usd ?? 5) * effFx).toFixed(1)}
                </div>
              )}
            </div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span className="muted mono">$</span>
              <NumericDraftInput
                step="0.5"
                width={84}
                min={0}
                allowZero
                value={config.session_cost_warn_usd ?? 5}
                onCommit={(v) => onSaveConfig({ ...config, session_cost_warn_usd: v })}
              />
            </div>
          </div>
        </div>
      </div>

      <div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
          <span className="group-caption" style={{ paddingBottom: 0 }}>
            自定义模型定价 · {pricingOverrides.length}
          </span>
          <button
            className="btn sm"
            onClick={() => {
              setPricingPattern("");
              setPricingInput("");
              setPricingOutput("");
              setPricingCacheRead("");
              setPricingCacheWrite("");
              setShowPricingForm((v) => !v);
            }}
          >
            <Plus size={12} /> 新增定价规则
          </button>
        </div>
        <div className="inset-group">
          {showPricingForm && (
            <div
              className="list-row"
              style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: "12px 14px" }}
            >
              <input
                className="mac-input mono"
                placeholder="模型匹配前缀，例如 claude-sonnet-4-5"
                value={pricingPattern}
                onChange={(e) => setPricingPattern(e.target.value)}
              />
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, minmax(0, 1fr))", gap: 6 }}>
                <input
                  type="number"
                  step="0.01"
                  className="mac-input mono"
                  placeholder="输入 $/1M"
                  value={pricingInput}
                  onChange={(e) => setPricingInput(e.target.value)}
                />
                <input
                  type="number"
                  step="0.01"
                  className="mac-input mono"
                  placeholder="输出 $/1M"
                  value={pricingOutput}
                  onChange={(e) => setPricingOutput(e.target.value)}
                />
                <input
                  type="number"
                  step="0.01"
                  className="mac-input mono"
                  placeholder="缓存读 $/1M"
                  value={pricingCacheRead}
                  onChange={(e) => setPricingCacheRead(e.target.value)}
                />
                <input
                  type="number"
                  step="0.01"
                  className="mac-input mono"
                  placeholder="缓存写 $/1M"
                  value={pricingCacheWrite}
                  onChange={(e) => setPricingCacheWrite(e.target.value)}
                />
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 6 }}>
                <button className="btn ghost sm" onClick={() => setShowPricingForm(false)}>
                  取消
                </button>
                <button
                  className="btn primary sm"
                  disabled={(() => {
                    if (savingPricing || !pricingPattern.trim()) return true;
                    const validReq = (raw: string) => {
                      const n = Number(raw.trim() || "0");
                      return Number.isFinite(n) && n >= 0;
                    };
                    const validOpt = (raw: string) => {
                      const t = raw.trim();
                      if (!t) return true;
                      const n = Number(t);
                      return Number.isFinite(n) && n >= 0;
                    };
                    return (
                      !validReq(pricingInput) ||
                      !validReq(pricingOutput) ||
                      !validOpt(pricingCacheRead) ||
                      !validOpt(pricingCacheWrite)
                    );
                  })()}
                  onClick={async () => {
                    if (savingPricing) return;
                    const parseOptionalRate = (raw: string): { ok: boolean; value: number | null } => {
                      const trimmed = raw.trim();
                      if (!trimmed) return { ok: true, value: null };
                      const n = Number(trimmed);
                      return Number.isFinite(n) && n >= 0 ? { ok: true, value: n } : { ok: false, value: null };
                    };
                    const rawIn = Number(pricingInput.trim() || "0");
                    const rawOut = Number(pricingOutput.trim() || "0");
                    const optRead = parseOptionalRate(pricingCacheRead);
                    const optWrite = parseOptionalRate(pricingCacheWrite);
                    if (
                      !Number.isFinite(rawIn) ||
                      rawIn < 0 ||
                      !Number.isFinite(rawOut) ||
                      rawOut < 0 ||
                      !optRead.ok ||
                      !optWrite.ok
                    ) {
                      return;
                    }
                    const inRate = rawIn;
                    const outRate = rawOut;
                    setSavingPricing(true);
                    try {
                      const ok = await onUpsertModelPricing({
                        model_pattern: pricingPattern.trim(),
                        input_per_m: inRate,
                        output_per_m: outRate,
                        cache_read_per_m: optRead.value,
                        cache_write_per_m: optWrite.value,
                      });
                      if (ok !== false) {
                        setShowPricingForm(false);
                      }
                    } finally {
                      setSavingPricing(false);
                    }
                  }}
                >
                  {savingPricing ? "保存中..." : "保存定价"}
                </button>
              </div>
            </div>
          )}
          {pricingOverrides.length === 0 && !showPricingForm ? (
            <div className="list-row muted" style={{ justifyContent: "center", padding: 16 }}>
              暂无自定义模型定价规则
            </div>
          ) : (
            pricingOverrides.map((ov) => (
              <div className="list-row" key={ov.model_pattern}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="mono truncate" style={{ fontWeight: 600 }}>
                    {ov.model_pattern}
                  </div>
                  <div className="muted mono" style={{ fontSize: 11.5, marginTop: 2 }}>
                    输入 ${ov.input_per_m} · 输出 ${ov.output_per_m} · 缓存读 ${ov.cache_read_per_m} · 缓存写 ${ov.cache_write_per_m}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
                  <button
                    className="btn ghost sm"
                    onClick={() => {
                      setPricingPattern(ov.model_pattern);
                      setPricingInput(String(ov.input_per_m));
                      setPricingOutput(String(ov.output_per_m));
                      setPricingCacheRead(String(ov.cache_read_per_m));
                      setPricingCacheWrite(String(ov.cache_write_per_m));
                      setShowPricingForm(true);
                    }}
                  >
                    编辑
                  </button>
                  {confirmDeletePricing === ov.model_pattern ? (
                    <>
                      <button
                        type="button"
                        className="btn danger sm"
                        disabled={deletingPricingPattern !== null}
                        onClick={async () => {
                          if (deletingPricingPattern !== null) return;
                          setDeletingPricingPattern(ov.model_pattern);
                          try {
                            await onDeleteModelPricing(ov.model_pattern);
                          } finally {
                            setDeletingPricingPattern(null);
                            setConfirmDeletePricing(null);
                          }
                        }}
                      >
                        {deletingPricingPattern === ov.model_pattern ? "删除中..." : "确认删除"}
                      </button>
                      <button
                        type="button"
                        className="btn ghost sm"
                        disabled={deletingPricingPattern === ov.model_pattern}
                        onClick={() => setConfirmDeletePricing(null)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ color: "var(--coral)" }}
                      title={`删除 ${ov.model_pattern}`}
                      onClick={() => setConfirmDeletePricing(ov.model_pattern)}
                    >
                      <Trash2 size={12} />
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
