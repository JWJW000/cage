import { useState } from "react";
import { ArrowUpCircle, Bell, Download, ExternalLink, RefreshCw, ShieldCheck } from "lucide-react";
import { MacToggle } from "../components/ui/MacToggle";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import type { AppUpdateInfo, CageConfig, LicenseState } from "../types";
import { fmtBytes } from "../utils";

export type ThemeMode = "system" | "dark" | "light";

interface Props {
  theme: ThemeMode;
  onThemeChange: (t: ThemeMode) => void;
  config: CageConfig;
  onSaveConfig: (next: CageConfig) => void;
  autostart: boolean;
  onToggleAutostart: (next: boolean) => void;
  onTestNotify: () => void;
  updateInfo: AppUpdateInfo | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  onCheckUpdate: () => void;
  onInstallUpdate: (dryRun: boolean) => void;
  onOpenExternalUrl: (url: string) => void;
  license: LicenseState | null;
  onActivateLicense: (key: string) => void;
  onDeactivateLicense: () => void;
}

export function SettingsView({
  theme,
  onThemeChange,
  config,
  onSaveConfig,
  autostart,
  onToggleAutostart,
  onTestNotify,
  updateInfo,
  checkingUpdate,
  installingUpdate,
  onCheckUpdate,
  onInstallUpdate,
  onOpenExternalUrl,
  license,
  onActivateLicense,
  onDeactivateLicense,
}: Props) {
  const [keyInput, setKeyInput] = useState("");
  const effFx = config.fx_rate * config.group_multiplier;

  return (
    <div className="settings-stack">
      {/* Group 1: Appearance & System */}
      <div>
        <div className="group-caption">外观与系统集成</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>主题外观</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                支持深色石墨（Dark Graphite）与浅色陶瓷（Light Porcelain）
              </div>
            </div>
            <SegmentedControl<ThemeMode>
              value={theme}
              onChange={onThemeChange}
              options={[
                { value: "system", label: "跟随系统" },
                { value: "dark", label: "深色石墨" },
                { value: "light", label: "浅色陶瓷" },
              ]}
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>开机自动登录并驻留菜单栏</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                通过 macOS 标准 LaunchAgent 注册，可随时在「系统设置 → 登录项」管理
              </div>
            </div>
            <MacToggle checked={autostart} onChange={onToggleAutostart} />
          </div>
        </div>
      </div>

      {/* Group 2: AI Billing & Relay Pricing */}
      <div>
        <div className="group-caption">AI 账单、中转站汇率与预算上限</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>显示货币</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                菜单栏 HUD 与账单图表同步按所选货币换算
              </div>
            </div>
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
              <div style={{ fontWeight: 500 }}>充值汇率（多少元买 $1 额度）</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                当前等效 ¥{effFx.toFixed(2)} / $1 官方额度（约 {(effFx / 7.25 * 10).toFixed(1)} 折）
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
              <input
                type="number"
                step="0.05"
                className="mac-input mono"
                style={{ width: 72, textAlign: "right" }}
                value={config.fx_rate}
                onChange={(e) => {
                  const v = parseFloat(e.target.value);
                  if (!Number.isNaN(v) && v > 0) onSaveConfig({ ...config, fx_rate: v });
                }}
              />
            </div>
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>中转分组倍率</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                官转专线或 VIP 分组倍率（默认 1.0）
              </div>
            </div>
            <input
              type="number"
              step="0.1"
              className="mac-input mono"
              style={{ width: 84, textAlign: "right" }}
              value={config.group_multiplier}
              onChange={(e) => {
                const v = parseFloat(e.target.value);
                if (!Number.isNaN(v) && v > 0) onSaveConfig({ ...config, group_multiplier: v });
              }}
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>中转站不支持 Prompt Cache 折扣</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                开启后将缓存读取按全价输入计费，自动揭露低汇率吞折扣的隐藏成本
              </div>
            </div>
            <MacToggle
              checked={config.disable_cache_discount}
              onChange={(v) => onSaveConfig({ ...config, disable_cache_discount: v })}
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>每月预算上限（官方美元基准）</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                超过 80% / 100% 时预算圆环变色提醒
              </div>
            </div>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <span className="muted mono">$</span>
              <input
                type="number"
                className="mac-input mono"
                style={{ width: 84, textAlign: "right" }}
                value={config.monthly_budget_usd}
                onChange={(e) => {
                  const v = parseFloat(e.target.value);
                  if (!Number.isNaN(v) && v > 0) {
                    onSaveConfig({ ...config, monthly_budget_usd: v });
                  }
                }}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Group 3: Project Memory & Optional LLM */}
      <div>
        <div className="group-caption">项目记忆 · AI 深度提炼模型（可选 LLM）</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>快速预设</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                默认完全离线零 Token 验真；配置 LLM 后可一键做语义冲突审计与长文档提炼
              </div>
            </div>
            <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
              {[
                { label: "Ollama", provider: "openai_compatible", base_url: "http://127.0.0.1:11434/v1", model: "qwen2.5:14b" },
                { label: "DeepSeek", provider: "openai_compatible", base_url: "https://api.deepseek.com/v1", model: "deepseek-chat" },
                { label: "智谱 GLM", provider: "openai_compatible", base_url: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4.5-air" },
                { label: "Anthropic", provider: "anthropic", base_url: "https://api.anthropic.com", model: "claude-sonnet-4-5" },
              ].map((p) => (
                <button
                  key={p.label}
                  className={`btn sm ${config.llm.base_url === p.base_url ? "primary" : "ghost"}`}
                  onClick={() =>
                    onSaveConfig({
                      ...config,
                      llm: {
                        ...config.llm,
                        enabled: true,
                        provider: p.provider,
                        base_url: p.base_url,
                        model: p.model,
                      },
                    })
                  }
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div className="list-row">
            <div style={{ fontWeight: 500 }}>接口地址 (Base URL)</div>
            <input
              className="mac-input mono"
              style={{ width: "min(290px, 100%)" }}
              value={config.llm.base_url}
              onChange={(e) =>
                onSaveConfig({
                  ...config,
                  llm: { ...config.llm, base_url: e.target.value, enabled: true },
                })
              }
            />
          </div>

          <div className="list-row">
            <div style={{ fontWeight: 500 }}>模型名称</div>
            <input
              className="mac-input mono"
              style={{ width: "min(220px, 100%)" }}
              value={config.llm.model}
              onChange={(e) =>
                onSaveConfig({
                  ...config,
                  llm: { ...config.llm, model: e.target.value, enabled: true },
                })
              }
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>API Key（本地 0600 存储）</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                本地 Ollama 可留空；远程接口通过标准输入传递，绝不暴露于进程列表
              </div>
            </div>
            <input
              className="mac-input mono"
              type="password"
              style={{ width: "min(220px, 100%)" }}
              placeholder="sk-..."
              value={config.llm.api_key}
              onChange={(e) =>
                onSaveConfig({
                  ...config,
                  llm: { ...config.llm, api_key: e.target.value, enabled: true },
                })
              }
            />
          </div>

          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>额外项目记忆扫描目录</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                已默认扫描 ~/workPlace、~/workSpace、~/Projects 与 Antigravity 项目，逗号分隔追加
              </div>
            </div>
            <input
              className="mac-input mono"
              style={{ width: "min(240px, 100%)" }}
              placeholder="~/my-repos, ~/lab"
              value={config.memory_watch_roots.join(", ")}
              onChange={(e) =>
                onSaveConfig({
                  ...config,
                  memory_watch_roots: e.target.value
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean),
                })
              }
            />
          </div>
        </div>
      </div>

      {/* Group 4: Notifications */}
      <div>
        <div className="group-caption">桌面通知与告警</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>护栏拦截高危命令时发送通知</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                后台 Agent 触发 rm -rf / 删库 / 私钥拦截时实时弹出 macOS 通知
              </div>
            </div>
            <MacToggle
              checked={config.notify_on_guard_block}
              onChange={(v) => onSaveConfig({ ...config, notify_on_guard_block: v })}
            />
          </div>
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>测试本地桌面通知</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                立即验证 macOS 通知中心权限是否正常
              </div>
            </div>
            <button className="btn sm" onClick={onTestNotify}>
              <Bell size={12} /> 发送测试通知
            </button>
          </div>
        </div>
      </div>

      {/* Group 5: In-App Software Update */}
      <div>
        <div className="group-caption">软件更新（GitHub Releases · SHA256 校验）</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span style={{ fontWeight: 500 }}>当前版本</span>
                <span className="mono" style={{ fontWeight: 600 }}>
                  v{updateInfo?.current_version ?? "0.3.1"}
                </span>
                {updateInfo ? (
                  updateInfo.has_update ? (
                    <span className="tag accent">
                      <ArrowUpCircle size={11} /> 发现新版 v{updateInfo.latest_version}
                    </span>
                  ) : (
                    <span className="tag emerald">已是最新</span>
                  )
                ) : (
                  <span className="tag muted">未检查</span>
                )}
              </div>
              <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                {updateInfo
                  ? updateInfo.has_update
                    ? `${updateInfo.release_name} · ${updateInfo.asset_size_bytes > 0 ? fmtBytes(updateInfo.asset_size_bytes) : "可下载"} · 支持 SHA256 校验与旧版自动备份`
                    : `上次检查：${new Date(updateInfo.checked_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} · 直连 GitHub Releases 检查`
                  : "点击右侧立即检查 GitHub Releases 最新版本（默认直连，支持私有仓库 gh 鉴权）"}
              </div>
            </div>
            <button
              className="btn sm"
              disabled={checkingUpdate || installingUpdate}
              onClick={onCheckUpdate}
            >
              <RefreshCw size={12} className={checkingUpdate ? "spin" : ""} />
              <span>{checkingUpdate ? "检查中..." : "检查更新"}</span>
            </button>
          </div>

          {updateInfo?.has_update && (
            <div
              className="list-row"
              style={{ flexDirection: "column", alignItems: "stretch", gap: 10, padding: "12px 14px" }}
            >
              {updateInfo.release_notes && (
                <div
                  className="kv-code"
                  style={{
                    fontFamily: "var(--font-sans)",
                    fontSize: 12,
                    lineHeight: 1.55,
                    maxHeight: 168,
                    overflowY: "auto",
                  }}
                >
                  {updateInfo.release_notes}
                </div>
              )}

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
                <span className="muted" style={{ fontSize: 11.5, display: "inline-flex", alignItems: "center", gap: 5 }}>
                  <ShieldCheck size={12} style={{ color: "var(--emerald)" }} />
                  {updateInfo.can_auto_replace
                    ? "将校验 SHA256、备份旧版至 ~/.config/cage/backups/app/ 后原地升级并重启"
                    : "当前为开发或只读运行模式，下载校验后将在访达打开新版安装包"}
                </span>

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", flexShrink: 0 }}>
                  <button
                    className="btn ghost sm"
                    onClick={() => onOpenExternalUrl(updateInfo.html_url)}
                  >
                    <ExternalLink size={12} /> 发布页
                  </button>
                  <button
                    className="btn sm"
                    disabled={installingUpdate}
                    onClick={() => onInstallUpdate(true)}
                  >
                    演练预览
                  </button>
                  <button
                    className="btn primary sm"
                    disabled={installingUpdate}
                    onClick={() => onInstallUpdate(false)}
                  >
                    <Download size={12} className={installingUpdate ? "spin" : ""} />
                    <span>
                      {installingUpdate
                        ? "下载校验并安装中..."
                        : updateInfo.can_auto_replace
                        ? `立即更新至 v${updateInfo.latest_version}`
                        : `下载新版 v${updateInfo.latest_version}`}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Group 6: Restrained License Management */}
      <div>
        <div className="group-caption">软件授权</div>
        <div className="inset-group">
          <div className="list-row">
            <div>
              <div style={{ fontWeight: 500 }}>当前方案</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                {license?.active
                  ? `专业版已激活 · 密钥 ${license.masked_key} · 设备 ${license.instance_id ?? "本机"}`
                  : "开源 CLI 永久免费（MIT）· 桌面专业版为一次性买断授权（支持 2 台 Mac）"}
              </div>
            </div>
            <span className={`tag ${license?.active ? "emerald" : "muted"}`}>
              {license?.active ? "专业版" : "基础版"}
            </span>
          </div>

          {license?.active ? (
            <div className="list-row">
              <div className="muted" style={{ fontSize: 12 }}>
                离线宽限期至 {license.offline_grace_until?.slice(0, 10) ?? "-"}
              </div>
              <button className="btn ghost sm" style={{ color: "var(--coral)" }} onClick={onDeactivateLicense}>
                取消本机授权
              </button>
            </div>
          ) : (
            <div className="list-row" style={{ gap: 10 }}>
              <input
                className="mac-input mono"
                style={{ flex: 1 }}
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && keyInput.trim()) {
                    onActivateLicense(keyInput.trim());
                    setKeyInput("");
                  }
                }}
                placeholder="输入许可证密钥（例如 CAGE-XXXX-...）"
              />
              <button
                className="btn primary sm"
                disabled={!keyInput.trim()}
                onClick={() => {
                  onActivateLicense(keyInput.trim());
                  setKeyInput("");
                }}
              >
                激活
              </button>
            </div>
          )}
        </div>
      </div>

      <p className="muted" style={{ fontSize: 11.5, textAlign: "center", padding: "0 12px" }}>
        所有端口扫描、AI 日志统计、安全体检与命令护栏均在您的 Mac 本地离线完成，绝不上传任何代码、会话或凭据。
      </p>
    </div>
  );
}
